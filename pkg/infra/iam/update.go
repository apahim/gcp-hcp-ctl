package iam

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/go-logr/logr"

	gcpv1 "github.com/openshift-online/gecko/platform-api/api/public/v1"

	"github.com/openshift-online/gcp-hcp-ctl/pkg/infra/iam/plan"
	"github.com/openshift-online/gcp-hcp-ctl/pkg/platformapi"
	"github.com/openshift-online/gcp-hcp-ctl/pkg/wifconfigtemplate"
	iamv1 "google.golang.org/api/iam/v1"
)

// clusterUpdater reads clusters and appends contract applications to them.
// platformapi.ClusterInterface is the only production implementation.
type clusterUpdater interface {
	Get(ctx context.Context, namespace, name string) (*gcpv1.Cluster, error)
	AppendTemplateApplication(ctx context.Context, namespace, name string, expected []gcpv1.WIFConfigTemplateReference, application gcpv1.WIFConfigTemplateReference) (*gcpv1.Cluster, error)
}

// updateCloud is the cloud seam of the update: the verify seam (drift gate)
// plus the writes convergence needs. *gcpiam.Client is the only production
// implementation.
type updateCloud interface {
	verifyClient
	applyClient
}

// UpdateOptions carries the update inputs.
type UpdateOptions struct {
	// ProjectID is the customer project; it must match the cluster's project.
	ProjectID string
	// ClusterName is the platform API cluster resource name.
	ClusterName string
	// Version is the exact release whose contract to apply.
	Version string
	// ChannelGroup is the release channel group.
	ChannelGroup string
}

// UpdateResult is the update outcome: the application pin, whether the run
// converged the cloud and appended it, and the per-resource convergence
// outcomes.
type UpdateResult struct {
	Cluster       string                           `json:"cluster"`
	InfraID       string                           `json:"infraId"`
	ProjectID     string                           `json:"projectId"`
	ProjectNumber string                           `json:"projectNumber"`
	Version       string                           `json:"version"`
	ChannelGroup  string                           `json:"channelGroup"`
	Application   gcpv1.WIFConfigTemplateReference `json:"application"`
	Applied       bool                             `json:"applied"`
	AlreadyPinned bool                             `json:"alreadyPinned"`
	Resources     []ReceiptResource                `json:"resources,omitempty"`
	Warnings      []string                         `json:"warnings,omitempty"`
}

// updateDriftError is the drift-gate refusal: the cluster's installation IAM
// holds findings the update must not paper over. The command layer renders
// the carried verification and exits with the drift code.
type updateDriftError struct {
	verification *Verification
	refusals     []string
}

func (e *updateDriftError) Error() string {
	return fmt.Sprintf("update refused: %d drift finding(s) need manual remediation first: %s; run 'gcphcpctl iam verify %s' for the full report",
		len(e.refusals), strings.Join(e.refusals, "; "), e.verification.Cluster)
}

// Run applies one more contract application to a cluster's installation IAM:
// read the cluster, resolve the release's contract, gate on drift, converge
// the union onto the project and append the pin to the Cluster CR.
//
// The ordering is load-bearing: the drift gate runs before anything else (an
// update never papers over diverged or tombstoned state), the cloud converges
// fully before the CR is touched (the CR must never describe a half-applied
// state), and the pin append is guarded against the pins read at the start of
// the run so a concurrent writer is refused rather than clobbered. If the
// convergence fails, nothing is appended and the CR still pins the old world,
// which remains true: retention is additive and the old applications' grants
// are untouched.
func (o *UpdateOptions) Run(ctx context.Context, clusters clusterUpdater, services serviceChecker, versions wifconfigtemplate.VersionReader, templates wifconfigtemplate.TemplateReader, cloud updateCloud, logger logr.Logger) (*UpdateResult, error) {
	cluster, worker, projectNumber, err := readInstallation(ctx, clusters, o.ProjectID, o.ClusterName)
	if err != nil {
		return nil, err
	}
	pins := cluster.Spec.Platform.GCP.IAM.TemplateApplications

	resolved, err := wifconfigtemplate.Resolve(ctx, versions, templates, o.Version, o.ChannelGroup)
	if err != nil {
		return nil, err
	}

	result := &UpdateResult{
		Cluster:       o.ClusterName,
		InfraID:       cluster.Spec.InfraID,
		ProjectID:     o.ProjectID,
		ProjectNumber: projectNumber,
		Version:       o.Version,
		ChannelGroup:  o.ChannelGroup,
		Application:   resolved.Reference,
	}

	// Drift gate: verify the installation as it is pinned today. The update
	// fills gaps and adds; it never overwrites anything.
	verification, err := (&VerifyOptions{ProjectID: o.ProjectID, ClusterName: o.ClusterName}).Run(ctx, clusters, templates, cloud)
	if err != nil {
		return nil, err
	}
	if err := updateGate(verification); err != nil {
		return nil, err
	}

	// Dedup: applying the contract the cluster already pins is a no-op.
	for _, pinned := range pins {
		if pinned.Name != resolved.Reference.Name {
			continue
		}
		if pinned == resolved.Reference {
			result.AlreadyPinned = true
			return result, nil
		}
		return nil, fmt.Errorf("cluster %s already pins contract %s at a different catalog revision (pinned UID %s, resolved UID %s); refusing to pin two revisions of one contract", o.ClusterName, pinned.Name, pinned.UID, resolved.Reference.UID)
	}

	// Render the union: every pinned application plus the new one. Retention
	// unions permissions across applications, so the convergence target is
	// never the new contract's render alone.
	base := plan.Input{
		ProjectID:            o.ProjectID,
		ProjectNumber:        projectNumber,
		InfraID:              cluster.Spec.InfraID,
		WorkerServiceAccount: worker,
		OIDCIssuerURL:        cluster.Spec.IssuerURL,
	}
	renders, err := renderPinned(ctx, templates, base, pins, o.ClusterName)
	if err != nil {
		return nil, err
	}
	ordered := make([]*plan.Plan, 0, len(pins)+1)
	for _, pin := range pins {
		ordered = append(ordered, renders[pin.Name])
	}
	newInput := base
	newInput.SourceReference = resolved.Reference
	newRender, err := plan.Build(resolved.Template.Spec, newInput)
	if err != nil {
		return nil, fmt.Errorf("rendering contract %s: %w", resolved.Reference.Name, err)
	}
	ordered = append(ordered, newRender)
	union, err := unionPlan(ordered, resolved.Reference)
	if err != nil {
		return nil, err
	}

	// Preflight with update semantics: the create-time checks against the
	// union plan, with role classification that grows subsets instead of
	// blocking on them.
	preview := &Preview{
		ProjectID:      o.ProjectID,
		ProjectNumber:  projectNumber,
		InfraID:        cluster.Spec.InfraID,
		Version:        o.Version,
		ChannelGroup:   o.ChannelGroup,
		ContractName:   resolved.Reference.Name,
		ContractUID:    resolved.Reference.UID,
		ContractDigest: resolved.Reference.Digest,
		Plan:           union,
	}
	options := &PreviewOptions{
		ProjectID:     o.ProjectID,
		InfraID:       cluster.Spec.InfraID,
		Version:       o.Version,
		ChannelGroup:  o.ChannelGroup,
		OIDCIssuerURL: cluster.Spec.IssuerURL,
	}
	options.checkServices(ctx, preview, services)
	options.checkWorker(ctx, preview, cloud, union)
	checkUpdateRoles(ctx, preview, cloud, union)
	options.checkAccounts(ctx, preview, cloud, union)
	options.checkFederation(ctx, preview, cloud, union)
	options.checkPermissions(ctx, preview, cloud, union)
	sort.Strings(preview.Blocking)
	// Re-verify the resolved contract after preflight: catalog changes during
	// the run must not be applied against a stale render.
	fresh, err := templates.Get(ctx, resolved.Reference.Name)
	if err != nil {
		return nil, fmt.Errorf("re-reading contract %s: %w", resolved.Reference.Name, err)
	}
	if err := wifconfigtemplate.VerifyReference(fresh, resolved.Reference); err != nil {
		return nil, fmt.Errorf("contract changed during update: %w", err)
	}
	fingerprint, err := union.Fingerprint()
	if err != nil {
		return nil, err
	}
	preview.Fingerprint = fingerprint
	preview.Ready = len(preview.Blocking) == 0
	if !preview.Ready {
		return nil, fmt.Errorf("update blocked: %s", strings.Join(preview.Blocking, "; "))
	}

	// Converge the union onto the project with the create apply machinery.
	receipt := newReceipt(preview)
	if err := apply(ctx, preview, cloud, receipt, logger); err != nil {
		return nil, err
	}
	result.Resources = receipt.Resources
	result.Warnings = preview.Warnings

	// Append the pin, guarded against the pins read at the start of the run.
	if _, err := clusters.AppendTemplateApplication(ctx, platformapi.NamespaceForProject(o.ProjectID), o.ClusterName, pins, resolved.Reference); err != nil {
		return nil, fmt.Errorf("cloud converged but the cluster pin was not appended — re-running the update converges and appends: %w", err)
	}
	result.Applied = true
	return result, nil
}

// updateGate refuses the update when verification found state it must not
// paper over: diverged or tombstoned resources, unreadable grants, or any
// wiring disagreement (wiring is immutable on the Cluster and cannot be
// fixed by an update). Missing resources pass — convergence creates them —
// and extra grants pass — removal is never automated.
func updateGate(verification *Verification) error {
	if verification.InSync {
		return nil
	}
	var refusals []string
	if verification.Worker.Status != StatusMatches {
		refusals = append(refusals, fmt.Sprintf("worker service account %s (%s)", verification.Worker.Status, verification.Worker.Detail))
	}
	for _, role := range verification.Roles {
		if role.Status == StatusDiverged || role.Status == StatusTombstone {
			refusals = append(refusals, fmt.Sprintf("custom role %s (%s)", role.ID, role.Status))
		}
	}
	for _, account := range verification.Accounts {
		if account.Status == StatusDiverged {
			refusals = append(refusals, fmt.Sprintf("service account %s (%s)", account.ID, account.Status))
		}
	}
	if verification.Pool.Status == StatusDiverged || verification.Pool.Status == StatusTombstone {
		refusals = append(refusals, fmt.Sprintf("workload identity pool %s (%s)", verification.Pool.ID, verification.Pool.Status))
	}
	if verification.Provider.Status == StatusDiverged || verification.Provider.Status == StatusTombstone {
		refusals = append(refusals, fmt.Sprintf("workload identity provider %s (%s)", verification.Provider.ID, verification.Provider.Status))
	}
	for _, grant := range verification.Grants {
		if grant.Status == StatusDiverged {
			refusals = append(refusals, fmt.Sprintf("grant %s as %s on %s (%s)", grant.Member, grant.Role, grant.On, grant.Status))
		}
	}
	for _, wiring := range verification.Wiring {
		if wiring.Status != StatusMatches {
			refusals = append(refusals, fmt.Sprintf("cluster wiring %s (%s)", wiring.ID, wiring.Status))
		}
	}
	if len(refusals) == 0 {
		// Only missing resources and extra grants: convergable or ignored.
		return nil
	}
	return &updateDriftError{verification: verification, refusals: refusals}
}

// checkUpdateRoles classifies the union's custom roles with update
// semantics: a role holding a strict subset of the planned permissions is
// an earlier application's union to be grown, not a foreign collision. A
// role holding permissions beyond the union, or a tombstone, blocks.
func checkUpdateRoles(ctx context.Context, preview *Preview, cloud previewClient, rendered *plan.Plan) {
	existing, err := cloud.ListProjectRoles(ctx)
	if err != nil {
		preview.block(fmt.Sprintf("listing project custom roles: %v", err))
		return
	}
	roles := make(map[string]*iamv1.Role, len(existing))
	for _, role := range existing {
		roles[roleID(role.Name)] = role
	}
	active := len(existing)
	newRoles := 0
	for _, role := range rendered.CustomRoles {
		finding := RoleFinding{ID: role.ID, LogicalName: role.LogicalName, Permissions: len(role.Permissions)}
		current, found := roles[role.ID]
		switch {
		case !found:
			finding.Status = ResourceCreate
			newRoles++
		case current.Deleted:
			finding.Status = ResourceTombstone
			preview.block(fmt.Sprintf("custom role %s is a soft-deleted tombstone; deleted names stay reserved and are never undeleted automatically — choose a different infra ID", role.ID))
		case permissionSetsEqual(current.IncludedPermissions, role.Permissions):
			finding.Status = ResourceExistsMatches
		case rolePermissionsSubset(current.IncludedPermissions, role.Permissions):
			finding.Status = ResourceExistsSubset
		default:
			finding.Status = ResourceCollision
			preview.block(fmt.Sprintf("custom role %s holds permissions beyond the rendered union; refusing to shrink — remove the diverged permissions manually and re-run", role.ID))
		}
		preview.CustomRoles = append(preview.CustomRoles, finding)
	}
	preview.Quota = QuotaFinding{
		Existing: active,
		Planned:  newRoles,
		Limit:    customRoleQuotaLimit,
		Headroom: customRoleQuotaLimit - active - newRoles,
		Exceeded: active+newRoles > customRoleQuotaLimit,
	}
	if preview.Quota.Exceeded {
		preview.block(fmt.Sprintf("custom-role quota exceeded: %d existing + %d planned exceeds the %d per-project limit", active, newRoles, customRoleQuotaLimit))
	}
}

// unionPlan merges the renders of every applied contract application into
// one convergence target. Retention is additive: permissions union across
// applications, grants union as sets, and the pool, provider and accounts
// are shared (their names derive from the installation). The source
// reference of the union is the application being applied.
func unionPlan(renders []*plan.Plan, source gcpv1.WIFConfigTemplateReference) (*plan.Plan, error) {
	if len(renders) == 0 {
		return nil, fmt.Errorf("no contract applications to union")
	}
	union := &plan.Plan{
		InfraID:              renders[0].InfraID,
		ProjectID:            renders[0].ProjectID,
		ProjectNumber:        renders[0].ProjectNumber,
		SchemaVersion:        renders[0].SchemaVersion,
		SourceReference:      source,
		WorkerServiceAccount: renders[0].WorkerServiceAccount,
		OIDCIssuerURL:        renders[0].OIDCIssuerURL,
		WorkloadIdentityPool: renders[0].WorkloadIdentityPool,
		WorkloadIdentityProvider: plan.WorkloadIdentityProvider{
			ID:             renders[0].WorkloadIdentityProvider.ID,
			IssuerURL:      renders[0].WorkloadIdentityProvider.IssuerURL,
			Audience:       renders[0].WorkloadIdentityProvider.Audience,
			SubjectMapping: renders[0].WorkloadIdentityProvider.SubjectMapping,
		},
	}
	roles := map[string]*plan.CustomRole{}
	accounts := map[string]plan.ServiceAccount{}
	projectBindings := map[string]plan.ProjectRoleBinding{}
	wifBindings := map[string]plan.WorkloadIdentityBinding{}
	workerGrants := map[string]plan.WorkerServiceAccountGrant{}
	for _, rendered := range renders {
		if rendered.WorkloadIdentityPool != union.WorkloadIdentityPool || rendered.WorkloadIdentityProvider.ID != union.WorkloadIdentityProvider.ID {
			// Installation-derived names: every application renders the same
			// federation resources. A difference means the inputs were not
			// installation-consistent; never merge silently.
			return nil, fmt.Errorf("contract %s renders federation resources %s/%s, expected %s/%s",
				rendered.SourceReference.Name, rendered.WorkloadIdentityPool, rendered.WorkloadIdentityProvider.ID, union.WorkloadIdentityPool, union.WorkloadIdentityProvider.ID)
		}
		for _, role := range rendered.CustomRoles {
			existing, found := roles[role.ID]
			if !found {
				merged := role
				roles[role.ID] = &merged
				continue
			}
			existing.Permissions = sortedPermissionUnion(existing.Permissions, role.Permissions)
		}
		for _, account := range rendered.ServiceAccounts {
			if _, found := accounts[account.Email]; !found {
				accounts[account.Email] = account
			}
		}
		for _, binding := range rendered.ProjectRoleBindings {
			projectBindings[binding.Role+"\x00"+binding.Member] = binding
		}
		for _, binding := range rendered.WorkloadIdentityBindings {
			wifBindings[binding.ServiceAccountEmail+"\x00"+binding.Member+"\x00"+binding.Role] = binding
		}
		for _, grant := range rendered.WorkerServiceAccountGrants {
			workerGrants[grant.Member+"\x00"+grant.Role] = grant
		}
	}
	for _, id := range sortedKeysOf(roles) {
		union.CustomRoles = append(union.CustomRoles, *roles[id])
	}
	for _, email := range sortedKeysOf(accounts) {
		union.ServiceAccounts = append(union.ServiceAccounts, accounts[email])
	}
	for _, key := range sortedKeysOf(projectBindings) {
		union.ProjectRoleBindings = append(union.ProjectRoleBindings, projectBindings[key])
	}
	for _, key := range sortedKeysOf(wifBindings) {
		union.WorkloadIdentityBindings = append(union.WorkloadIdentityBindings, wifBindings[key])
	}
	for _, key := range sortedKeysOf(workerGrants) {
		union.WorkerServiceAccountGrants = append(union.WorkerServiceAccountGrants, workerGrants[key])
	}
	return union, nil
}

// sortedPermissionUnion merges two permission lists into one sorted,
// deduplicated list.
func sortedPermissionUnion(a, b []string) []string {
	set := make(map[string]bool, len(a)+len(b))
	for _, permission := range a {
		set[permission] = true
	}
	for _, permission := range b {
		set[permission] = true
	}
	return sortedSet(set)
}

// sortedKeysOf renders the sorted keys of a string-keyed map.
func sortedKeysOf[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for key := range m {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}
