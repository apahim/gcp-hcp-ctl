package iam

import (
	"context"
	"fmt"
	"sort"
	"strconv"

	gcpiam "github.com/openshift-online/gcp-hcp-ctl/pkg/gcp/iam"
	"github.com/openshift-online/gcp-hcp-ctl/pkg/infra/iam/plan"
	"github.com/openshift-online/gcp-hcp-ctl/pkg/wifconfigtemplate"
	iamv1 "google.golang.org/api/iam/v1"
)

// customRoleQuotaLimit is the documented GCP per-project custom-role limit.
// Quota behavior needs current service validation rather than assumptions
// about automatic purge; preflight reports headroom explicitly.
const customRoleQuotaLimit = 300

// ResourceStatus classifies a planned resource against current cloud state.
type ResourceStatus string

const (
	// ResourceCreate means the resource is absent and would be created.
	ResourceCreate ResourceStatus = "CREATE"
	// ResourceExistsMatches means the resource exists with exactly the
	// planned content.
	ResourceExistsMatches ResourceStatus = "EXISTS-MATCHES"
	// ResourceExistsSubset means the resource exists with a strict subset of
	// the planned content: a custom role whose permissions are the union of
	// earlier contract applications and will be grown to the planned set.
	// Update-path only; the create path classifies the same state as a
	// collision and blocks.
	ResourceExistsSubset ResourceStatus = "EXISTS-SUBSET"
	// ResourceExistsUnowned means the resource exists but ownership cannot be
	// proven without an installation journal. Informational in preview; the
	// block happens at confirm time.
	ResourceExistsUnowned ResourceStatus = "EXISTS-UNOWNED"
	// ResourceCollision means the resource exists with different content.
	ResourceCollision ResourceStatus = "COLLISION"
	// ResourceTombstone means a soft-deleted resource holds the planned name.
	// Deleted names stay reserved; there is no automatic undelete.
	ResourceTombstone ResourceStatus = "TOMBSTONE"
)

// previewClient is the read-only cloud seam for the zero-write preview.
type previewClient interface {
	GetProjectNumber(ctx context.Context) (int64, error)
	GetServiceAccountByEmail(ctx context.Context, email string) (*iamv1.ServiceAccount, error)
	GetProjectRole(ctx context.Context, roleID string) (*iamv1.Role, error)
	ListProjectRoles(ctx context.Context) ([]*iamv1.Role, error)
	QueryTestablePermissions(ctx context.Context) (map[string]iamv1.Permission, error)
	GetWorkloadIdentityPool(ctx context.Context, resource string) (*iamv1.WorkloadIdentityPool, error)
	GetWorkloadIdentityProvider(ctx context.Context, resource string) (*iamv1.WorkloadIdentityPoolProvider, error)
}

// serviceChecker verifies that required Google Cloud services are enabled.
type serviceChecker interface {
	CheckRequiredEnabled(ctx context.Context) error
}

// PreviewOptions carries the zero-write preview inputs.
type PreviewOptions struct {
	// ProjectID is the customer project identifier.
	ProjectID string
	// InfraID is the installation identifier.
	InfraID string
	// Version is the exact release to preview.
	Version string
	// ChannelGroup is the release channel group.
	ChannelGroup string
	// OIDCIssuerURL is the installation-specific OIDC issuer.
	OIDCIssuerURL string
}

// RoleFinding is one planned custom role with its cloud state.
type RoleFinding struct {
	ID          string         `json:"id"`
	LogicalName string         `json:"logicalName"`
	Permissions int            `json:"permissions"`
	Status      ResourceStatus `json:"status"`
}

// AccountFinding is one planned service account with its cloud state.
type AccountFinding struct {
	Component string         `json:"component"`
	Email     string         `json:"email"`
	Status    ResourceStatus `json:"status"`
}

// PoolFinding is the planned workload identity pool with its cloud state.
type PoolFinding struct {
	ID     string         `json:"id"`
	Status ResourceStatus `json:"status"`
}

// ProviderFinding is the planned OIDC provider with its cloud state.
type ProviderFinding struct {
	ID     string         `json:"id"`
	Status ResourceStatus `json:"status"`
}

// WorkerFinding is the exact default Compute worker account verification.
type WorkerFinding struct {
	Email    string `json:"email"`
	UniqueID string `json:"uniqueId,omitempty"`
	Status   string `json:"status"`
}

// QuotaFinding reports custom-role quota headroom.
type QuotaFinding struct {
	Existing int  `json:"existing"`
	Planned  int  `json:"planned"`
	Limit    int  `json:"limit"`
	Headroom int  `json:"headroom"`
	Exceeded bool `json:"exceeded"`
}

// PermissionFinding reports one planned permission's custom-role support.
type PermissionFinding struct {
	Name    string `json:"name"`
	Support string `json:"support"`
}

// Preview is the complete zero-write preview document. It reports the exact
// planned resources and grants, the preflight findings against current cloud
// state and the stable plan fingerprint. No journal or cloud resource is
// created.
type Preview struct {
	ProjectID      string              `json:"projectId"`
	ProjectNumber  string              `json:"projectNumber"`
	InfraID        string              `json:"infraId"`
	Version        string              `json:"version"`
	ChannelGroup   string              `json:"channelGroup"`
	ContractName   string              `json:"contractName"`
	ContractUID    string              `json:"contractUid"`
	ContractDigest string              `json:"contractDigest"`
	Plan           *plan.Plan          `json:"plan"`
	Worker         WorkerFinding       `json:"workerServiceAccount"`
	CustomRoles    []RoleFinding       `json:"customRoles"`
	Accounts       []AccountFinding    `json:"serviceAccounts"`
	Pool           PoolFinding         `json:"workloadIdentityPool"`
	Provider       ProviderFinding     `json:"workloadIdentityProvider"`
	Services       string              `json:"services"`
	Quota          QuotaFinding        `json:"quota"`
	Permissions    []PermissionFinding `json:"permissions"`
	Blocking       []string            `json:"blocking,omitempty"`
	Warnings       []string            `json:"warnings,omitempty"`
	Ready          bool                `json:"ready"`
	Fingerprint    string              `json:"planFingerprint"`
}

// Run produces the zero-write preview: resolve the contract, read current
// cloud state, plan, preflight, re-verify the catalog to detect races during
// preview and compute the stable plan fingerprint. It never writes.
func (o *PreviewOptions) Run(ctx context.Context, cloud previewClient, services serviceChecker, versions wifconfigtemplate.VersionReader, templates wifconfigtemplate.TemplateReader) (*Preview, error) {
	resolved, err := wifconfigtemplate.Resolve(ctx, versions, templates, o.Version, o.ChannelGroup)
	if err != nil {
		return nil, err
	}
	projectNumber, err := cloud.GetProjectNumber(ctx)
	if err != nil {
		return nil, fmt.Errorf("reading project number: %w", err)
	}
	workerEmail := fmt.Sprintf("%d-compute@developer.gserviceaccount.com", projectNumber)
	rendered, err := plan.Build(resolved.Template.Spec, plan.Input{
		ProjectID:            o.ProjectID,
		ProjectNumber:        strconv.FormatInt(projectNumber, 10),
		InfraID:              o.InfraID,
		WorkerServiceAccount: workerEmail,
		OIDCIssuerURL:        o.OIDCIssuerURL,
		SourceReference:      resolved.Reference,
	})
	if err != nil {
		return nil, err
	}
	preview := &Preview{
		ProjectID:      o.ProjectID,
		ProjectNumber:  strconv.FormatInt(projectNumber, 10),
		InfraID:        o.InfraID,
		Version:        o.Version,
		ChannelGroup:   o.ChannelGroup,
		ContractName:   resolved.Reference.Name,
		ContractUID:    resolved.Reference.UID,
		ContractDigest: resolved.Reference.Digest,
		Plan:           rendered,
		Worker:         WorkerFinding{Email: workerEmail},
	}
	o.preflight(ctx, preview, cloud, services, rendered)
	// Re-verify the pinned source after preflight: catalog changes during the
	// preview must not be reported against a stale plan.
	fresh, err := templates.Get(ctx, resolved.Reference.Name)
	if err != nil {
		return nil, fmt.Errorf("re-reading contract %s: %w", resolved.Reference.Name, err)
	}
	if err := wifconfigtemplate.VerifyReference(fresh, resolved.Reference); err != nil {
		return nil, fmt.Errorf("contract changed during preview: %w", err)
	}
	fingerprint, err := rendered.Fingerprint()
	if err != nil {
		return nil, err
	}
	preview.Fingerprint = fingerprint
	preview.Ready = len(preview.Blocking) == 0
	return preview, nil
}

// preflight reads current cloud state and fills findings. Blocking conditions
// are collected, never acted on: the preview is zero-write by construction.
func (o *PreviewOptions) preflight(ctx context.Context, preview *Preview, cloud previewClient, services serviceChecker, rendered *plan.Plan) {
	o.checkServices(ctx, preview, services)
	o.checkWorker(ctx, preview, cloud, rendered)
	o.checkRoles(ctx, preview, cloud, rendered)
	o.checkAccounts(ctx, preview, cloud, rendered)
	o.checkFederation(ctx, preview, cloud, rendered)
	o.checkPermissions(ctx, preview, cloud, rendered)
	sort.Strings(preview.Blocking)
}

// checkServices verifies required Google Cloud services are enabled.
func (o *PreviewOptions) checkServices(ctx context.Context, preview *Preview, services serviceChecker) {
	if err := services.CheckRequiredEnabled(ctx); err != nil {
		preview.Services = "not enabled"
		preview.block(err.Error())
		return
	}
	preview.Services = "enabled"
}

// checkWorker verifies the exact default Compute worker account exists and
// captures its unique ID. It is never created or deleted by this CLI.
func (o *PreviewOptions) checkWorker(ctx context.Context, preview *Preview, cloud previewClient, rendered *plan.Plan) {
	account, err := cloud.GetServiceAccountByEmail(ctx, rendered.WorkerServiceAccount)
	switch {
	case err == nil:
		preview.Worker.UniqueID = account.UniqueId
		preview.Worker.Status = "EXISTS"
	case isNotFoundError(err):
		preview.Worker.Status = "MISSING"
		preview.block(fmt.Sprintf("default Compute worker service account %s does not exist; the CLI never creates it — enable the Compute Engine API or create the default account in the project", rendered.WorkerServiceAccount))
	default:
		preview.Worker.Status = "UNKNOWN"
		preview.block(fmt.Sprintf("reading worker service account: %v", err))
	}
}

// checkRoles classifies each planned custom role against existing and
// soft-deleted roles, and reports quota headroom.
func (o *PreviewOptions) checkRoles(ctx context.Context, preview *Preview, cloud previewClient, rendered *plan.Plan) {
	existing, err := cloud.ListProjectRoles(ctx)
	if err != nil {
		preview.block(fmt.Sprintf("listing project custom roles: %v", err))
		return
	}
	roles := make(map[string]*iamv1.Role, len(existing))
	for _, role := range existing {
		roles[roleID(role.Name)] = role
	}
	// Soft-deleted roles count toward the per-project custom-role limit
	// until Google purges them, so every listed role is counted.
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
		default:
			finding.Status = ResourceCollision
			preview.block(fmt.Sprintf("custom role %s already exists with different permissions; refusing to overwrite a foreign role", role.ID))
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

// checkAccounts classifies each planned component service account. Existing
// accounts are unowned without a journal: informational in preview, blocked
// at confirm time.
func (o *PreviewOptions) checkAccounts(ctx context.Context, preview *Preview, cloud previewClient, rendered *plan.Plan) {
	for _, account := range rendered.ServiceAccounts {
		finding := AccountFinding{Component: account.Component, Email: account.Email}
		_, err := cloud.GetServiceAccountByEmail(ctx, account.Email)
		switch {
		case err == nil:
			finding.Status = ResourceExistsUnowned
		case isNotFoundError(err):
			finding.Status = ResourceCreate
		default:
			finding.Status = ResourceExistsUnowned
			preview.block(fmt.Sprintf("reading service account %s: %v", account.Email, err))
		}
		preview.Accounts = append(preview.Accounts, finding)
	}
}

// checkFederation classifies the planned WIF pool and provider. A provider
// with a different issuer is a collision; a deleted pool is a tombstone.
func (o *PreviewOptions) checkFederation(ctx context.Context, preview *Preview, cloud previewClient, rendered *plan.Plan) {
	poolResource := fmt.Sprintf("projects/%s/locations/global/workloadIdentityPools/%s", preview.ProjectID, rendered.WorkloadIdentityPool)
	pool, err := cloud.GetWorkloadIdentityPool(ctx, poolResource)
	switch {
	case err == nil && pool != nil && pool.State == "DELETED":
		preview.Pool = PoolFinding{ID: rendered.WorkloadIdentityPool, Status: ResourceTombstone}
		preview.block(fmt.Sprintf("workload identity pool %s is soft-deleted; deleted names stay reserved and are never undeleted automatically", rendered.WorkloadIdentityPool))
	case err == nil && pool != nil:
		preview.Pool = PoolFinding{ID: rendered.WorkloadIdentityPool, Status: ResourceExistsUnowned}
	case err == nil:
		preview.block("reading workload identity pool: unexpected empty response")
	case isNotFoundError(err):
		preview.Pool = PoolFinding{ID: rendered.WorkloadIdentityPool, Status: ResourceCreate}
	default:
		preview.block(fmt.Sprintf("reading workload identity pool: %v", err))
	}
	providerResource := fmt.Sprintf("%s/providers/%s", poolResource, rendered.WorkloadIdentityProvider.ID)
	provider, err := cloud.GetWorkloadIdentityProvider(ctx, providerResource)
	switch {
	case err == nil && provider != nil && provider.Oidc != nil && provider.Oidc.IssuerUri != rendered.OIDCIssuerURL:
		preview.Provider = ProviderFinding{ID: rendered.WorkloadIdentityProvider.ID, Status: ResourceCollision}
		preview.block(fmt.Sprintf("workload identity provider %s already exists with issuer %s; refusing to repoint trust", rendered.WorkloadIdentityProvider.ID, provider.Oidc.IssuerUri))
	case err == nil && provider != nil && provider.State == "DELETED":
		preview.Provider = ProviderFinding{ID: rendered.WorkloadIdentityProvider.ID, Status: ResourceTombstone}
		preview.block(fmt.Sprintf("workload identity provider %s is soft-deleted; deleted names stay reserved and are never undeleted automatically — choose a different infra ID", rendered.WorkloadIdentityProvider.ID))
	case err == nil && provider != nil:
		preview.Provider = ProviderFinding{ID: rendered.WorkloadIdentityProvider.ID, Status: ResourceExistsUnowned}
	case err == nil:
		preview.block("reading workload identity provider: unexpected empty response")
	case isNotFoundError(err):
		preview.Provider = ProviderFinding{ID: rendered.WorkloadIdentityProvider.ID, Status: ResourceCreate}
	default:
		preview.block(fmt.Sprintf("reading workload identity provider: %v", err))
	}
}

// checkPermissions verifies every planned permission is testable on the
// project and supported in custom roles. Omission of the custom-role support
// level means SUPPORTED; NOT_SUPPORTED, untestable and disabled-API
// permissions are refused. TESTING permissions are recorded as warnings, not
// blockers: the published catalog contract is the deliberate policy that
// justifies using them, and GCP accepts them in custom roles.
func (o *PreviewOptions) checkPermissions(ctx context.Context, preview *Preview, cloud previewClient, rendered *plan.Plan) {
	testable, err := cloud.QueryTestablePermissions(ctx)
	if err != nil {
		preview.block(fmt.Sprintf("querying testable permissions: %v", err))
		return
	}
	unique := map[string]bool{}
	for _, role := range rendered.CustomRoles {
		for _, name := range role.Permissions {
			unique[name] = true
		}
	}
	names := make([]string, 0, len(unique))
	for name := range unique {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		permission, found := testable[name]
		switch {
		case !found:
			preview.block(fmt.Sprintf("permission %s is not testable on this project; it cannot be granted in a custom role", name))
			preview.Permissions = append(preview.Permissions, PermissionFinding{Name: name, Support: "UNTESTABLE"})
		case permission.ApiDisabled:
			preview.block(fmt.Sprintf("permission %s belongs to a disabled Google Cloud API; enable the owning service first", name))
			preview.Permissions = append(preview.Permissions, PermissionFinding{Name: name, Support: "API-DISABLED"})
		default:
			support := string(gcpiam.CustomRoleSupport(permission))
			switch support {
			case string(gcpiam.PermissionNotSupported):
				preview.block(fmt.Sprintf("permission %s is not supported in custom roles", name))
			case string(gcpiam.PermissionTesting):
				preview.warn(fmt.Sprintf("permission %s is in TESTING custom-role support (Google may change it); the catalog contract pins it, so the run proceeds", name))
			case string(gcpiam.PermissionUnknown):
				preview.block(fmt.Sprintf("permission %s has unknown custom-role support level %q; refusing to grant an unclassifiable permission", name, permission.CustomRolesSupportLevel))
			}
			preview.Permissions = append(preview.Permissions, PermissionFinding{Name: name, Support: support})
		}
	}
}

// block records one blocking condition.
func (p *Preview) block(reason string) {
	p.Blocking = append(p.Blocking, reason)
}

// warn records one non-blocking condition the operator should see.
func (p *Preview) warn(reason string) {
	p.Warnings = append(p.Warnings, reason)
}

// roleID extracts the short role ID from a full resource name.
func roleID(name string) string {
	for i := len(name) - 1; i >= 0; i-- {
		if name[i] == '/' {
			return name[i+1:]
		}
	}
	return name
}

// permissionSetsEqual compares permission sets independent of order.
func permissionSetsEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	sorted := make(map[string]int, len(a))
	for _, permission := range a {
		sorted[permission]++
	}
	for _, permission := range b {
		sorted[permission]--
	}
	for _, count := range sorted {
		if count != 0 {
			return false
		}
	}
	return true
}
