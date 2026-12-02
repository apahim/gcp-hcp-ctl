package iam

import (
	"context"
	"fmt"
	"sort"
	"strings"

	cloudresourcemanager "google.golang.org/api/cloudresourcemanager/v1"
	iamv1 "google.golang.org/api/iam/v1"
)

// workerActAsRole is the fixed role the planner grants component accounts
// on the exact worker service account.
const workerActAsRole = "roles/iam.serviceAccountUser"

// discoverClient is the read seam of teardown discovery: everything the
// namespace closure needs, nothing else. *gcpiam.Client is the only
// production implementation.
type discoverClient interface {
	GetProjectNumber(ctx context.Context) (int64, error)
	ListProjectRoles(ctx context.Context) ([]*iamv1.Role, error)
	ListServiceAccounts(ctx context.Context) ([]*iamv1.ServiceAccount, error)
	ListWorkloadIdentityPools(ctx context.Context) ([]*iamv1.WorkloadIdentityPool, error)
	ListWorkloadIdentityProviders(ctx context.Context, poolResource string) ([]*iamv1.WorkloadIdentityPoolProvider, error)
	GetProjectIAMPolicy(ctx context.Context) (*cloudresourcemanager.Policy, error)
	GetServiceAccountIAMPolicy(ctx context.Context, resource string) (*iamv1.Policy, error)
}

// PoolTeardown is one discovered workload identity pool and its providers.
type PoolTeardown struct {
	// ID is the pool identifier.
	ID string `json:"id"`
	// Providers are the provider identifiers under the pool.
	Providers []string `json:"providers"`
}

// BindingTeardown is one project-scoped binding on an installation role,
// removed wholesale with the role.
type BindingTeardown struct {
	// Role is the full role resource name.
	Role string `json:"role"`
	// Members are the bound principals.
	Members []string `json:"members"`
}

// TeardownManifest is the complete found set of one installation's IAM in
// the project: everything the namespace closure identifies, before any
// removal. It is the confirmation document — the customer sees exactly
// this list and confirms before anything is deleted.
type TeardownManifest struct {
	// ProjectID is the customer project.
	ProjectID string `json:"projectId"`
	// ProjectNumber is the customer project number.
	ProjectNumber string `json:"projectNumber"`
	// InfraID is the installation identifier.
	InfraID string `json:"infraId"`
	// WorkerServiceAccount is the exact default Compute worker account; it
	// is never deleted, only stripped of this installation's members.
	WorkerServiceAccount string `json:"workerServiceAccount"`
	// Roles are the installation's live custom-role IDs.
	Roles []string `json:"customRoles"`
	// TombstonedRoles are the installation's soft-deleted custom-role IDs;
	// already deleted, listed for visibility only.
	TombstonedRoles []string `json:"tombstonedCustomRoles,omitempty"`
	// ServiceAccounts are the installation's component account emails.
	ServiceAccounts []string `json:"serviceAccounts"`
	// Pools are the installation's workload identity pools and providers.
	Pools []PoolTeardown `json:"workloadIdentityPools"`
	// ProjectBindings are the project-policy bindings held by the
	// installation's roles; they are removed with the roles.
	ProjectBindings []BindingTeardown `json:"projectBindings"`
	// WorkerGrantMembers are this installation's members on the shared
	// worker service account's actAs binding; siblings' members stay.
	WorkerGrantMembers []string `json:"workerGrantMembers"`
}

// Empty reports whether the manifest found nothing to remove.
func (m *TeardownManifest) Empty() bool {
	return len(m.Roles) == 0 && len(m.TombstonedRoles) == 0 &&
		len(m.ServiceAccounts) == 0 && len(m.Pools) == 0 &&
		len(m.ProjectBindings) == 0 && len(m.WorkerGrantMembers) == 0
}

// DiscoverTeardown finds every IAM resource attributable to one
// installation in the project, from the infra ID alone. Destroy is
// CR-less by design: the control plane needs this IAM to tear down its own
// resources, so the cluster (and its CR) is always gone by the time
// teardown runs. The installation's namespace is the closure:
//
//   - custom roles whose ID embeds the hex-encoded infra ID,
//   - service accounts, pools and providers whose identifier embeds the
//     infra ID,
//   - project-policy bindings on those roles,
//   - this installation's members on the shared worker account.
//
// The name namespace is a matcher, not proof of ownership — proof is the
// customer's explicit confirmation of this manifest. Matching is therefore
// boundary-aware: the infra ID (or its hex encoding) must be delimited by
// non-identifier characters, so an installation whose infra ID is a prefix
// of another's ("abc" vs "abcd") never matches the other's resources.
func DiscoverTeardown(ctx context.Context, cloud discoverClient, projectID, infraID string) (*TeardownManifest, error) {
	projectNumber, err := cloud.GetProjectNumber(ctx)
	if err != nil {
		return nil, fmt.Errorf("reading project number: %w", err)
	}
	manifest := &TeardownManifest{
		ProjectID:            projectID,
		ProjectNumber:        fmt.Sprintf("%d", projectNumber),
		InfraID:              infraID,
		WorkerServiceAccount: fmt.Sprintf("%d-compute@developer.gserviceaccount.com", projectNumber),
	}

	roles, err := cloud.ListProjectRoles(ctx)
	if err != nil {
		return nil, fmt.Errorf("listing project custom roles: %w", err)
	}
	for _, role := range roles {
		id := roleID(role.Name)
		if !containsBounded(id, hexEncodeInfraID(infraID), isHexDigit) {
			continue
		}
		if role.Deleted {
			manifest.TombstonedRoles = append(manifest.TombstonedRoles, id)
		} else {
			manifest.Roles = append(manifest.Roles, id)
		}
	}

	accounts, err := cloud.ListServiceAccounts(ctx)
	if err != nil {
		return nil, fmt.Errorf("listing project service accounts: %w", err)
	}
	roleSet := make(map[string]bool, len(manifest.Roles))
	for _, id := range manifest.Roles {
		roleSet[id] = true
	}
	accountSet := map[string]bool{}
	for _, account := range accounts {
		local := account.Email
		if at := strings.IndexByte(account.Email, '@'); at > 0 {
			local = account.Email[:at]
		}
		if !containsBounded(local, infraID, isAlnum) {
			continue
		}
		manifest.ServiceAccounts = append(manifest.ServiceAccounts, account.Email)
		accountSet[account.Email] = true
	}

	pools, err := cloud.ListWorkloadIdentityPools(ctx)
	if err != nil {
		return nil, fmt.Errorf("listing workload identity pools: %w", err)
	}
	for _, pool := range pools {
		if pool.State == "DELETED" {
			// A soft-deleted pool is already gone; its name stays reserved.
			continue
		}
		if !containsBounded(resourceID(pool.Name), infraID, isAlnum) {
			continue
		}
		teardown := PoolTeardown{ID: resourceID(pool.Name)}
		providers, err := cloud.ListWorkloadIdentityProviders(ctx, pool.Name)
		if err != nil {
			return nil, fmt.Errorf("listing providers under pool %s: %w", teardown.ID, err)
		}
		for _, provider := range providers {
			if provider.State != "DELETED" {
				teardown.Providers = append(teardown.Providers, resourceID(provider.Name))
			}
		}
		sort.Strings(teardown.Providers)
		manifest.Pools = append(manifest.Pools, teardown)
	}

	policy, err := cloud.GetProjectIAMPolicy(ctx)
	if err != nil {
		return nil, fmt.Errorf("reading project IAM policy: %w", err)
	}
	for _, binding := range policy.Bindings {
		if !roleSet[roleID(binding.Role)] {
			continue
		}
		manifest.ProjectBindings = append(manifest.ProjectBindings, BindingTeardown{
			Role:    binding.Role,
			Members: append([]string{}, binding.Members...),
		})
	}

	// The shared worker account: strip only this installation's members —
	// the discovered component accounts holding actAs on it. Sibling
	// installations' members are out of scope and untouched. The worker
	// account may already be gone (Compute API never enabled, or the
	// project default replaced); its grants vanished with it.
	workerPolicy, err := cloud.GetServiceAccountIAMPolicy(ctx, fmt.Sprintf("projects/%s/serviceAccounts/%s", projectID, manifest.WorkerServiceAccount))
	if err != nil && !isNotFoundError(err) {
		return nil, fmt.Errorf("reading worker service-account IAM policy: %w", err)
	}
	if workerPolicy != nil {
		for _, binding := range workerPolicy.Bindings {
			if binding.Role != workerActAsRole {
				continue
			}
			for _, member := range binding.Members {
				email := strings.TrimPrefix(member, "serviceAccount:")
				if accountSet[email] {
					manifest.WorkerGrantMembers = append(manifest.WorkerGrantMembers, member)
				}
			}
		}
	}

	sort.Strings(manifest.Roles)
	sort.Strings(manifest.TombstonedRoles)
	sort.Strings(manifest.ServiceAccounts)
	sort.Strings(manifest.WorkerGrantMembers)
	return manifest, nil
}

// containsBounded reports whether identifier contains the marker as a
// whole segment: at least one occurrence must be preceded and followed by
// a character outside the delimiter class (or the identifier's boundary).
// A prefix installation ("abc" vs "abcd") therefore never matches another
// installation's resources.
func containsBounded(identifier, marker string, isDelimiter func(byte) bool) bool {
	if marker == "" {
		return false
	}
	for at := 0; at+len(marker) <= len(identifier); at++ {
		if identifier[at:at+len(marker)] != marker {
			continue
		}
		before := at == 0 || !isDelimiter(identifier[at-1])
		after := at+len(marker) == len(identifier) || !isDelimiter(identifier[at+len(marker)])
		if before && after {
			return true
		}
	}
	return false
}

// isAlnum reports whether the byte is a lowercase identifier character.
func isAlnum(b byte) bool { return (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') }

// isHexDigit reports whether the byte is a hexadecimal digit.
func isHexDigit(b byte) bool { return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') }

// resourceID extracts the final path segment of a full resource name.
func resourceID(name string) string {
	if at := strings.LastIndexByte(name, '/'); at >= 0 {
		return name[at+1:]
	}
	return name
}

// hexEncodeInfraID renders the infra ID as hexadecimal bytes, matching the
// planner's role-identifier encoding.
func hexEncodeInfraID(infraID string) string {
	const hexDigits = "0123456789abcdef"
	out := make([]byte, 0, len(infraID)*2)
	for i := 0; i < len(infraID); i++ {
		out = append(out, hexDigits[infraID[i]>>4], hexDigits[infraID[i]&0x0f])
	}
	return string(out)
}
