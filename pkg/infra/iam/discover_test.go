package iam

import (
	"context"
	"fmt"
	"testing"

	"github.com/openshift-online/gcp-hcp-ctl/pkg/infra/iam/plan"
	cloudresourcemanager "google.golang.org/api/cloudresourcemanager/v1"
	iamv1 "google.golang.org/api/iam/v1"
)

// fakeDiscoverCloud is the discovery read seam fake.
type fakeDiscoverCloud struct {
	projectNumber   int64
	roles           []*iamv1.Role
	accounts        []*iamv1.ServiceAccount
	pools           []*iamv1.WorkloadIdentityPool
	providers       map[string][]*iamv1.WorkloadIdentityPoolProvider
	projectPolicy   *cloudresourcemanager.Policy
	accountPolicies map[string]*iamv1.Policy
}

func (f *fakeDiscoverCloud) GetProjectNumber(context.Context) (int64, error) {
	return f.projectNumber, nil
}

func (f *fakeDiscoverCloud) ListProjectRoles(context.Context) ([]*iamv1.Role, error) {
	return f.roles, nil
}

func (f *fakeDiscoverCloud) ListServiceAccounts(context.Context) ([]*iamv1.ServiceAccount, error) {
	return f.accounts, nil
}

func (f *fakeDiscoverCloud) ListWorkloadIdentityPools(context.Context) ([]*iamv1.WorkloadIdentityPool, error) {
	return f.pools, nil
}

func (f *fakeDiscoverCloud) ListWorkloadIdentityProviders(_ context.Context, poolResource string) ([]*iamv1.WorkloadIdentityPoolProvider, error) {
	return f.providers[poolResource], nil
}

func (f *fakeDiscoverCloud) GetProjectIAMPolicy(context.Context) (*cloudresourcemanager.Policy, error) {
	return f.projectPolicy, nil
}

func (f *fakeDiscoverCloud) GetServiceAccountIAMPolicy(_ context.Context, resource string) (*iamv1.Policy, error) {
	return f.accountPolicies[resource], nil
}

// discoverCloudFromRender builds the discovery cloud holding exactly one
// installation's rendered resources, a sibling installation's worker grant,
// and a prefix-collision installation's resources.
func discoverCloudFromRender(t *testing.T, rendered *plan.Plan, projectID string) *fakeDiscoverCloud {
	t.Helper()
	cloud := &fakeDiscoverCloud{
		projectNumber:   123456789,
		providers:       map[string][]*iamv1.WorkloadIdentityPoolProvider{},
		projectPolicy:   &cloudresourcemanager.Policy{},
		accountPolicies: map[string]*iamv1.Policy{},
	}
	for _, role := range rendered.CustomRoles {
		cloud.roles = append(cloud.roles, &iamv1.Role{
			Name:                fmt.Sprintf("projects/%s/roles/%s", projectID, role.ID),
			IncludedPermissions: role.Permissions,
			Etag:                "e",
		})
		cloud.projectPolicy.Bindings = append(cloud.projectPolicy.Bindings, &cloudresourcemanager.Binding{
			Role:    fmt.Sprintf("projects/%s/roles/%s", projectID, role.ID),
			Members: []string{"serviceAccount:" + rendered.ServiceAccounts[0].Email},
		})
	}
	cloud.roles = append(cloud.roles,
		// A soft-deleted role of this installation: listed, not torn down.
		&iamv1.Role{Name: fmt.Sprintf("projects/%s/roles/hcp_%s_gone", projectID, hexEncodeInfraID(rendered.InfraID)), Deleted: true},
		// A foreign role.
		&iamv1.Role{Name: fmt.Sprintf("projects/%s/roles/foreign_role", projectID)},
	)
	for _, account := range rendered.ServiceAccounts {
		cloud.accounts = append(cloud.accounts, &iamv1.ServiceAccount{Email: account.Email, UniqueId: "u-" + account.Email})
	}
	cloud.accounts = append(cloud.accounts,
		// The shared worker account: in the list, never a teardown target.
		&iamv1.ServiceAccount{Email: "123456789-compute@developer.gserviceaccount.com", UniqueId: "worker"},
		// A prefix-collision installation's account (infra "abcd").
		&iamv1.ServiceAccount{Email: "abcd-cloud-controller@" + projectID + ".iam.gserviceaccount.com", UniqueId: "sibling"},
	)
	poolName := fmt.Sprintf("projects/%s/locations/global/workloadIdentityPools/%s", projectID, rendered.WorkloadIdentityPool)
	cloud.pools = []*iamv1.WorkloadIdentityPool{
		{Name: poolName, State: "ACTIVE"},
		// A prefix-collision installation's pool (infra "abcd").
		{Name: fmt.Sprintf("projects/%s/locations/global/workloadIdentityPools/abcd-wi-pool", projectID), State: "ACTIVE"},
	}
	cloud.providers[poolName] = []*iamv1.WorkloadIdentityPoolProvider{
		{Name: poolName + "/providers/" + rendered.WorkloadIdentityProvider.ID, State: "ACTIVE"},
		{Name: poolName + "/providers/retired", State: "DELETED"},
	}
	// The worker policy: this installation's accounts plus a sibling
	// installation's account hold actAs.
	workerResource := fmt.Sprintf("projects/%s/serviceAccounts/%s", projectID, "123456789-compute@developer.gserviceaccount.com")
	workerMembers := []string{"serviceAccount:" + rendered.ServiceAccounts[0].Email, "serviceAccount:other-cloud-controller@" + projectID + ".iam.gserviceaccount.com"}
	cloud.accountPolicies[workerResource] = &iamv1.Policy{Bindings: []*iamv1.Binding{{
		Role:    workerActAsRole,
		Members: workerMembers,
	}}}
	return cloud
}

// TestDiscoverTeardown checks the namespace closure finds exactly one
// installation's resources: its roles (tombstones listed separately),
// accounts, pool and live providers, the project bindings on its roles, and
// only its own members on the shared worker account.
func TestDiscoverTeardown(t *testing.T) {
	_, _, rendered := verifyFixture(t)
	cloud := discoverCloudFromRender(t, rendered, "test-project")

	manifest, err := DiscoverTeardown(t.Context(), cloud, "test-project", rendered.InfraID)
	if err != nil {
		t.Fatal(err)
	}
	if manifest.Empty() {
		t.Fatal("manifest is empty")
	}
	if manifest.ProjectNumber != "123456789" || manifest.WorkerServiceAccount != "123456789-compute@developer.gserviceaccount.com" {
		t.Fatalf("manifest header: %+v", manifest)
	}
	if len(manifest.Roles) != len(rendered.CustomRoles) {
		t.Fatalf("roles = %v, want the %d rendered roles", manifest.Roles, len(rendered.CustomRoles))
	}
	for _, role := range rendered.CustomRoles {
		found := false
		for _, id := range manifest.Roles {
			if id == role.ID {
				found = true
			}
		}
		if !found {
			t.Fatalf("role %s not discovered", role.ID)
		}
	}
	if len(manifest.TombstonedRoles) != 1 || manifest.TombstonedRoles[0] != "hcp_"+hexEncodeInfraID(rendered.InfraID)+"_gone" {
		t.Fatalf("tombstoned roles = %v", manifest.TombstonedRoles)
	}
	if len(manifest.ServiceAccounts) != len(rendered.ServiceAccounts) {
		t.Fatalf("accounts = %v, want the %d rendered accounts", manifest.ServiceAccounts, len(rendered.ServiceAccounts))
	}
	if len(manifest.Pools) != 1 || manifest.Pools[0].ID != rendered.WorkloadIdentityPool {
		t.Fatalf("pools = %+v", manifest.Pools)
	}
	if len(manifest.Pools[0].Providers) != 1 || manifest.Pools[0].Providers[0] != rendered.WorkloadIdentityProvider.ID {
		t.Fatalf("providers = %v", manifest.Pools[0].Providers)
	}
	if len(manifest.ProjectBindings) != len(rendered.CustomRoles) {
		t.Fatalf("project bindings = %+v", manifest.ProjectBindings)
	}
	// Only this installation's member on the shared worker account; the
	// sibling installation's member stays.
	if len(manifest.WorkerGrantMembers) != 1 || manifest.WorkerGrantMembers[0] != "serviceAccount:"+rendered.ServiceAccounts[0].Email {
		t.Fatalf("worker members = %v", manifest.WorkerGrantMembers)
	}
}

// TestDiscoverTeardownPrefixSafety checks an installation whose infra ID is
// a prefix of another's ("abc" vs "abcd") never matches the other's
// resources, and that the project domain never matches by infra ID.
func TestDiscoverTeardownPrefixSafety(t *testing.T) {
	_, _, rendered := verifyFixture(t)
	cloud := discoverCloudFromRender(t, rendered, "test-project")

	// Discover the prefix installation "ab": "abc" resources must not match
	// because the identifier continues with a hex or alphanumeric character.
	manifest, err := DiscoverTeardown(t.Context(), cloud, "test-project", "ab")
	if err != nil {
		t.Fatal(err)
	}
	if !manifest.Empty() {
		t.Fatalf("prefix installation matched foreign resources: %+v", manifest)
	}
}

// TestDiscoverTeardownEmpty checks a clean project yields an empty manifest.
func TestDiscoverTeardownEmpty(t *testing.T) {
	workerResource := "projects/test-project/serviceAccounts/123456789-compute@developer.gserviceaccount.com"
	cloud := &fakeDiscoverCloud{
		projectNumber: 123456789,
		roles:         []*iamv1.Role{{Name: "projects/test-project/roles/foreign"}},
		accounts:      []*iamv1.ServiceAccount{{Email: "unrelated@test-project.iam.gserviceaccount.com"}},
		projectPolicy: &cloudresourcemanager.Policy{},
		accountPolicies: map[string]*iamv1.Policy{
			workerResource: {},
		},
	}
	manifest, err := DiscoverTeardown(t.Context(), cloud, "test-project", "abc")
	if err != nil {
		t.Fatal(err)
	}
	if !manifest.Empty() {
		t.Fatalf("manifest = %+v, want empty", manifest)
	}
}

// TestDiscoverTeardownWorkerGone checks a missing worker service account
// (its grants vanished with it) does not stop discovery.
func TestDiscoverTeardownWorkerGone(t *testing.T) {
	_, _, rendered := verifyFixture(t)
	cloud := discoverCloudFromRender(t, rendered, "test-project")
	workerResource := "projects/test-project/serviceAccounts/123456789-compute@developer.gserviceaccount.com"
	delete(cloud.accountPolicies, workerResource)

	manifest, err := DiscoverTeardown(t.Context(), cloud, "test-project", rendered.InfraID)
	if err != nil {
		t.Fatal(err)
	}
	if len(manifest.WorkerGrantMembers) != 0 {
		t.Fatalf("worker members = %v, want none", manifest.WorkerGrantMembers)
	}
	if len(manifest.Roles) == 0 {
		t.Fatal("roles not discovered")
	}
}

// TestContainsBounded checks the boundary matcher directly.
func TestContainsBounded(t *testing.T) {
	tests := []struct {
		identifier string
		marker     string
		hex        bool
		want       bool
	}{
		{identifier: "hcp_616263_role", marker: "616263", hex: true, want: true},
		{identifier: "hcp_61626364_role", marker: "616263", hex: true, want: false},
		{identifier: "616263", marker: "616263", hex: true, want: true},
		{identifier: "x616263", marker: "616263", hex: true, want: true},
		{identifier: "abc-cloud-controller", marker: "abc", hex: false, want: true},
		{identifier: "abcd-cloud-controller", marker: "abc", hex: false, want: false},
		{identifier: "abc", marker: "abc", hex: false, want: true},
		{identifier: "abc-wi-pool", marker: "abc", hex: false, want: true},
		{identifier: "", marker: "abc", hex: false, want: false},
	}
	for _, tt := range tests {
		delimiter := isAlnum
		if tt.hex {
			delimiter = isHexDigit
		}
		if got := containsBounded(tt.identifier, tt.marker, delimiter); got != tt.want {
			t.Errorf("containsBounded(%q, %q) = %v, want %v", tt.identifier, tt.marker, got, tt.want)
		}
	}
}
