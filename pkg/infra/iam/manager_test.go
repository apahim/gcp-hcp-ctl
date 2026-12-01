package iam

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/go-logr/logr"
	"google.golang.org/api/cloudresourcemanager/v1"
	"google.golang.org/api/googleapi"
	iamapi "google.golang.org/api/iam/v1"

	gcpiam "github.com/openshift-online/gcp-hcp-ctl/pkg/gcp/iam"
)

func TestManagerFormatServiceAccountMethods(t *testing.T) {
	m := &Manager{
		projectID: "test-project",
		infraID:   "test-infra",
		logger:    logr.Discard(),
	}

	tests := []struct {
		name     string
		method   func(string) string
		arg      string
		expected string
	}{
		{
			name:     "When formatServiceAccountEmail is called it should return correct email",
			method:   m.formatServiceAccountEmail,
			arg:      "nodepool-mgmt",
			expected: "test-infra-nodepool-mgmt@test-project.iam.gserviceaccount.com",
		},
		{
			name:     "When formatServiceAccountResource is called it should return correct resource path",
			method:   m.formatServiceAccountResource,
			arg:      "test-infra-nodepool-mgmt@test-project.iam.gserviceaccount.com",
			expected: "projects/test-project/serviceAccounts/test-infra-nodepool-mgmt@test-project.iam.gserviceaccount.com",
		},
		{
			name:     "When formatServiceAccountMember is called it should return correct member format",
			method:   m.formatServiceAccountMember,
			arg:      "test-infra-nodepool-mgmt@test-project.iam.gserviceaccount.com",
			expected: "serviceAccount:test-infra-nodepool-mgmt@test-project.iam.gserviceaccount.com",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := tt.method(tt.arg)
			if got != tt.expected {
				t.Errorf("expected %q, got %q", tt.expected, got)
			}
		})
	}
}

func TestAddProjectPolicyMember(t *testing.T) {
	tests := []struct {
		name           string
		policy         *cloudresourcemanager.Policy
		role           string
		member         string
		expectedResult bool
		expectedCount  int
	}{
		{
			name: "When member does not exist in role it should add member and return true",
			policy: &cloudresourcemanager.Policy{
				Bindings: []*cloudresourcemanager.Binding{
					{
						Role:    "roles/compute.admin",
						Members: []string{"serviceAccount:existing@project.iam.gserviceaccount.com"},
					},
				},
			},
			role:           "roles/compute.admin",
			member:         "serviceAccount:new@project.iam.gserviceaccount.com",
			expectedResult: true,
			expectedCount:  2,
		},
		{
			name: "When member already exists in role it should return false",
			policy: &cloudresourcemanager.Policy{
				Bindings: []*cloudresourcemanager.Binding{
					{
						Role:    "roles/compute.admin",
						Members: []string{"serviceAccount:existing@project.iam.gserviceaccount.com"},
					},
				},
			},
			role:           "roles/compute.admin",
			member:         "serviceAccount:existing@project.iam.gserviceaccount.com",
			expectedResult: false,
			expectedCount:  1,
		},
		{
			name: "When role does not exist it should create new binding and return true",
			policy: &cloudresourcemanager.Policy{
				Bindings: []*cloudresourcemanager.Binding{},
			},
			role:           "roles/compute.admin",
			member:         "serviceAccount:new@project.iam.gserviceaccount.com",
			expectedResult: true,
			expectedCount:  1,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := gcpiam.AddProjectPolicyMember(tt.policy, tt.role, tt.member)
			if got != tt.expectedResult {
				t.Errorf("expected %v, got %v", tt.expectedResult, got)
			}
			for _, binding := range tt.policy.Bindings {
				if binding.Role == tt.role {
					if len(binding.Members) != tt.expectedCount {
						t.Errorf("expected %d members, got %d", tt.expectedCount, len(binding.Members))
					}
					break
				}
			}
		})
	}
}

func TestRemoveProjectPolicyMember(t *testing.T) {
	tests := []struct {
		name           string
		policy         *cloudresourcemanager.Policy
		role           string
		member         string
		expectedResult bool
		expectedCount  int
	}{
		{
			name: "When member exists in role it should remove member and return true",
			policy: &cloudresourcemanager.Policy{
				Bindings: []*cloudresourcemanager.Binding{
					{
						Role: "roles/compute.admin",
						Members: []string{
							"serviceAccount:keep@project.iam.gserviceaccount.com",
							"serviceAccount:remove@project.iam.gserviceaccount.com",
						},
					},
				},
			},
			role:           "roles/compute.admin",
			member:         "serviceAccount:remove@project.iam.gserviceaccount.com",
			expectedResult: true,
			expectedCount:  1,
		},
		{
			name: "When member does not exist in role it should return false",
			policy: &cloudresourcemanager.Policy{
				Bindings: []*cloudresourcemanager.Binding{
					{
						Role:    "roles/compute.admin",
						Members: []string{"serviceAccount:existing@project.iam.gserviceaccount.com"},
					},
				},
			},
			role:           "roles/compute.admin",
			member:         "serviceAccount:nonexistent@project.iam.gserviceaccount.com",
			expectedResult: false,
			expectedCount:  1,
		},
		{
			name: "When role does not exist it should return false",
			policy: &cloudresourcemanager.Policy{
				Bindings: []*cloudresourcemanager.Binding{},
			},
			role:           "roles/compute.admin",
			member:         "serviceAccount:any@project.iam.gserviceaccount.com",
			expectedResult: false,
			expectedCount:  0,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := gcpiam.RemoveProjectPolicyMember(tt.policy, tt.role, tt.member)
			if got != tt.expectedResult {
				t.Errorf("expected %v, got %v", tt.expectedResult, got)
			}
			for _, binding := range tt.policy.Bindings {
				if binding.Role == tt.role {
					if len(binding.Members) != tt.expectedCount {
						t.Errorf("expected %d members, got %d", tt.expectedCount, len(binding.Members))
					}
					break
				}
			}
		})
	}
}

func TestAddServiceAccountPolicyMember(t *testing.T) {
	tests := []struct {
		name           string
		policy         *iamapi.Policy
		role           string
		member         string
		expectedResult bool
		expectedCount  int
	}{
		{
			name: "When member does not exist in role it should add member and return true",
			policy: &iamapi.Policy{
				Bindings: []*iamapi.Binding{
					{
						Role:    "roles/iam.workloadIdentityUser",
						Members: []string{"principal://existing"},
					},
				},
			},
			role:           "roles/iam.workloadIdentityUser",
			member:         "principal://new",
			expectedResult: true,
			expectedCount:  2,
		},
		{
			name: "When member already exists in role it should return false",
			policy: &iamapi.Policy{
				Bindings: []*iamapi.Binding{
					{
						Role:    "roles/iam.workloadIdentityUser",
						Members: []string{"principal://existing"},
					},
				},
			},
			role:           "roles/iam.workloadIdentityUser",
			member:         "principal://existing",
			expectedResult: false,
			expectedCount:  1,
		},
		{
			name: "When role does not exist it should create new binding and return true",
			policy: &iamapi.Policy{
				Bindings: []*iamapi.Binding{},
			},
			role:           "roles/iam.workloadIdentityUser",
			member:         "principal://new",
			expectedResult: true,
			expectedCount:  1,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := gcpiam.AddServiceAccountPolicyMember(tt.policy, tt.role, tt.member)
			if got != tt.expectedResult {
				t.Errorf("expected %v, got %v", tt.expectedResult, got)
			}
			for _, binding := range tt.policy.Bindings {
				if binding.Role == tt.role {
					if len(binding.Members) != tt.expectedCount {
						t.Errorf("expected %d members, got %d", tt.expectedCount, len(binding.Members))
					}
					break
				}
			}
		})
	}
}

func TestLoadServiceAccountDefinitions(t *testing.T) {
	t.Run("When loading embedded default configuration it should return valid definitions", func(t *testing.T) {
		definitions, err := LoadServiceAccountDefinitions()
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(definitions) == 0 {
			t.Fatal("expected non-empty definitions")
		}

		for _, def := range definitions {
			if def.Name == "" {
				t.Error("expected Name to be non-empty")
			}
			if def.DisplayName == "" {
				t.Errorf("expected DisplayName to be non-empty for %s", def.Name)
			}
		}
	})

	t.Run("When loading cloud-network definition it should have roles populated", func(t *testing.T) {
		definitions, err := LoadServiceAccountDefinitions()
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		var cloudNetworkDef *ServiceAccountDefinition
		for i := range definitions {
			if definitions[i].Name == "cloud-network" {
				cloudNetworkDef = &definitions[i]
				break
			}
		}
		if cloudNetworkDef == nil {
			t.Fatal("expected to find cloud-network service account definition")
		}
		if len(cloudNetworkDef.Roles) == 0 {
			t.Error("expected cloud-network to have roles")
		}
	})

	t.Run("When loading image-registry definition it should have both operator and server K8s SAs", func(t *testing.T) {
		definitions, err := LoadServiceAccountDefinitions()
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		var imageRegistryDef *ServiceAccountDefinition
		for i := range definitions {
			if definitions[i].Name == "image-registry" {
				imageRegistryDef = &definitions[i]
				break
			}
		}
		if imageRegistryDef == nil {
			t.Fatal("expected to find image-registry service account definition")
		}
		if len(imageRegistryDef.K8sServiceAccounts) != 2 {
			t.Errorf("expected image-registry to have 2 K8s SA bindings, got %d", len(imageRegistryDef.K8sServiceAccounts))
		}
	})

	t.Run("When loading the optional ingress definition it should match the hypershift IAM bindings", func(t *testing.T) {
		definitions, err := LoadServiceAccountDefinitions()
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		var ingressDef *ServiceAccountDefinition
		for i := range definitions {
			if definitions[i].Name == IngressServiceAccountName {
				ingressDef = &definitions[i]
				break
			}
		}
		if ingressDef == nil {
			t.Fatalf("expected to find %s service account definition", IngressServiceAccountName)
		}
		if len(ingressDef.Roles) != 1 || ingressDef.Roles[0] != "roles/dns.admin" {
			t.Errorf("expected %s roles [roles/dns.admin], got %v", IngressServiceAccountName, ingressDef.Roles)
		}
		if len(ingressDef.K8sServiceAccounts) != 1 {
			t.Fatalf("expected 1 K8s SA binding, got %d", len(ingressDef.K8sServiceAccounts))
		}
		if got := ingressDef.K8sServiceAccounts[0]; got.Namespace != "openshift-ingress-operator" || got.Name != "ingress-operator" {
			t.Errorf("unexpected WIF binding %+v", got)
		}
	})
}

func TestIsTransientIAMError(t *testing.T) {
	tests := []struct {
		name     string
		err      error
		expected bool
	}{
		{
			name:     "When error is nil it should return false",
			err:      nil,
			expected: false,
		},
		{
			name:     "When error is a 429 rate limit error it should return true",
			err:      &googleapi.Error{Code: 429, Message: "A quota has been reached"},
			expected: true,
		},
		{
			name:     "When error is a 404 not found error it should return true",
			err:      &googleapi.Error{Code: 404, Message: "Not found"},
			expected: true,
		},
		{
			name:     "When error is a 403 permission error it should return true",
			err:      &googleapi.Error{Code: 403, Message: "Permission denied"},
			expected: true,
		},
		{
			name:     "When error is a 403 non-permission error it should return false",
			err:      &googleapi.Error{Code: 403, Message: "Forbidden"},
			expected: false,
		},
		{
			name:     "When error is a 409 concurrent policy change it should return true",
			err:      &googleapi.Error{Code: 409, Message: "There were concurrent policy changes. Please retry the whole read-modify-write with exponential backoff."},
			expected: true,
		},
		{
			name:     "When error is a 409 already exists it should return false",
			err:      &googleapi.Error{Code: 409, Message: "Already exists"},
			expected: false,
		},
		{
			name:     "When error is a 500 server error it should return false",
			err:      &googleapi.Error{Code: 500, Message: "Internal server error"},
			expected: false,
		},
		{
			name:     "When error is a non-googleapi error it should return false",
			err:      fmt.Errorf("some other error"),
			expected: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := isTransientIAMError(tt.err)
			if got != tt.expected {
				t.Errorf("expected %v, got %v", tt.expected, got)
			}
		})
	}
}

func TestIsNotFoundError(t *testing.T) {
	tests := []struct {
		name     string
		err      error
		expected bool
	}{
		{
			name:     "When error is nil it should return false",
			err:      nil,
			expected: false,
		},
		{
			name:     "When error is a 404 not found it should return true",
			err:      &googleapi.Error{Code: 404, Message: "Not found"},
			expected: true,
		},
		{
			name:     "When error is a 409 conflict it should return false",
			err:      &googleapi.Error{Code: 409, Message: "Already exists"},
			expected: false,
		},
		{
			name:     "When error is a non-googleapi error it should return false",
			err:      fmt.Errorf("some other error"),
			expected: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := isNotFoundError(tt.err)
			if got != tt.expected {
				t.Errorf("expected %v, got %v", tt.expected, got)
			}
		})
	}
}

func TestIsAlreadyExistsError(t *testing.T) {
	tests := []struct {
		name     string
		err      error
		expected bool
	}{
		{
			name:     "When error is nil it should return false",
			err:      nil,
			expected: false,
		},
		{
			name:     "When error is a 409 conflict it should return true",
			err:      &googleapi.Error{Code: 409, Message: "Already exists"},
			expected: true,
		},
		{
			name:     "When error is a 404 it should return false",
			err:      &googleapi.Error{Code: 404, Message: "Not found"},
			expected: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := isAlreadyExistsError(tt.err)
			if got != tt.expected {
				t.Errorf("expected %v, got %v", tt.expected, got)
			}
		})
	}
}

// fakeIAMClient is a destroy-only fake of the GCP IAM client: creation goes
// through the catalog-driven engine and has its own tests (apply_test.go).
type fakeIAMClient struct {
	deletedServiceAccounts []string
	deletedProviders       []string
	deletedPools           []string
	removedRoleMembers     map[string][]string
	removeRoleGrantsCalls  int

	removeRolesErr error
	deleteSAErr    func(resource string) error
	deleteProvErr  error
	deletePoolErr  error
}

func newFakeIAMClient() *fakeIAMClient {
	return &fakeIAMClient{
		removedRoleMembers: map[string][]string{},
	}
}

func (f *fakeIAMClient) DeleteWorkloadIdentityPool(_ context.Context, resource string) error {
	if f.deletePoolErr != nil {
		return f.deletePoolErr
	}
	f.deletedPools = append(f.deletedPools, resource)
	return nil
}

func (f *fakeIAMClient) DeleteWorkloadIdentityProvider(_ context.Context, resource string) error {
	if f.deleteProvErr != nil {
		return f.deleteProvErr
	}
	f.deletedProviders = append(f.deletedProviders, resource)
	return nil
}

func (f *fakeIAMClient) DeleteServiceAccount(_ context.Context, resource string) error {
	if f.deleteSAErr != nil {
		if err := f.deleteSAErr(resource); err != nil {
			return err
		}
	}
	f.deletedServiceAccounts = append(f.deletedServiceAccounts, resource)
	return nil
}

func (f *fakeIAMClient) RemoveProjectRoleGrants(_ context.Context, grants []gcpiam.ProjectRoleGrant) (map[string][]string, error) {
	f.removeRoleGrantsCalls++
	if f.removeRolesErr != nil {
		return nil, f.removeRolesErr
	}
	removed := make(map[string][]string, len(grants))
	for _, g := range grants {
		f.removedRoleMembers[g.Member] = append(f.removedRoleMembers[g.Member], g.Roles...)
		removed[g.Member] = append(removed[g.Member], g.Roles...)
	}
	return removed, nil
}

func newTestManager(client iamClient) *Manager {
	return &Manager{
		projectID: "test-project",
		infraID:   "test-infra",
		client:    client,
		logger:    logr.Discard(),
	}
}

func TestDeleteServiceAccounts(t *testing.T) {
	ingressResource := "projects/test-project/serviceAccounts/test-infra-ingress-op@test-project.iam.gserviceaccount.com"
	ingressMember := "serviceAccount:test-infra-ingress-op@test-project.iam.gserviceaccount.com"

	t.Run("When every account exists it should delete all of them including ingress", func(t *testing.T) {
		client := newFakeIAMClient()

		if err := newTestManager(client).DeleteServiceAccounts(context.Background()); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(client.deletedServiceAccounts) != 7 {
			t.Fatalf("expected 7 account deletions, got %d: %v", len(client.deletedServiceAccounts), client.deletedServiceAccounts)
		}
		if got := client.removedRoleMembers[ingressMember]; len(got) != 1 || got[0] != "roles/dns.admin" {
			t.Errorf("expected roles/dns.admin removal for the ingress account, got %v", got)
		}
	})

	t.Run("When the ingress account and its binding were never created it should succeed", func(t *testing.T) {
		client := newFakeIAMClient()
		client.deleteSAErr = func(resource string) error {
			if resource == ingressResource {
				return &googleapi.Error{Code: 404, Message: "not found"}
			}
			return nil
		}

		if err := newTestManager(client).DeleteServiceAccounts(context.Background()); err != nil {
			t.Fatalf("expected not-found for the ingress account to be tolerated, got %v", err)
		}
		if len(client.deletedServiceAccounts) != 6 {
			t.Errorf("expected 6 account deletions, got %d", len(client.deletedServiceAccounts))
		}
	})

	t.Run("When a role binding removal fails it should report the failure and still delete the account", func(t *testing.T) {
		client := newFakeIAMClient()
		client.removeRolesErr = &googleapi.Error{Code: 403, Message: "permission denied"}

		err := newTestManager(client).DeleteServiceAccounts(context.Background())
		if err == nil {
			t.Fatal("expected a teardown error when role removal fails")
		}
		if !strings.Contains(err.Error(), "failed to remove project role bindings") {
			t.Errorf("expected a role-binding error, got %v", err)
		}
		if len(client.deletedServiceAccounts) != 7 {
			t.Errorf("expected accounts to still be deleted, got %d deletions", len(client.deletedServiceAccounts))
		}
	})
}

func TestProjectRoleGrantsAreBatched(t *testing.T) {
	destroyClient := newFakeIAMClient()
	if err := newTestManager(destroyClient).DeleteServiceAccounts(context.Background()); err != nil {
		t.Fatalf("unexpected destroy error: %v", err)
	}
	if destroyClient.removeRoleGrantsCalls != 1 {
		t.Fatalf("expected one project IAM policy write for all removals, got %d", destroyClient.removeRoleGrantsCalls)
	}
	if len(destroyClient.removedRoleMembers) != 7 {
		t.Fatalf("expected removals for 7 accounts, got %d", len(destroyClient.removedRoleMembers))
	}
}
