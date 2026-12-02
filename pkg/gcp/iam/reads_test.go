package iam

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"google.golang.org/api/iam/v1"
	"google.golang.org/api/option"
)

// newReadsTestClient returns a Client pointed at a fake IAM API served by
// handler, following the pkg/gcp/services test pattern.
func newReadsTestClient(t *testing.T, handler http.HandlerFunc) *Client {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	client, err := NewClient(context.Background(), "test-project",
		option.WithEndpoint(server.URL),
		option.WithHTTPClient(server.Client()),
	)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	return client
}

// TestGetServiceAccountByEmail checks the wildcard-project lookup path and
// unique-ID capture.
func TestGetServiceAccountByEmail(t *testing.T) {
	client := newReadsTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/v1/projects/-/serviceAccounts/123456789-compute@developer.gserviceaccount.com" {
			t.Errorf("unexpected request: %s %s", r.Method, r.URL)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"name":"projects/test-project/serviceAccounts/123456789-compute@developer.gserviceaccount.com","email":"123456789-compute@developer.gserviceaccount.com","uniqueId":"104329786789876543210","displayName":"Default compute service account"}`)
	})
	account, err := client.GetServiceAccountByEmail(t.Context(), "123456789-compute@developer.gserviceaccount.com")
	if err != nil {
		t.Fatal(err)
	}
	if account.UniqueId != "104329786789876543210" || account.Email != "123456789-compute@developer.gserviceaccount.com" {
		t.Fatalf("account: %+v", account)
	}
}

// TestGetServiceAccountByEmailError checks auth wrapping on failures. GCP
// client errors are operator-facing and keep the underlying detail, unlike
// Platform API error normalization.
func TestGetServiceAccountByEmailError(t *testing.T) {
	client := newReadsTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		fmt.Fprint(w, `{"error":{"code":403,"message":"caller lacks permission"}}`)
	})
	_, err := client.GetServiceAccountByEmail(t.Context(), "missing@developer.gserviceaccount.com")
	if err == nil || !strings.Contains(err.Error(), "permission denied") || !strings.Contains(err.Error(), "getting service account missing@developer.gserviceaccount.com") {
		t.Fatalf("error: %v", err)
	}
}

// TestListProjectRoles checks FULL view, tombstone inclusion and pagination.
func TestListProjectRoles(t *testing.T) {
	calls := 0
	client := newReadsTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.Method != http.MethodGet || r.URL.Path != "/v1/projects/test-project/roles" {
			t.Errorf("unexpected request: %s %s", r.Method, r.URL)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if r.URL.Query().Get("view") != "FULL" {
			t.Errorf("view = %q, want FULL", r.URL.Query().Get("view"))
		}
		if r.URL.Query().Get("showDeleted") != "true" {
			t.Errorf("showDeleted = %q, want true", r.URL.Query().Get("showDeleted"))
		}
		want := ""
		if calls > 1 {
			want = "page-2"
			if got := r.URL.Query().Get("pageToken"); got != want {
				t.Errorf("pageToken = %q, want %q", got, want)
			}
		}
		w.Header().Set("Content-Type", "application/json")
		token := ""
		if calls == 1 {
			token = "page-2"
		}
		fmt.Fprintf(w, `{"roles":[{"name":"projects/test-project/roles/hcp_616263_r","title":"HCP abc r","includedPermissions":["p.get"],"etag":"etag-1","deleted":false},{"name":"projects/test-project/roles/tombstone","title":"Old","etag":"etag-2","deleted":true}],"nextPageToken":%q}`, token)
	})
	roles, err := client.ListProjectRoles(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if calls != 2 || len(roles) != 4 {
		t.Fatalf("calls=%d roles=%d, want 2 calls and 4 roles", calls, len(roles))
	}
	if roles[0].Name != "projects/test-project/roles/hcp_616263_r" || len(roles[0].IncludedPermissions) != 1 || roles[0].Etag != "etag-1" {
		t.Fatalf("role content: %+v", roles[0])
	}
	if !roles[1].Deleted {
		t.Fatalf("tombstone missing: %+v", roles[1])
	}
}

// TestGetProjectRole checks the single-role read path.
func TestGetProjectRole(t *testing.T) {
	client := newReadsTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/v1/projects/test-project/roles/hcp_616263_r" {
			t.Errorf("unexpected request: %s %s", r.Method, r.URL)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"name":"projects/test-project/roles/hcp_616263_r","title":"HCP abc r","includedPermissions":["p.get","p.list"],"etag":"etag-1","deleted":false}`)
	})
	role, err := client.GetProjectRole(t.Context(), "hcp_616263_r")
	if err != nil {
		t.Fatal(err)
	}
	if role.Etag != "etag-1" || len(role.IncludedPermissions) != 2 || role.Deleted {
		t.Fatalf("role: %+v", role)
	}
}

// TestQueryTestablePermissions checks the resource name, maximum page size,
// pagination and result keying.
func TestQueryTestablePermissions(t *testing.T) {
	calls := 0
	client := newReadsTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.Method != http.MethodPost || r.URL.Path != "/v1/permissions:queryTestablePermissions" {
			t.Errorf("unexpected request: %s %s", r.Method, r.URL)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		var request iam.QueryTestablePermissionsRequest
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Errorf("decoding request: %v", err)
		}
		if request.FullResourceName != "//cloudresourcemanager.googleapis.com/projects/test-project" {
			t.Errorf("resource = %q", request.FullResourceName)
		}
		if request.PageSize != 1000 {
			t.Errorf("page size = %d, want 1000", request.PageSize)
		}
		w.Header().Set("Content-Type", "application/json")
		if calls == 1 {
			if request.PageToken != "" {
				t.Errorf("unexpected initial page token %q", request.PageToken)
			}
			fmt.Fprint(w, `{"permissions":[{"name":"compute.instances.get","customRolesSupportLevel":"SUPPORTED"},{"name":"compute.instances.setServiceAccount","customRolesSupportLevel":"NOT_SUPPORTED"}],"nextPageToken":"next"}`)
			return
		}
		if request.PageToken != "next" {
			t.Errorf("page token = %q, want next", request.PageToken)
		}
		fmt.Fprint(w, `{"permissions":[{"name":"dns.resourceRecordSets.create","stage":"GA"},{"name":"secret.permissions.test","customRolesSupportLevel":"TESTING"}]}`)
	})
	permissions, err := client.QueryTestablePermissions(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if calls != 2 || len(permissions) != 4 {
		t.Fatalf("calls=%d permissions=%d", calls, len(permissions))
	}
	if _, ok := permissions["compute.instances.get"]; !ok {
		t.Fatalf("permissions: %v", permissions)
	}
}

// TestCustomRoleSupport checks the omission-means-SUPPORTED semantics: an
// absent custom-role support level is the API default, not evidence of
// unsupported.
func TestCustomRoleSupport(t *testing.T) {
	for _, tc := range []struct {
		name       string
		permission iam.Permission
		want       PermissionSupport
	}{
		{name: "omitted level defaults to supported", permission: iam.Permission{Name: "p.get"}, want: PermissionSupported},
		{name: "supported", permission: iam.Permission{Name: "p.get", CustomRolesSupportLevel: "SUPPORTED"}, want: PermissionSupported},
		{name: "not supported", permission: iam.Permission{Name: "p.get", CustomRolesSupportLevel: "NOT_SUPPORTED"}, want: PermissionNotSupported},
		{name: "testing", permission: iam.Permission{Name: "p.get", CustomRolesSupportLevel: "TESTING"}, want: PermissionTesting},
		{name: "unknown level fails closed to unknown", permission: iam.Permission{Name: "p.get", CustomRolesSupportLevel: "WEIRD"}, want: PermissionUnknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := CustomRoleSupport(tc.permission); got != tc.want {
				t.Fatalf("support = %q, want %q", got, tc.want)
			}
		})
	}
}

// TestListServiceAccounts checks the project-scoped listing paginates until
// the token runs out and returns every account.
func TestListServiceAccounts(t *testing.T) {
	calls := 0
	client := newReadsTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.Method != http.MethodGet || r.URL.Path != "/v1/projects/test-project/serviceAccounts" {
			t.Errorf("unexpected request: %s %s", r.Method, r.URL)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		want := ""
		if calls > 1 {
			want = "page-2"
			if got := r.URL.Query().Get("pageToken"); got != want {
				t.Errorf("pageToken = %q, want %q", got, want)
			}
		}
		w.Header().Set("Content-Type", "application/json")
		if calls == 1 {
			fmt.Fprint(w, `{"accounts":[{"name":"projects/test-project/serviceAccounts/hcp-abc-r@test-project.iam.gserviceaccount.com","email":"hcp-abc-r@test-project.iam.gserviceaccount.com","uniqueId":"u1"}],"nextPageToken":"page-2"}`)
			return
		}
		fmt.Fprint(w, `{"accounts":[{"name":"projects/test-project/serviceAccounts/123456789-compute@developer.gserviceaccount.com","email":"123456789-compute@developer.gserviceaccount.com","uniqueId":"u2"}]}`)
	})
	accounts, err := client.ListServiceAccounts(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if calls != 2 {
		t.Fatalf("calls = %d, want 2", calls)
	}
	if len(accounts) != 2 || accounts[0].Email != "hcp-abc-r@test-project.iam.gserviceaccount.com" || accounts[1].UniqueId != "u2" {
		t.Fatalf("accounts: %+v", accounts)
	}
}
