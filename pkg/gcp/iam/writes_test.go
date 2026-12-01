package iam

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"google.golang.org/api/iam/v1"
)

// TestCreateProjectRole checks the create path posts the role to the project
// parent with the role ID in CreateRoleRequest.RoleId and no name inside the
// role body (projects.roles.create derives identity from roleId + parent and
// rejects both an empty roleId and a set role.name), and returns the created
// role with its etag.
func TestCreateProjectRole(t *testing.T) {
	client := newReadsTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/projects/test-project/roles" {
			t.Errorf("unexpected request: %s %s", r.Method, r.URL)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		var req iam.CreateRoleRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Errorf("decoding request body: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if req.RoleId != "hcp_616263_r" {
			t.Errorf("roleId = %q, want %q (extracted from the full resource name)", req.RoleId, "hcp_616263_r")
		}
		// projects.roles.create rejects a name inside the role body.
		if req.Role.Name != "" {
			t.Errorf("role body name = %q, want empty (identity comes from roleId + parent)", req.Role.Name)
		}
		if req.Role.Title != "HCP abc r" || len(req.Role.IncludedPermissions) != 1 || req.Role.IncludedPermissions[0] != "p.get" {
			t.Errorf("role body: %+v", req.Role)
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"name":"projects/test-project/roles/hcp_616263_r","title":"HCP abc r","includedPermissions":["p.get"],"etag":"etag-1","deleted":false}`)
	})
	role, err := client.CreateProjectRole(t.Context(), &iam.Role{
		// Full resource name, as the apply path sends it.
		Name:                "projects/test-project/roles/hcp_616263_r",
		Title:               "HCP abc r",
		IncludedPermissions: []string{"p.get"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if role.Name != "projects/test-project/roles/hcp_616263_r" || role.Etag != "etag-1" || role.Deleted {
		t.Fatalf("role: %+v", role)
	}
}

// TestCreateProjectRoleError checks auth wrapping keeps the role ID and the
// underlying operator-facing detail.
func TestCreateProjectRoleError(t *testing.T) {
	client := newReadsTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		fmt.Fprint(w, `{"error":{"code":403,"message":"caller lacks permission"}}`)
	})
	_, err := client.CreateProjectRole(t.Context(), &iam.Role{Name: "hcp_616263_r"})
	if err == nil || !strings.Contains(err.Error(), "permission denied") || !strings.Contains(err.Error(), "creating custom role hcp_616263_r") {
		t.Fatalf("error: %v", err)
	}
}
