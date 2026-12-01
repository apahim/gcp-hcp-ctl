package iam

import (
	"context"
	"fmt"

	"google.golang.org/api/iam/v1"
)

// CreateProjectRole creates a project-level custom role and returns the
// created role including its etag. The caller is responsible for refusing
// existing names and soft-deleted tombstones before calling; a same-name
// creation raced with this call surfaces as an already-exists error.
func (c *Client) CreateProjectRole(ctx context.Context, role *iam.Role) (*iam.Role, error) {
	parent := fmt.Sprintf("projects/%s", c.ProjectID)
	// projects.roles.create derives the role's identity from the request's
	// roleId and the parent; a name inside the role body is rejected
	// ("Must not specify role.name."). The caller may pass the full resource
	// name, so send a copy with the name stripped and keep the original for
	// the RoleId and the error label.
	body := *role
	body.Name = ""
	created, err := c.iamService.Projects.Roles.Create(parent, &iam.CreateRoleRequest{RoleId: roleIDFromName(role.Name), Role: &body}).Context(ctx).Do()
	if err != nil {
		return nil, wrapAuthError(fmt.Sprintf("creating custom role %s", roleIDFromName(role.Name)), err)
	}
	return created, nil
}

// roleIDFromName extracts the short role ID from a full resource name.
func roleIDFromName(name string) string {
	for i := len(name) - 1; i >= 0; i-- {
		if name[i] == '/' {
			return name[i+1:]
		}
	}
	return name
}
