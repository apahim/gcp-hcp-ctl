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

// UpdateProjectRole patches a project-level custom role and returns the
// updated role including its new etag. Only the fields present in the body
// are written; includedPermissions replaces the whole permission list. The
// role's identity comes from the URL path, so the name is stripped from the
// body, and an etag set on the passed role makes the write conditional:
// Google rejects the patch when the role changed concurrently.
func (c *Client) UpdateProjectRole(ctx context.Context, role *iam.Role) (*iam.Role, error) {
	id := roleIDFromName(role.Name)
	// projects.roles.patch derives identity from the URL path; a name inside
	// the role body is rejected. Send a copy with the name stripped and keep
	// the original for the error label.
	body := *role
	body.Name = ""
	updated, err := c.iamService.Projects.Roles.Patch(fmt.Sprintf("projects/%s/roles/%s", c.ProjectID, id), &body).Context(ctx).Do()
	if err != nil {
		return nil, wrapAuthError(fmt.Sprintf("updating custom role %s", id), err)
	}
	return updated, nil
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

// DeleteProjectRole soft-deletes a project-level custom role by ID. Deleted
// names stay reserved until Google purges them; they are never undeleted
// automatically.
func (c *Client) DeleteProjectRole(ctx context.Context, roleID string) error {
	name := fmt.Sprintf("projects/%s/roles/%s", c.ProjectID, roleID)
	if _, err := c.iamService.Projects.Roles.Delete(name).Context(ctx).Do(); err != nil {
		return wrapAuthError(fmt.Sprintf("deleting custom role %s", roleID), err)
	}
	return nil
}
