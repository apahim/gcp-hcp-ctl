package iam

import (
	"context"
	"fmt"
	"time"

	"google.golang.org/api/iam/v1"
)

// queryPermissionsTimeout bounds queryTestablePermissions enumeration so a
// broken endpoint cannot hang preflight indefinitely.
const queryPermissionsTimeout = 2 * time.Minute

// queryPermissionsPageSize is the documented maximum page size for
// queryTestablePermissions.
const queryPermissionsPageSize = 1000

// GetServiceAccountByEmail retrieves a service account by email in any
// project the caller can see, including its unique ID. It is used to verify
// the exact default Compute worker service account; the caller never creates
// or deletes that account.
func (c *Client) GetServiceAccountByEmail(ctx context.Context, email string) (*iam.ServiceAccount, error) {
	name := fmt.Sprintf("projects/-/serviceAccounts/%s", email)
	account, err := c.iamService.Projects.ServiceAccounts.Get(name).Context(ctx).Do()
	if err != nil {
		return nil, wrapAuthError(fmt.Sprintf("getting service account %s", email), err)
	}
	return account, nil
}

// ListProjectRoles lists every project-level custom role, including
// soft-deleted tombstones and full permission content. Tombstones accumulate
// because deleted role names stay reserved; preflight must see them to refuse
// retired names.
func (c *Client) ListProjectRoles(ctx context.Context) ([]*iam.Role, error) {
	parent := fmt.Sprintf("projects/%s", c.ProjectID)
	var roles []*iam.Role
	pageToken := ""
	for {
		call := c.iamService.Projects.Roles.List(parent).View("FULL").ShowDeleted(true)
		if pageToken != "" {
			call = call.PageToken(pageToken)
		}
		page, err := call.Context(ctx).Do()
		if err != nil {
			return nil, wrapAuthError("listing project custom roles", err)
		}
		roles = append(roles, page.Roles...)
		if page.NextPageToken == "" {
			return roles, nil
		}
		pageToken = page.NextPageToken
	}
}

// GetProjectRole retrieves one project-level custom role by ID, including its
// soft-deleted state and etag.
func (c *Client) GetProjectRole(ctx context.Context, roleID string) (*iam.Role, error) {
	name := fmt.Sprintf("projects/%s/roles/%s", c.ProjectID, roleID)
	role, err := c.iamService.Projects.Roles.Get(name).Context(ctx).Do()
	if err != nil {
		return nil, wrapAuthError(fmt.Sprintf("getting custom role %s", roleID), err)
	}
	return role, nil
}

// ListServiceAccounts lists every service account in the configured project.
// Destroy's namespace discovery uses it to find the installation's component
// accounts by their infra-ID prefix.
func (c *Client) ListServiceAccounts(ctx context.Context) ([]*iam.ServiceAccount, error) {
	parent := fmt.Sprintf("projects/%s", c.ProjectID)
	var accounts []*iam.ServiceAccount
	pageToken := ""
	for {
		call := c.iamService.Projects.ServiceAccounts.List(parent)
		if pageToken != "" {
			call = call.PageToken(pageToken)
		}
		page, err := call.Context(ctx).Do()
		if err != nil {
			return nil, wrapAuthError("listing project service accounts", err)
		}
		accounts = append(accounts, page.Accounts...)
		if page.NextPageToken == "" {
			return accounts, nil
		}
		pageToken = page.NextPageToken
	}
}

// QueryTestablePermissions returns every permission testable on the
// configured project, keyed by permission name, with each permission's
// custom-role support classification preserved. Pagination is bounded to the
// documented 1000-per-page maximum with a bounded deadline.
func (c *Client) QueryTestablePermissions(ctx context.Context) (map[string]iam.Permission, error) {
	ctx, cancel := context.WithTimeout(ctx, queryPermissionsTimeout)
	defer cancel()
	resource := fmt.Sprintf("//cloudresourcemanager.googleapis.com/projects/%s", c.ProjectID)
	result := map[string]iam.Permission{}
	pageToken := ""
	for {
		request := &iam.QueryTestablePermissionsRequest{
			FullResourceName: resource,
			PageSize:         queryPermissionsPageSize,
			PageToken:        pageToken,
		}
		page, err := c.iamService.Permissions.QueryTestablePermissions(request).Context(ctx).Do()
		if err != nil {
			return nil, wrapAuthError("querying testable permissions", err)
		}
		for _, permission := range page.Permissions {
			result[permission.Name] = *permission
		}
		if page.NextPageToken == "" {
			return result, nil
		}
		pageToken = page.NextPageToken
	}
}

// PermissionSupport classifies whether a permission can be granted in a
// custom role.
type PermissionSupport string

const (
	// PermissionSupported means the permission is fully supported in custom
	// roles.
	PermissionSupported PermissionSupport = "SUPPORTED"
	// PermissionNotSupported means the permission cannot be granted in custom
	// roles.
	PermissionNotSupported PermissionSupport = "NOT_SUPPORTED"
	// PermissionTesting means the permission is being tested for custom-role
	// compatibility. Using it needs a deliberate documented policy; the
	// published catalog contract is that policy, so the CLI records a warning
	// and proceeds.
	PermissionTesting PermissionSupport = "TESTING"
	// PermissionUnknown means the API reported a support level this CLI does
	// not recognize. Whether GCP accepts the permission in a custom role is
	// unknowable, so the preflight refuses it.
	PermissionUnknown PermissionSupport = "UNKNOWN"
)

// CustomRoleSupport classifies a permission's custom-role support level.
// Omission of the level means SUPPORTED — the API default — and is not
// evidence that a permission is unsupported. Any other unrecognized value
// fails closed as unknown rather than being assumed supported.
func CustomRoleSupport(permission iam.Permission) PermissionSupport {
	switch permission.CustomRolesSupportLevel {
	case "", "SUPPORTED":
		return PermissionSupported
	case "NOT_SUPPORTED":
		return PermissionNotSupported
	case "TESTING":
		return PermissionTesting
	default:
		return PermissionUnknown
	}
}
