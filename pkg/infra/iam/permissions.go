package iam

import (
	"context"
	"fmt"
	"sort"

	gcpiam "github.com/openshift-online/gcp-hcp-ctl/pkg/gcp/iam"
	"github.com/openshift-online/gcp-hcp-ctl/pkg/infra/iam/plan"
	iamv1 "google.golang.org/api/iam/v1"
)

// PermissionCheck reports API availability and custom-role permission support.
type PermissionCheck struct {
	Permissions []PermissionFinding `json:"permissions"`
	Blocking    []string            `json:"blocking,omitempty"`
	Warnings    []string            `json:"warnings,omitempty"`
}

type permissionReader interface {
	QueryTestablePermissions(context.Context) (map[string]iamv1.Permission, error)
}

// CheckPermissions shares the IAM creation permission checks with preflight.
func CheckPermissions(ctx context.Context, cloud permissionReader, roles []plan.CustomRole) PermissionCheck {
	result := PermissionCheck{}

	testable, err := cloud.QueryTestablePermissions(ctx)
	if err != nil {
		result.Blocking = append(result.Blocking, fmt.Sprintf("querying testable permissions: %v", err))
		return result
	}
	unique := map[string]bool{}
	for _, role := range roles {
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
			result.Blocking = append(result.Blocking, fmt.Sprintf("permission %s is not testable on this project; it cannot be granted in a custom role", name))
			result.Permissions = append(result.Permissions, PermissionFinding{Name: name, Support: "UNTESTABLE"})
		case permission.ApiDisabled:
			result.Blocking = append(result.Blocking, fmt.Sprintf("permission %s belongs to a disabled Google Cloud API; enable the owning service first", name))
			result.Permissions = append(result.Permissions, PermissionFinding{Name: name, Support: "API-DISABLED"})
		default:
			support := string(gcpiam.CustomRoleSupport(permission))
			switch support {
			case string(gcpiam.PermissionNotSupported):
				result.Blocking = append(result.Blocking, fmt.Sprintf("permission %s is not supported in custom roles", name))
			case string(gcpiam.PermissionTesting):
				result.Warnings = append(result.Warnings, fmt.Sprintf("permission %s is in TESTING custom-role support (Google may change it); the catalog contract pins it, so the run proceeds", name))
			case string(gcpiam.PermissionUnknown):
				result.Blocking = append(result.Blocking, fmt.Sprintf("permission %s has unknown custom-role support level %q; refusing to grant an unclassifiable permission", name, permission.CustomRolesSupportLevel))
			}
			result.Permissions = append(result.Permissions, PermissionFinding{Name: name, Support: support})
		}
	}
	return result
}
