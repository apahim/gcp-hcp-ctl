// Package services provides read-only Google Cloud service and project
// readiness checks before infrastructure is created.
package services

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/go-logr/logr"
	"google.golang.org/api/googleapi"
	"google.golang.org/api/option"
	"google.golang.org/api/serviceusage/v1"
)

// stateEnabled is the Service Usage state of an enabled service.
const stateEnabled = "ENABLED"

// RequiredServices are the Google Cloud services that must be enabled in the
// target project before any infrastructure is created. Every entry is a
// service whose disablement demonstrably breaks the platform:
//
//   - iamcredentials.googleapis.com: not called by this CLI; the hosted
//     control plane uses it at runtime to exchange workload identity tokens
//     for service-account credentials, and node pools cannot create GCE
//     instances when it is disabled.
//   - dns.googleapis.com: the control plane creates a private Cloud DNS zone
//     for the cluster domain; without it workers cannot resolve the ignition
//     endpoint and never join.
//   - compute.googleapis.com: required by network setup (VPC, subnets,
//     firewall) and by node pool instance creation.
//   - networkservices / networkmanagement: required by ingress and
//     connectivity components.
//
// iam.googleapis.com and cloudresourcemanager.googleapis.com are deliberately
// excluded: both function regardless of their Service Usage flag (verified on
// a fresh project: service-account creation and project lookups succeed while
// both report DISABLED), so their state carries no signal about whether the
// platform will work. Requiring them produced false failures on healthy
// projects; their 403 errors are already covered by the reactive hints in
// pkg/gcp/iam/client.go.
var RequiredServices = []string{
	"iamcredentials.googleapis.com",
	"compute.googleapis.com",
	"dns.googleapis.com",
	"networkservices.googleapis.com",
	"networkmanagement.googleapis.com",
}

// CheckEnabled verifies that every service in RequiredServices is enabled
// in project, using Application Default Credentials. It is the single
// API-only entry point. CLI create commands use CheckReadiness to add project,
// billing and allocation checks around the same CheckRequiredEnabled method.
func CheckEnabled(ctx context.Context, projectID string, logger logr.Logger) error {
	client, err := NewClient(ctx, projectID)
	if err != nil {
		return fmt.Errorf("failed to create Service Usage client: %w", err)
	}
	if err := client.CheckRequiredEnabled(ctx); err != nil {
		return err
	}
	logger.Info("Required Google Cloud services are enabled", "projectID", projectID)
	return nil
}

// Client wraps the GCP Service Usage API.
type Client struct {
	projectID string
	service   *serviceusage.Service
}

// NewClient creates a Service Usage client using Application Default
// Credentials.
func NewClient(ctx context.Context, projectID string, opts ...option.ClientOption) (*Client, error) {
	if projectID == "" {
		return nil, fmt.Errorf("projectID is required")
	}
	opts = append(opts, option.WithScopes(serviceusage.CloudPlatformScope))
	service, err := serviceusage.NewService(ctx, opts...)
	if err != nil {
		return nil, wrapAuthError("creating Service Usage client", err)
	}
	return &Client{projectID: projectID, service: service}, nil
}

// CheckRequiredEnabled verifies that every service in RequiredServices is
// enabled in the project, with a single batched Service Usage request. It
// returns an error listing every service that is not enabled, together with
// the gcloud command that enables them.
func (c *Client) CheckRequiredEnabled(ctx context.Context) error {
	parent := "projects/" + c.projectID
	names := make([]string, 0, len(RequiredServices))
	for _, name := range RequiredServices {
		names = append(names, fmt.Sprintf("%s/services/%s", parent, name))
	}
	resp, err := c.service.Services.BatchGet(parent).Names(names...).Context(ctx).Do()
	if err != nil {
		return wrapAuthError("checking service enablement", err)
	}
	// BatchGet returns full resource names that may use the project number
	// rather than the project ID, so key states by the service name suffix.
	stateByName := make(map[string]string, len(resp.Services))
	for _, svc := range resp.Services {
		stateByName[serviceName(svc.Name)] = svc.State
	}
	var disabled []string
	for _, name := range RequiredServices {
		if stateByName[name] != stateEnabled {
			disabled = append(disabled, name)
		}
	}
	if len(disabled) > 0 {
		return fmt.Errorf("required Google Cloud services are not enabled in project %s: %s\n\n"+
			"  Run: gcloud services enable %s --project %s",
			c.projectID, strings.Join(disabled, ", "), strings.Join(disabled, " "), c.projectID)
	}
	return nil
}

// serviceName extracts the service name from a full Service Usage resource
// name ("projects/<project>/services/<name>").
func serviceName(resource string) string {
	if i := strings.LastIndex(resource, "/services/"); i >= 0 {
		return resource[i+len("/services/"):]
	}
	return resource
}

func wrapAuthError(action string, err error) error {
	msg := err.Error()
	switch {
	case strings.Contains(msg, "could not find default credentials"):
		return fmt.Errorf("%s: no GCP credentials found\n\n"+
			"  Run: gcloud auth application-default login\n"+
			"  Or set GOOGLE_APPLICATION_CREDENTIALS to a service account key file", action)
	case isPermissionDeniedError(err):
		return fmt.Errorf("%s: permission denied\n\n"+
			"  %v\n\n"+
			"  Ensure your account can view service usage state in the project\n"+
			"  (roles/serviceusage.serviceUsageViewer) and that the Service Usage API\n"+
			"  is enabled: gcloud services enable serviceusage.googleapis.com --project <project>", action, err)
	default:
		return fmt.Errorf("%s: %w", action, err)
	}
}

func isPermissionDeniedError(err error) bool {
	var apiErr *googleapi.Error
	if errors.As(err, &apiErr) && apiErr.Code == 403 {
		return true
	}
	msg := err.Error()
	return strings.Contains(msg, "PermissionDenied") || strings.Contains(msg, "permission denied")
}
