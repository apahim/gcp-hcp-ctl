// Package services provides a client for verifying that required Google
// Cloud services are enabled in a project, via the Service Usage API.
package services

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"google.golang.org/api/googleapi"
	"google.golang.org/api/option"
	"google.golang.org/api/serviceusage/v1"
)

// stateEnabled is the Service Usage state of an enabled service.
const stateEnabled = "ENABLED"

// RequiredServices are the Google Cloud services that must be enabled in the
// target project before any infrastructure is created. The list mirrors the
// documented project onboarding command:
//
//	gcloud services enable cloudresourcemanager.googleapis.com iam.googleapis.com \
//	  iamcredentials.googleapis.com compute.googleapis.com dns.googleapis.com \
//	  networkservices.googleapis.com networkmanagement.googleapis.com \
//	  --project=$PROJECT_ID
//
// Checking the full set enforces the same project-level contract from every
// infra entry point (iam create, network create, cluster create
// --setup-infra), so a service disabled by a skipped onboarding step is
// reported up front instead of surfacing a confusing 403 from a later API
// call.
//
// iamcredentials.googleapis.com is not called by this CLI: the hosted control
// plane uses it at runtime to exchange workload identity tokens for
// service-account credentials in the project, and node pools cannot create
// GCE instances when it is disabled.
//
// Note that Service Usage may report iam.googleapis.com and
// cloudresourcemanager.googleapis.com as DISABLED on projects where both APIs
// demonstrably work; the check flags them until the documented enable command
// is run.
var RequiredServices = []string{
	"cloudresourcemanager.googleapis.com",
	"iam.googleapis.com",
	"iamcredentials.googleapis.com",
	"compute.googleapis.com",
	"dns.googleapis.com",
	"networkservices.googleapis.com",
	"networkmanagement.googleapis.com",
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

// CheckRequired verifies that every service in required is enabled in the
// project. It returns an error listing the services that are not enabled,
// together with the gcloud command that enables them.
func (c *Client) CheckRequired(ctx context.Context, required []string) error {
	var disabled []string
	for _, name := range required {
		resource := fmt.Sprintf("projects/%s/services/%s", c.projectID, name)
		svc, err := c.service.Services.Get(resource).Context(ctx).Do()
		if err != nil {
			return wrapAuthError(fmt.Sprintf("checking state of service %s", name), err)
		}
		if svc.State != stateEnabled {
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
