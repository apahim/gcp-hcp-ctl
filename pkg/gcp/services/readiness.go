package services

import (
	"context"
	"fmt"

	"google.golang.org/api/cloudbilling/v1"
	"google.golang.org/api/cloudresourcemanager/v1"
	"google.golang.org/api/option"
)

// CheckReadiness checks project status, billing and required APIs without writes.
func (c *Client) CheckReadiness(ctx context.Context, opts ...option.ClientOption) error {
	opts = append(opts, option.WithScopes(cloudresourcemanager.CloudPlatformScope))
	crm, err := cloudresourcemanager.NewService(ctx, opts...)
	if err != nil {
		return fmt.Errorf("creating project reader: %w", err)
	}
	project, err := crm.Projects.Get(c.projectID).Context(ctx).Do()
	if err != nil {
		return fmt.Errorf("cannot verify project status: %w", err)
	}
	if project.LifecycleState != "ACTIVE" {
		return fmt.Errorf("project is not ACTIVE (state %q)", project.LifecycleState)
	}
	billing, err := cloudbilling.NewService(ctx, opts...)
	if err != nil {
		return fmt.Errorf("creating billing reader: %w", err)
	}
	info, err := billing.Projects.GetBillingInfo("projects/" + c.projectID).Context(ctx).Do()
	if err != nil {
		return fmt.Errorf("cannot verify project billing: %w", err)
	}
	if !info.BillingEnabled {
		return fmt.Errorf("billing is not enabled on the project; ask your billing administrator to enable billing")
	}
	return c.CheckRequiredEnabled(ctx)
}
