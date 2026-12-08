package dns

import (
	"context"
	"fmt"

	"github.com/openshift-online/gcp-hcp-ctl/pkg/gcp/apierror"
	dnsv1 "google.golang.org/api/dns/v1"
	"google.golang.org/api/option"
)

type Client struct {
	projectID string
	service   *dnsv1.Service
}

func NewClient(ctx context.Context, projectID string, opts ...option.ClientOption) (*Client, error) {
	if projectID == "" {
		return nil, fmt.Errorf("projectID is required")
	}
	opts = append(opts, option.WithScopes(dnsv1.CloudPlatformScope))
	service, err := dnsv1.NewService(ctx, opts...)
	if err != nil {
		return nil, fmt.Errorf("creating DNS client: %w", err)
	}
	return &Client{projectID: projectID, service: service}, nil
}

func (c *Client) CountManagedZones(ctx context.Context) (int, error) {
	count := 0
	pageToken := ""
	for {
		page, err := c.service.ManagedZones.List(c.projectID).PageToken(pageToken).Fields("managedZones(id),nextPageToken").Context(ctx).Do()
		if err != nil {
			return 0, apierror.Wrap("listing Cloud DNS managed zones", err)
		}
		count += len(page.ManagedZones)
		if page.NextPageToken == "" {
			return count, nil
		}
		pageToken = page.NextPageToken
	}
}
