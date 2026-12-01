package platformapi

import (
	"context"
	"errors"
	"net/http"

	"github.com/openshift-online/gcp-hcp-ctl/pkg/auth"
	gcpv1 "github.com/openshift-online/gecko/platform-api/api/public/v1"
	"k8s.io/client-go/rest"
)

// WIFConfigTemplateInterface exposes only catalog reads of installation IAM
// contracts.
type WIFConfigTemplateInterface interface {
	List(context.Context) (*gcpv1.WIFConfigTemplateList, error)
	Get(context.Context, string) (*gcpv1.WIFConfigTemplate, error)
}

// Bound requests and token tracking if a broken endpoint keeps returning unique
// continuation tokens. Hitting the ceiling must not return a partial catalog.
const maxWIFConfigTemplateListPages = 100

type wifConfigTemplateClient struct{ restClient rest.Interface }

// WIFConfigTemplates returns a read-only client, independent of the configured
// project.
func (c *Client) WIFConfigTemplates() WIFConfigTemplateInterface {
	return &wifConfigTemplateClient{restClient: c.restClient}
}

// Get fetches one installation IAM contract and preserves centralized safe
// error normalization.
func (c *wifConfigTemplateClient) Get(ctx context.Context, name string) (*gcpv1.WIFConfigTemplate, error) {
	result := &gcpv1.WIFConfigTemplate{}
	response := c.restClient.Get().
		Resource("wifconfigtemplates").
		Name(name).
		Do(ctx)
	if err := decodeResult(response, result, http.MethodGet, "wifconfigtemplates", name, false); err != nil {
		return nil, err
	}
	result.SetGroupVersionKind(gcpv1.GroupVersion.WithKind("WIFConfigTemplate"))
	return result, nil
}

// List returns the complete WIFConfigTemplate catalog in at most 100 pages. It
// returns an error, not partial results, if the limit is exceeded.
func (c *wifConfigTemplateClient) List(ctx context.Context) (*gcpv1.WIFConfigTemplateList, error) {
	var result *gcpv1.WIFConfigTemplateList
	token := ""
	seen := map[string]bool{}
	for pageNumber := 0; ; pageNumber++ {
		if pageNumber == maxWIFConfigTemplateListPages {
			return nil, errors.New("pagination limit exceeded")
		}
		page := &gcpv1.WIFConfigTemplateList{}
		request := c.restClient.Get().Resource("wifconfigtemplates")
		if token != "" {
			request = request.Param("continue", token)
		}
		if err := decodeResult(request.Do(ctx), page, http.MethodGet, "wifconfigtemplates", "", false); err != nil {
			return nil, err
		}
		if result == nil {
			result = page
		} else {
			result.Items = append(result.Items, page.Items...)
		}
		token = page.Continue
		if token == "" {
			break
		}
		if seen[token] {
			return nil, errors.New("repeated pagination token")
		}
		seen[token] = true
	}
	result.Continue = ""
	result.RemainingItemCount = nil
	if result.Items == nil {
		result.Items = []gcpv1.WIFConfigTemplate{}
	}
	result.SetGroupVersionKind(gcpv1.GroupVersion.WithKind("WIFConfigTemplateList"))
	return result, nil
}

// NewWIFConfigTemplateClient creates an authenticated, project-independent
// catalog client. Only read operations are exposed; namespaced clients still
// require a project.
func NewWIFConfigTemplateClient(endpoint string, tokenSource *auth.TokenSource) (WIFConfigTemplateInterface, error) {
	c, err := newClient(endpoint, "", tokenSource)
	if err != nil {
		return nil, err
	}
	return c.WIFConfigTemplates(), nil
}
