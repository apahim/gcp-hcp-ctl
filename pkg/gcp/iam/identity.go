package iam

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"golang.org/x/oauth2/google"
)

type CallerIdentity struct {
	Source string `json:"source"`
	Type   string `json:"type,omitempty"`
	Email  string `json:"email,omitempty"`
	Member string `json:"member,omitempty"`
}

// CallerIdentity identifies the same credentials used by this IAM client.
func (c *Client) CallerIdentity(ctx context.Context) (*CallerIdentity, error) {
	if c.credentials == nil {
		return &CallerIdentity{Source: "configured GCP credentials"}, nil
	}
	return identifyCaller(ctx, c.credentials, http.DefaultClient, "https://oauth2.googleapis.com/tokeninfo")
}

func identifyCaller(ctx context.Context, credentials *google.Credentials, client *http.Client, endpoint string) (*CallerIdentity, error) {
	identity := &CallerIdentity{Source: "Application Default Credentials"}
	var metadata struct {
		Type string `json:"type"`
	}
	if len(credentials.JSON) == 0 {
		identity.Type = "metadata"
	} else if json.Unmarshal(credentials.JSON, &metadata) == nil {
		identity.Type = metadata.Type
	}
	token, err := credentials.TokenSource.Token()
	if err != nil {
		return identity, errors.New("cannot obtain an access token to identify the ADC account")
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	// Keep tokens out of URLs, tracing and returned errors.
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(url.Values{"access_token": {token.AccessToken}}.Encode()))
	if err != nil {
		return identity, errors.New("cannot construct the ADC account lookup")
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	lookup := *client
	lookup.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	response, err := lookup.Do(request)
	if err != nil {
		return identity, errors.New("cannot contact Google to identify the ADC account")
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return identity, fmt.Errorf("cannot identify the ADC account (HTTP %d)", response.StatusCode)
	}
	var info struct {
		Email string `json:"email"`
	}
	if json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&info) != nil {
		return identity, errors.New("cannot read Google's ADC account response")
	}
	if info.Email == "" {
		return identity, nil
	}
	identity.Email = info.Email
	kind := "user:"
	if strings.HasSuffix(strings.ToLower(info.Email), ".gserviceaccount.com") {
		kind = "serviceAccount:"
	}
	identity.Member = kind + info.Email
	return identity, nil
}
