package services

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"google.golang.org/api/googleapi"
	"google.golang.org/api/option"
)

// newTestClient returns a Client pointed at a fake Service Usage API served by
// handler, along with a cleanup function.
func newTestClient(t *testing.T, projectID string, handler http.HandlerFunc) *Client {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)

	client, err := NewClient(context.Background(), projectID,
		option.WithEndpoint(server.URL),
		option.WithHTTPClient(server.Client()),
	)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	return client
}

// serviceStateHandler serves the Services.Get endpoint, returning the state
// configured for each service name.
func serviceStateHandler(t *testing.T, states map[string]string) http.HandlerFunc {
	t.Helper()
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("unexpected method %s", r.Method)
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		name := strings.TrimPrefix(r.URL.Path, "/v1/projects/test-project/services/")
		state, ok := states[name]
		if !ok {
			t.Errorf("unexpected service requested: %s", name)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(map[string]string{"state": state}); err != nil {
			t.Errorf("encoding response: %v", err)
		}
	}
}

func TestCheckRequiredAllEnabled(t *testing.T) {
	states := map[string]string{}
	for _, name := range RequiredServices {
		states[name] = "ENABLED"
	}
	client := newTestClient(t, "test-project", serviceStateHandler(t, states))

	err := client.CheckRequired(context.Background(), RequiredServices)
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
}

// TestRequiredServicesPinned pins the shared list: every entry is a service
// whose disablement demonstrably breaks the platform. iam.googleapis.com and
// cloudresourcemanager.googleapis.com are deliberately absent (they function
// regardless of their Service Usage state); see the RequiredServices comment.
func TestRequiredServicesPinned(t *testing.T) {
	want := []string{
		"iamcredentials.googleapis.com",
		"compute.googleapis.com",
		"dns.googleapis.com",
		"networkservices.googleapis.com",
		"networkmanagement.googleapis.com",
	}
	if len(RequiredServices) != len(want) {
		t.Fatalf("RequiredServices has %d entries, want %d: %v", len(RequiredServices), len(want), RequiredServices)
	}
	for i, name := range want {
		if RequiredServices[i] != name {
			t.Errorf("RequiredServices[%d] = %q, want %q", i, RequiredServices[i], name)
		}
	}
}

func TestCheckRequiredDisabledService(t *testing.T) {
	client := newTestClient(t, "test-project", serviceStateHandler(t, map[string]string{
		"iam.googleapis.com":            "ENABLED",
		"iamcredentials.googleapis.com": "DISABLED",
	}))

	err := client.CheckRequired(context.Background(), []string{"iam.googleapis.com", "iamcredentials.googleapis.com"})
	if err == nil {
		t.Fatal("expected an error for a disabled service")
	}
	for _, want := range []string{
		"iamcredentials.googleapis.com",
		"gcloud services enable iamcredentials.googleapis.com --project test-project",
	} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not contain %q", err.Error(), want)
		}
	}
	if strings.Contains(err.Error(), "iam.googleapis.com,") {
		t.Errorf("error should not list the enabled service: %q", err.Error())
	}
}

func TestCheckRequiredAPIError(t *testing.T) {
	client := newTestClient(t, "test-project", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		if err := json.NewEncoder(w).Encode(&googleapi.Error{Code: 403, Message: "SERVICE_DISABLED"}); err != nil {
			t.Errorf("encoding response: %v", err)
		}
	})

	err := client.CheckRequired(context.Background(), []string{"iam.googleapis.com"})
	if err == nil {
		t.Fatal("expected an error when the Service Usage API call fails")
	}
	for _, want := range []string{"permission denied", "serviceusage"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not contain %q", err.Error(), want)
		}
	}
}

func TestNewClientRequiresProject(t *testing.T) {
	if _, err := NewClient(context.Background(), ""); err == nil {
		t.Fatal("expected an error for an empty projectID")
	}
}

func TestWrapAuthError(t *testing.T) {
	tests := []struct {
		name         string
		err          error
		wantContains string
	}{
		{
			name:         "missing credentials",
			err:          errors.New("could not find default credentials"),
			wantContains: "gcloud auth application-default login",
		},
		{
			name:         "googleapi 403",
			err:          &googleapi.Error{Code: 403, Message: "forbidden"},
			wantContains: "roles/serviceusage.serviceUsageViewer",
		},
		{
			name:         "other errors are wrapped",
			err:          fmt.Errorf("connection reset"),
			wantContains: "connection reset",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := wrapAuthError("checking services", tt.err)
			if !strings.Contains(got.Error(), tt.wantContains) {
				t.Errorf("error %q does not contain %q", got.Error(), tt.wantContains)
			}
		})
	}
}
