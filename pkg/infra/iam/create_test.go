package iam

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/openshift-online/gcp-hcp-ctl/pkg/config"
	"github.com/openshift-online/gcp-hcp-ctl/pkg/discovery"
)

func TestValidateInputs(t *testing.T) {
	tests := []struct {
		name          string
		opts          *CreateOptions
		expectedError string
	}{
		{
			name: "When all required fields are provided it should pass validation",
			opts: &CreateOptions{
				InfraID:       "test-infra-id",
				ProjectID:     "test-project-id",
				OIDCIssuerURL: "https://oidc.example.com/my-cluster",
			},
		},
		{
			name: "When infra-id is missing it should return error",
			opts: &CreateOptions{
				InfraID:       "",
				ProjectID:     "test-project-id",
				OIDCIssuerURL: "https://oidc.example.com/my-cluster",
			},
			expectedError: "infra-id is required",
		},
		{
			name: "When project is missing it should return error",
			opts: &CreateOptions{
				InfraID:       "test-infra-id",
				ProjectID:     "",
				OIDCIssuerURL: "https://oidc.example.com/my-cluster",
			},
			expectedError: "project is required",
		},
		{
			name: "When oidc-issuer-url is not provided it should return error",
			opts: &CreateOptions{
				InfraID:   "test-infra-id",
				ProjectID: "test-project-id",
			},
			expectedError: "--oidc-issuer-url is required",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.opts.ValidateInputs()

			if tt.expectedError != "" {
				if err == nil {
					t.Errorf("expected error containing %q, got nil", tt.expectedError)
					return
				}
				if !strings.Contains(err.Error(), tt.expectedError) {
					t.Errorf("expected error containing %q, got %q", tt.expectedError, err.Error())
				}
			} else {
				if err != nil {
					t.Errorf("expected no error, got %v", err)
				}
			}
		})
	}
}

type fakeOIDCResolver struct {
	calls int
	info  discovery.RegionInfo
	err   error
}

func (r *fakeOIDCResolver) Region(context.Context, *config.Config) (discovery.RegionInfo, error) {
	r.calls++
	return r.info, r.err
}

func TestResolveOIDCIssuerURL(t *testing.T) {
	discoveryErr := errors.New("discovery unavailable")
	tests := []struct {
		name        string
		opts        CreateOptions
		effective   *config.Config
		info        discovery.RegionInfo
		resolverErr error
		wantIssuer  string
		wantCalls   int
		wantErr     string
	}{
		{
			name:        "explicit OIDC endpoint skips discovery",
			opts:        CreateOptions{InfraID: "test-infra"},
			effective:   &config.Config{Environment: "production", Region: "us-east1", OIDCEndpoint: "https://oidc.example.com/"},
			resolverErr: discoveryErr,
			wantIssuer:  "https://oidc.example.com/test-infra",
			wantCalls:   0,
		},
		{
			name:       "discovery supplies the issuer when no endpoint is explicit",
			opts:       CreateOptions{InfraID: "test-infra"},
			effective:  &config.Config{Environment: "production", Region: "us-east1"},
			info:       discovery.RegionInfo{OIDCIssuer: "https://discovered.example.com/"},
			wantIssuer: "https://discovered.example.com/test-infra",
			wantCalls:  1,
		},
		{
			name:      "discovery without an issuer is actionable",
			opts:      CreateOptions{InfraID: "test-infra"},
			effective: &config.Config{Environment: "production", Region: "us-east1"},
			wantCalls: 1,
			wantErr:   "no OIDC issuer available",
		},
		{
			name:        "explicit issuer URL skips discovery",
			opts:        CreateOptions{InfraID: "test-infra", OIDCIssuerURL: "https://custom.example.com/test-infra"},
			effective:   &config.Config{Environment: "production", Region: "us-east1"},
			resolverErr: discoveryErr,
			wantIssuer:  "https://custom.example.com/test-infra",
			wantCalls:   0,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			opts := tt.opts
			resolver := &fakeOIDCResolver{info: tt.info, err: tt.resolverErr}

			err := opts.resolveOIDCIssuerURL(context.Background(), tt.effective, resolver)

			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("expected error containing %q, got %v", tt.wantErr, err)
				}
			} else if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if opts.OIDCIssuerURL != tt.wantIssuer {
				t.Errorf("expected issuer URL %q, got %q", tt.wantIssuer, opts.OIDCIssuerURL)
			}
			if resolver.calls != tt.wantCalls {
				t.Errorf("expected %d discovery calls, got %d", tt.wantCalls, resolver.calls)
			}
		})
	}
}
