package iam

import (
	"context"
	"errors"
	"regexp"
	"strings"
	"testing"

	"github.com/openshift-online/gcp-hcp-ctl/pkg/config"
	"github.com/openshift-online/gcp-hcp-ctl/pkg/discovery"
	"github.com/spf13/cobra"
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

// generatedInfraIDPattern is the shape every generated infra ID must have:
// compliant alphabet, name-derived prefix, 4-hex random suffix.
var generatedInfraIDPattern = regexp.MustCompile(`^[a-z][a-z0-9-]*-[0-9a-f]{4}$`)

// TestGenerateInfraID checks the cluster-name derivation produces compliant
// IDs within the resolved contract's length bound, and fails closed when the
// bound cannot be satisfied.
func TestGenerateInfraID(t *testing.T) {
	t.Run("When given a simple cluster name it should produce a valid infra ID", func(t *testing.T) {
		id, err := generateInfraID("mycluster", 12)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(id) > 12 || !generatedInfraIDPattern.MatchString(id) {
			t.Errorf("infra ID %q invalid", id)
		}
	})

	t.Run("When given a long cluster name it should truncate within the bound", func(t *testing.T) {
		id, err := generateInfraID("this-is-a-very-long-cluster-name-that-exceeds-limits", 12)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(id) > 12 || !generatedInfraIDPattern.MatchString(id) {
			t.Errorf("infra ID %q invalid", id)
		}
	})

	t.Run("When the contract bound is tighter it should respect it", func(t *testing.T) {
		id, err := generateInfraID("longclustername", 9)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(id) > 9 || !generatedInfraIDPattern.MatchString(id) {
			t.Errorf("infra ID %q exceeds the contract bound 9", id)
		}
	})

	t.Run("When given uppercase letters it should lowercase them", func(t *testing.T) {
		id, err := generateInfraID("MyCluster", 12)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !generatedInfraIDPattern.MatchString(id) {
			t.Errorf("infra ID %q not lowercase-compliant", id)
		}
	})

	t.Run("When given special characters it should strip them", func(t *testing.T) {
		id, err := generateInfraID("my_cluster!@#$%", 12)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !generatedInfraIDPattern.MatchString(id) {
			t.Errorf("infra ID %q invalid", id)
		}
	})

	t.Run("When name starts with digits it should strip leading digits", func(t *testing.T) {
		id, err := generateInfraID("123abc", 12)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !generatedInfraIDPattern.MatchString(id) {
			t.Errorf("infra ID %q should start with a letter", id)
		}
	})

	t.Run("When name sanitizes to empty it should fall back to the hc prefix", func(t *testing.T) {
		id, err := generateInfraID("!!!", 12)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(id) < 3 || id[:2] != "hc" {
			t.Errorf("expected infra ID to start with 'hc', got %q", id)
		}
	})

	t.Run("When called twice it should produce different IDs", func(t *testing.T) {
		id1, err := generateInfraID("cluster", 12)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		id2, err := generateInfraID("cluster", 12)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if id1 == id2 {
			t.Errorf("expected unique IDs, both got %q", id1)
		}
	})

	t.Run("When the contract bound cannot fit a generated ID it should fail closed", func(t *testing.T) {
		_, err := generateInfraID("cluster", 5)
		if err == nil || !strings.Contains(err.Error(), "too small") {
			t.Fatalf("error = %v, want bound refusal", err)
		}
	})
}

// TestNewCreateCommandIDSources checks the infra ID flag gates: exactly one
// of the positional infra ID or --cluster-name, refused before any discovery
// or network work.
func TestNewCreateCommandIDSources(t *testing.T) {
	newCmd := func() *cobra.Command {
		return newCreateCommand(&config.Config{}, &fakeOIDCResolver{err: errors.New("unreachable")})
	}

	t.Run("When both an infra ID and cluster name are given it should refuse", func(t *testing.T) {
		cmd := newCmd()
		cmd.SetArgs([]string{"my-infra-id", "--version", "5.0.2", "--cluster-name", "my-cluster"})
		err := cmd.Execute()
		if err == nil || !strings.Contains(err.Error(), "not both") {
			t.Fatalf("error = %v, want exclusivity refusal", err)
		}
	})

	t.Run("When neither an infra ID nor cluster name is given it should refuse", func(t *testing.T) {
		cmd := newCmd()
		cmd.SetArgs([]string{"--version", "5.0.2"})
		err := cmd.Execute()
		if err == nil || !strings.Contains(err.Error(), "an infra ID is required") {
			t.Fatalf("error = %v, want missing-source refusal", err)
		}
	})

	t.Run("When only cluster name is given it should pass the flag gates", func(t *testing.T) {
		cmd := newCmd()
		cmd.SetArgs([]string{"--version", "5.0.2", "--cluster-name", "my-cluster"})
		err := cmd.Execute()
		// The resolver is stubbed unreachable: reaching discovery means the
		// flag gates passed and the run started.
		if err == nil || !strings.Contains(err.Error(), "unreachable") {
			t.Fatalf("error = %v, want flag gates to pass and discovery to run", err)
		}
	})
}
