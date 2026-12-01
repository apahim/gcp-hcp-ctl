package iam

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/go-logr/logr"

	"github.com/openshift-online/gcp-hcp-ctl/pkg/config"
	"github.com/openshift-online/gcp-hcp-ctl/pkg/discovery"
)

func TestValidateInputs(t *testing.T) {
	tests := []struct {
		name          string
		opts          *CreateOptions
		setupJWKSFile bool
		jwksContent   string
		expectedError string
	}{
		{
			name: "When all required fields are provided it should pass validation",
			opts: &CreateOptions{
				InfraID:   "test-infra-id",
				ProjectID: "test-project-id",
			},
			setupJWKSFile: true,
			jwksContent:   `{"keys": [{"kty": "RSA", "use": "sig", "kid": "test-key"}]}`,
		},
		{
			name: "When infra-id is missing it should return error",
			opts: &CreateOptions{
				InfraID:   "",
				ProjectID: "test-project-id",
			},
			setupJWKSFile: true,
			jwksContent:   `{"keys": [{"kty": "RSA"}]}`,
			expectedError: "infra-id is required",
		},
		{
			name: "When project is missing it should return error",
			opts: &CreateOptions{
				InfraID:   "test-infra-id",
				ProjectID: "",
			},
			setupJWKSFile: true,
			jwksContent:   `{"keys": [{"kty": "RSA"}]}`,
			expectedError: "project is required",
		},
		{
			name: "When neither oidc-jwks-file nor oidc-issuer-url is provided it should return error",
			opts: &CreateOptions{
				InfraID:             "test-infra-id",
				ProjectID:           "test-project-id",
				ClusterOIDCJWKSFile: "",
				OIDCIssuerURL:       "",
			},
			setupJWKSFile: false,
			expectedError: "at least one of --oidc-jwks-file or --oidc-issuer-url is required",
		},
		{
			name: "When only oidc-issuer-url is provided it should pass validation",
			opts: &CreateOptions{
				InfraID:       "test-infra-id",
				ProjectID:     "test-project-id",
				OIDCIssuerURL: "https://oidc.example.com/my-cluster",
			},
			setupJWKSFile: false,
		},
		{
			name: "When JWKS validation fails it should return error",
			opts: &CreateOptions{
				InfraID:             "test-infra-id",
				ProjectID:           "test-project-id",
				ClusterOIDCJWKSFile: "non-existent-file",
			},
			setupJWKSFile: false,
			expectedError: "invalid JWKS file",
		},
		{
			name: "When both oidc-jwks-file and oidc-issuer-url are provided it should pass validation",
			opts: &CreateOptions{
				InfraID:       "test-infra-id",
				ProjectID:     "test-project-id",
				OIDCIssuerURL: "https://custom-oidc.example.com",
			},
			setupJWKSFile: true,
			jwksContent:   `{"keys": [{"kty": "RSA", "use": "sig", "kid": "test-key"}]}`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tmpDir := t.TempDir()

			if tt.setupJWKSFile {
				jwksFile := filepath.Join(tmpDir, "jwks.json")
				if err := os.WriteFile(jwksFile, []byte(tt.jwksContent), 0644); err != nil {
					t.Fatalf("failed to create test JWKS file: %v", err)
				}
				tt.opts.ClusterOIDCJWKSFile = jwksFile
			}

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

func TestWriteOutput(t *testing.T) {
	tests := []struct {
		name          string
		outputFile    string
		results       *CreateOutput
		expectedError string
		validateJSON  bool
	}{
		{
			name:       "When output file is specified it should write JSON to file",
			outputFile: "output.json",
			results: &CreateOutput{
				ProjectID:     "test-project",
				ProjectNumber: "123456789",
				InfraID:       "test-infra",
				WorkloadIdentityPool: WorkloadIdentityConfig{
					PoolID:     "test-pool",
					ProviderID: "test-provider",
					Audience:   "//iam.googleapis.com/projects/123456789/locations/global/workloadIdentityPools/test-pool/providers/test-provider",
				},
			},
			validateJSON: true,
		},
		{
			name:       "When output file is in invalid directory it should return error",
			outputFile: "/nonexistent/directory/output.json",
			results: &CreateOutput{
				ProjectID: "test-project",
			},
			expectedError: "cannot create output file",
		},
		{
			name:       "When output file is empty string it should write to stdout without error",
			outputFile: "",
			results: &CreateOutput{
				ProjectID:     "test-project",
				ProjectNumber: "123456789",
				InfraID:       "test-infra",
			},
		},
		{
			name:       "When results contain all fields it should serialize correctly",
			outputFile: "complete-output.json",
			results: &CreateOutput{
				ProjectID:     "my-gcp-project",
				ProjectNumber: "987654321",
				InfraID:       "my-cluster-infra",
				WorkloadIdentityPool: WorkloadIdentityConfig{
					PoolID:     "my-cluster-infra-wi-pool",
					ProviderID: "my-cluster-infra-k8s-provider",
					Audience:   "//iam.googleapis.com/projects/987654321/locations/global/workloadIdentityPools/my-cluster-infra-wi-pool/providers/my-cluster-infra-k8s-provider",
				},
				ServiceAccounts: map[string]string{
					"nodepool-mgmt":    "my-cluster-infra-nodepool-mgmt@my-gcp-project.iam.gserviceaccount.com",
					"ctrlplane-op":     "my-cluster-infra-ctrlplane-op@my-gcp-project.iam.gserviceaccount.com",
					"cloud-controller": "my-cluster-infra-cloud-controller@my-gcp-project.iam.gserviceaccount.com",
					"gcp-pd-csi":       "my-cluster-infra-gcp-pd-csi@my-gcp-project.iam.gserviceaccount.com",
					"image-registry":   "my-cluster-infra-image-registry@my-gcp-project.iam.gserviceaccount.com",
				},
			},
			validateJSON: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tmpDir := t.TempDir()
			var outputPath string

			if tt.outputFile != "" && !filepath.IsAbs(tt.outputFile) {
				outputPath = filepath.Join(tmpDir, tt.outputFile)
			} else {
				outputPath = tt.outputFile
			}

			opts := &CreateOptions{
				OutputFile: outputPath,
			}

			logger := logr.Discard()
			err := opts.writeOutput(tt.results, logger)

			if tt.expectedError != "" {
				if err == nil {
					t.Errorf("expected error containing %q, got nil", tt.expectedError)
					return
				}
				if !strings.Contains(err.Error(), tt.expectedError) {
					t.Errorf("expected error containing %q, got %q", tt.expectedError, err.Error())
				}
				return
			}

			if err != nil {
				t.Errorf("expected no error, got %v", err)
				return
			}

			if tt.validateJSON && outputPath != "" {
				data, err := os.ReadFile(outputPath)
				if err != nil {
					t.Fatalf("failed to read output file: %v", err)
				}

				var output CreateOutput
				if err := json.Unmarshal(data, &output); err != nil {
					t.Errorf("output is not valid JSON: %v", err)
					return
				}

				if output.ProjectID != tt.results.ProjectID {
					t.Errorf("expected ProjectID %q, got %q", tt.results.ProjectID, output.ProjectID)
				}
				if output.ProjectNumber != tt.results.ProjectNumber {
					t.Errorf("expected ProjectNumber %q, got %q", tt.results.ProjectNumber, output.ProjectNumber)
				}
				if output.InfraID != tt.results.InfraID {
					t.Errorf("expected InfraID %q, got %q", tt.results.InfraID, output.InfraID)
				}
				if output.WorkloadIdentityPool.PoolID != tt.results.WorkloadIdentityPool.PoolID {
					t.Errorf("expected PoolID %q, got %q", tt.results.WorkloadIdentityPool.PoolID, output.WorkloadIdentityPool.PoolID)
				}

				if tt.results.ServiceAccounts != nil {
					if len(output.ServiceAccounts) != len(tt.results.ServiceAccounts) {
						t.Errorf("expected %d service accounts, got %d", len(tt.results.ServiceAccounts), len(output.ServiceAccounts))
					}
					for name, expectedEmail := range tt.results.ServiceAccounts {
						if actualEmail, exists := output.ServiceAccounts[name]; !exists {
							t.Errorf("expected service account %q to exist", name)
						} else if actualEmail != expectedEmail {
							t.Errorf("expected service account %q to have email %q, got %q", name, expectedEmail, actualEmail)
						}
					}
				}
			}
		})
	}
}

func TestValidateJWKSFile(t *testing.T) {
	tests := []struct {
		name          string
		fileContent   string
		setupFile     bool
		expectedError string
	}{
		{
			name:        "When valid JWKS file is provided it should pass validation",
			fileContent: `{"keys": [{"kty": "RSA", "use": "sig", "kid": "test-key"}]}`,
			setupFile:   true,
		},
		{
			name:          "When file does not exist it should return file not exist error",
			setupFile:     false,
			expectedError: "cluster OIDC JWKS file does not exist",
		},
		{
			name:          "When file contains invalid JSON it should return invalid JSON error",
			fileContent:   `{invalid json}`,
			setupFile:     true,
			expectedError: "JWKS file contains invalid JSON",
		},
		{
			name:          "When file is valid JSON but missing keys field it should return error",
			fileContent:   `{"other": "field"}`,
			setupFile:     true,
			expectedError: "JWKS file must contain a 'keys' field",
		},
		{
			name:          "When file is empty JSON object it should return error",
			fileContent:   `{}`,
			setupFile:     true,
			expectedError: "JWKS file must contain a 'keys' field",
		},
		{
			name:        "When JWKS has multiple keys it should pass validation",
			fileContent: `{"keys": [{"kty": "RSA", "kid": "key1"}, {"kty": "RSA", "kid": "key2"}]}`,
			setupFile:   true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var testFile string
			if tt.setupFile {
				tmpDir := t.TempDir()
				testFile = filepath.Join(tmpDir, "jwks.json")
				if err := os.WriteFile(testFile, []byte(tt.fileContent), 0644); err != nil {
					t.Fatalf("failed to create test file: %v", err)
				}
			} else {
				testFile = filepath.Join(t.TempDir(), "non-existent.json")
			}

			opts := &CreateOptions{
				ClusterOIDCJWKSFile: testFile,
			}

			err := opts.ValidateJWKSFile()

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

// TestCreateOutputJSONShape pins the create output JSON. The no-ingress case is
// the pre-existing shape: it must stay byte-identical so existing automation
// that diffs or parses the output is unaffected.
func TestCreateOutputJSONShape(t *testing.T) {
	base := func() *CreateOutput {
		return &CreateOutput{
			ProjectID:     "my-project",
			ProjectNumber: "123456789",
			InfraID:       "test-infra",
			WorkloadIdentityPool: WorkloadIdentityConfig{
				PoolID:     "test-infra-wi-pool",
				ProviderID: "test-infra-k8s-provider",
				Audience:   "//iam.googleapis.com/projects/123456789/locations/global/workloadIdentityPools/test-infra-wi-pool/providers/test-infra-k8s-provider",
			},
			ServiceAccounts: map[string]string{
				"cloud-controller": "test-infra-cloud-controller@my-project.iam.gserviceaccount.com",
				"cloud-network":    "test-infra-cloud-network@my-project.iam.gserviceaccount.com",
				"ctrlplane-op":     "test-infra-ctrlplane-op@my-project.iam.gserviceaccount.com",
				"gcp-pd-csi":       "test-infra-gcp-pd-csi@my-project.iam.gserviceaccount.com",
				"image-registry":   "test-infra-image-registry@my-project.iam.gserviceaccount.com",
				"nodepool-mgmt":    "test-infra-nodepool-mgmt@my-project.iam.gserviceaccount.com",
			},
		}
	}

	withoutIngress := `{
  "projectId": "my-project",
  "projectNumber": "123456789",
  "infraId": "test-infra",
  "workloadIdentityPool": {
    "poolId": "test-infra-wi-pool",
    "providerId": "test-infra-k8s-provider",
    "audience": "//iam.googleapis.com/projects/123456789/locations/global/workloadIdentityPools/test-infra-wi-pool/providers/test-infra-k8s-provider"
  },
  "serviceAccounts": {
    "cloud-controller": "test-infra-cloud-controller@my-project.iam.gserviceaccount.com",
    "cloud-network": "test-infra-cloud-network@my-project.iam.gserviceaccount.com",
    "ctrlplane-op": "test-infra-ctrlplane-op@my-project.iam.gserviceaccount.com",
    "gcp-pd-csi": "test-infra-gcp-pd-csi@my-project.iam.gserviceaccount.com",
    "image-registry": "test-infra-image-registry@my-project.iam.gserviceaccount.com",
    "nodepool-mgmt": "test-infra-nodepool-mgmt@my-project.iam.gserviceaccount.com"
  }
}`

	t.Run("When ingress is disabled the output should be unchanged", func(t *testing.T) {
		opts := &CreateOptions{OutputFile: filepath.Join(t.TempDir(), "iam-output.json")}
		if err := opts.writeOutput(base(), logr.Discard()); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		data, err := os.ReadFile(opts.OutputFile)
		if err != nil {
			t.Fatalf("reading output file: %v", err)
		}
		if string(data) != withoutIngress {
			t.Errorf("create output changed without ingress enabled:\n got: %s\nwant: %s", data, withoutIngress)
		}
	})

	t.Run("When ingress is enabled the output should carry the ingress service account", func(t *testing.T) {
		results := base()
		results.ServiceAccounts[IngressServiceAccountName] = "test-infra-ingress-op@my-project.iam.gserviceaccount.com"

		data, err := json.MarshalIndent(results, "", "  ")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		var decoded struct {
			ServiceAccounts map[string]string `json:"serviceAccounts"`
		}
		if err := json.Unmarshal(data, &decoded); err != nil {
			t.Fatalf("output is not valid JSON: %v", err)
		}
		if got := decoded.ServiceAccounts["ingress-op"]; got != "test-infra-ingress-op@my-project.iam.gserviceaccount.com" {
			t.Errorf("expected serviceAccounts.ingress-op to be the ingress email, got %q", got)
		}
		if len(decoded.ServiceAccounts) != 7 {
			t.Errorf("expected 7 service accounts, got %d", len(decoded.ServiceAccounts))
		}
	})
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
		{
			name:        "JWKS file skips discovery",
			opts:        CreateOptions{InfraID: "test-infra", ClusterOIDCJWKSFile: "/tmp/jwks.json"},
			effective:   &config.Config{Environment: "production", Region: "us-east1"},
			resolverErr: discoveryErr,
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
