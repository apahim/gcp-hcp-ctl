package iam

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/go-logr/logr"
	"github.com/openshift-online/gcp-hcp-ctl/pkg/config"
	"github.com/openshift-online/gcp-hcp-ctl/pkg/discovery"
	"github.com/openshift-online/gcp-hcp-ctl/pkg/platformapi"
	"github.com/spf13/cobra"
	"sigs.k8s.io/yaml"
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
		return newCreateCommand(&config.Config{Environment: "integration"}, &fakeOIDCResolver{err: errors.New("unreachable")})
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

func TestCreateDryRun(t *testing.T) {
	for _, tc := range []struct {
		name, format, version   string
		blocked, existingOutput bool
	}{
		{name: "text ready", format: "text"},
		{name: "text stream", format: "text", version: "5.0"},
		{name: "JSON stream", format: "json", version: "5.0"},
		{name: "YAML stream", format: "yaml", version: "5.0"},
		{name: "text blocked preserves receipt", format: "text", blocked: true, existingOutput: true},
		{name: "JSON ready preserves receipt", format: "json", existingOutput: true},
		{name: "JSON blocked", format: "json", blocked: true},
		{name: "YAML ready", format: "yaml"},
		{name: "YAML blocked preserves receipt", format: "yaml", blocked: true, existingOutput: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server, _ := previewCatalog(t, false)
			client, err := platformapi.NewClientForTest(server.URL, "test-project")
			if err != nil {
				t.Fatal(err)
			}
			cloud := newFakeApplyCloud(t)
			services := fakeServiceChecker{}
			if tc.blocked {
				services.err = errors.New("required service is disabled")
			}
			path := filepath.Join(t.TempDir(), "iam.json")
			if tc.existingOutput {
				if err := os.WriteFile(path, []byte("keep existing receipt"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			inputs := previewInputs()
			requested := inputs.Version
			if tc.version != "" {
				requested = tc.version
			}
			opts := &CreateOptions{
				ProjectID: inputs.ProjectID, InfraID: inputs.InfraID,
				Version: requested, ChannelGroup: inputs.ChannelGroup,
				OIDCIssuerURL: inputs.OIDCIssuerURL, OutputFile: path, DryRun: true,
			}
			cmd := &cobra.Command{}
			cmd.SetContext(t.Context())
			cmd.Flags().StringP("output", "o", tc.format, "")
			var out, stderr bytes.Buffer
			cmd.SetOut(&out)
			cmd.SetErr(&stderr)
			err = opts.runWithClients(cmd, cloud, services, client.Versions(), client.WIFConfigTemplates(), logr.Discard())
			if tc.blocked {
				if err == nil || !strings.Contains(err.Error(), "blocking condition(s)") {
					t.Fatalf("error = %v, want preflight refusal", err)
				}
			} else if err != nil {
				t.Fatal(err)
			}
			if tc.format == "text" {
				status := "READY"
				if tc.blocked {
					status = "BLOCKED"
				}
				if !strings.Contains(out.String(), "Version: "+inputs.Version+" (channel group: stable)") || !strings.Contains(out.String(), "Plan fingerprint: sha256:") || !strings.Contains(out.String(), "Preflight: "+status) || !strings.Contains(out.String(), "Nothing has been created yet.") {
					t.Fatalf("missing plan or preflight findings:\n%s", out.String())
				}
			} else {
				body := out.Bytes()
				if tc.format == "yaml" {
					body, err = yaml.YAMLToJSON(body)
					if err != nil {
						t.Fatal(err)
					}
				}
				var preview Preview
				if err := json.Unmarshal(body, &preview); err != nil {
					t.Fatalf("invalid preview: %v\n%s", err, body)
				}
				if preview.Version != inputs.Version || preview.Ready == tc.blocked || preview.Plan == nil || preview.Plan.InfraID != inputs.InfraID || preview.ContractDigest == "" || preview.Fingerprint == "" {
					t.Fatalf("unexpected preview: %+v", preview)
				}
			}
			if tc.blocked && !strings.Contains(out.String(), services.err.Error()) {
				t.Fatalf("missing blocking finding:\n%s", out.String())
			}
			if stderr.Len() != 0 {
				t.Fatalf("unexpected stderr: %s", stderr.String())
			}
			if len(cloud.createdRoles)+len(cloud.createdAccounts)+len(cloud.createdPools)+len(cloud.createdProviders)+cloud.projectGrantCalls+len(cloud.accountRoleGrants) != 0 {
				t.Fatal("dry run changed cloud resources")
			}
			data, err := os.ReadFile(path)
			if tc.existingOutput {
				if err != nil || string(data) != "keep existing receipt" {
					t.Fatalf("dry run overwrote receipt: %q %v", data, err)
				}
			} else if !os.IsNotExist(err) {
				t.Fatalf("dry run created a receipt: %q %v", data, err)
			}
		})
	}
}

func TestCreateWithoutDryRun(t *testing.T) {
	for _, tc := range []struct {
		name, version string
		blocked       bool
	}{
		{name: "exact ready creates resources", version: "5.0.2"},
		{name: "exact blocked writes receipt", version: "5.0.2", blocked: true},
		{name: "minor ready creates resources", version: "5.0"},
		{name: "minor blocked writes receipt", version: "5.0", blocked: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server, _ := previewCatalog(t, false)
			client, err := platformapi.NewClientForTest(server.URL, "test-project")
			if err != nil {
				t.Fatal(err)
			}
			cloud := newFakeApplyCloud(t)
			services := fakeServiceChecker{}
			if tc.blocked {
				services.err = errors.New("required service is disabled")
			}
			inputs := previewInputs()
			opts := &CreateOptions{
				ProjectID: inputs.ProjectID, InfraID: inputs.InfraID,
				Version: tc.version, ChannelGroup: inputs.ChannelGroup,
				OIDCIssuerURL: inputs.OIDCIssuerURL, OutputFile: filepath.Join(t.TempDir(), "iam.json"),
			}
			cmd := &cobra.Command{}
			cmd.SetContext(t.Context())
			cmd.SetOut(io.Discard)
			cmd.SetErr(io.Discard)
			err = opts.runWithClients(cmd, cloud, services, client.Versions(), client.WIFConfigTemplates(), logr.Discard())
			if tc.blocked {
				if err == nil || !strings.Contains(err.Error(), "blocking condition(s)") {
					t.Fatalf("error = %v, want preflight refusal", err)
				}
			} else if err != nil {
				t.Fatal(err)
			}
			data, err := os.ReadFile(opts.OutputFile)
			if err != nil {
				t.Fatal(err)
			}
			var receipt Receipt
			if err := json.Unmarshal(data, &receipt); err != nil {
				t.Fatal(err)
			}
			wantStatus := ReceiptComplete
			if tc.blocked {
				wantStatus = ReceiptBlocked
			}
			if receipt.Version != inputs.Version || receipt.Status != wantStatus || (len(cloud.createdRoles) > 0) == tc.blocked {
				t.Fatalf("version = %q, status = %s, created roles = %v", receipt.Version, receipt.Status, cloud.createdRoles)
			}
		})
	}
}

func TestCreateDryRunRequiresVersion(t *testing.T) {
	resolver := &fakeOIDCResolver{err: errors.New("discovery must not run")}
	cmd := newCreateCommand(&config.Config{}, resolver)
	cmd.SetOut(io.Discard)
	cmd.SetErr(io.Discard)
	cmd.SetArgs([]string{"abc", "--dry-run"})
	if err := cmd.Execute(); err == nil || !strings.Contains(err.Error(), "--version is required") {
		t.Fatalf("error = %v, want missing version", err)
	}
	if resolver.calls != 0 {
		t.Fatalf("unexpected discovery: %d calls", resolver.calls)
	}
}

func TestCreateVersionPolicy(t *testing.T) {
	for _, tc := range []struct {
		name, environment, version string
		reject                     bool
	}{
		{name: "production minor", environment: "production", version: "5.0"},
		{name: "default minor", version: "5.0"},
		{name: "default rejects patch", version: "5.0.2", reject: true},
		{name: "production rejects patch", environment: "production", version: "5.0.2", reject: true},
		{name: "production rejects prerelease", environment: "prod", version: "5.1.0-ec.3", reject: true},
		{name: "production alias rejects patch", environment: " PRD ", version: "5.0.2", reject: true},
		{name: "production rejects malformed minor", environment: "production", version: "05.0", reject: true},
		{name: "stage patch", environment: "stage", version: "5.0.2"},
		{name: "integration prerelease", environment: "integration", version: "5.1.0-ec.3"},
		{name: "CI nightly", environment: "run.platform-ci", version: "5.0.0-0.nightly-2026-12-09-010000"},
		{name: "development patch", environment: "dev", version: "5.0.2"},
		{name: "non-production minor", environment: "integration", version: "5.0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resolver := &fakeOIDCResolver{err: errors.New("discovery reached")}
			cmd := newCreateCommand(&config.Config{Environment: tc.environment}, resolver)
			cmd.Flags().String("project", "test-project", "")
			cmd.SetOut(io.Discard)
			cmd.SetErr(io.Discard)
			cmd.SetArgs([]string{"abc", "--version", tc.version})
			err := cmd.Execute()
			if tc.reject {
				if err == nil || !strings.Contains(err.Error(), "must be major.minor") || resolver.calls != 0 {
					t.Fatalf("error = %v, discovery calls = %d, want policy refusal before discovery", err, resolver.calls)
				}
			} else if err == nil || !strings.Contains(err.Error(), "discovery reached") || resolver.calls != 1 {
				t.Fatalf("error = %v, discovery calls = %d, want policy accepted", err, resolver.calls)
			}
		})
	}
}
