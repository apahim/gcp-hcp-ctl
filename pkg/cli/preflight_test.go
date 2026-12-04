package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"sigs.k8s.io/yaml"
)

func TestPreflightValidationThroughRoot(t *testing.T) {
	for _, tc := range []struct {
		name, config, iam, network, wantErr string
		args                                []string
	}{
		{name: "project required", wantErr: "project is required"},
		{name: "project-only skips endpoint discovery", config: "project: test-project\nenvironment: invalid environment\n", wantErr: "no-credentials.json"},
		{name: "both files required", config: "project: test-project\n", args: []string{"--iam-config-file", "iam.json"}, wantErr: "pass both"},
		{name: "IAM file required with network file", config: "project: test-project\n", args: []string{"--network-config-file", "network.json"}, wantErr: "pass both"},
		{name: "region required", config: "project: test-project\n", args: []string{"--iam-config-file", "iam.json", "--network-config-file", "network.json"}, wantErr: "region is required"},
		{name: "malformed IAM", config: "project: test-project\nregion: us-central1\n", iam: "{", args: []string{"--iam-config-file", "iam.json", "--network-config-file", "network.json"}, wantErr: "parsing IAM config"},
		{name: "partial IAM receipt rejected by shared loader", config: "project: test-project\nregion: us-central1\n", iam: `{"status":"partial"}`, args: []string{"--iam-config-file", "iam.json", "--network-config-file", "network.json"}, wantErr: "partial receipt"},
		{name: "legacy IAM rejected by shared loader", config: "project: test-project\nregion: us-central1\n", iam: `{}`, args: []string{"--iam-config-file", "iam.json", "--network-config-file", "network.json"}, wantErr: "not a receipt"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, name := range []string{"GCPHCPCTL_PROJECT", "GCPHCPCTL_REGION", "GCPHCPCTL_ENVIRONMENT", "GCPHCPCTL_API_ENDPOINT", "GCPHCPCTL_OIDC_ENDPOINT", "GCPHCPCTL_VERBOSITY"} {
				t.Setenv(name, "")
			}
			dir := t.TempDir()
			t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", filepath.Join(dir, "no-credentials.json"))
			configPath := filepath.Join(dir, "config.yaml")
			if err := os.WriteFile(configPath, []byte(tc.config), 0600); err != nil {
				t.Fatal(err)
			}
			for name, content := range map[string]string{"iam.json": tc.iam, "network.json": tc.network} {
				if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0600); err != nil {
					t.Fatal(err)
				}
			}
			args := []string{"preflight", "--config", configPath}
			if len(tc.args) != 0 {
				args = append(args, "--api-endpoint", "https://api.example.test", "--oidc-endpoint", "https://oidc.example.test")
			}
			for _, arg := range tc.args {
				if arg == "iam.json" || arg == "network.json" {
					arg = filepath.Join(dir, arg)
				}
				args = append(args, arg)
			}
			root := newRootCmd()
			var out, stderr bytes.Buffer
			root.SetOut(&out)
			root.SetErr(&stderr)
			root.SetArgs(args)
			if err := root.Execute(); err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error = %v, want %q", err, tc.wantErr)
			}
			if out.Len() != 0 {
				t.Fatalf("invalid inputs printed a result: %s", out.String())
			}
			for name, content := range map[string]string{"iam.json": tc.iam, "network.json": tc.network} {
				data, err := os.ReadFile(filepath.Join(dir, name))
				if err != nil || string(data) != content {
					t.Fatalf("input file %s changed: %q %v", name, data, err)
				}
			}
		})
	}
}

func TestPreflightReportThroughRoot(t *testing.T) {
	for _, format := range []string{"text", "json", "yaml"} {
		for _, blocked := range []bool{false, true} {
			name := format + " ready"
			if blocked {
				name = format + " blocked"
			}
			t.Run(name, func(t *testing.T) {
				for _, name := range []string{"GCPHCPCTL_PROJECT", "GCPHCPCTL_REGION", "GCPHCPCTL_ENVIRONMENT", "GCPHCPCTL_API_ENDPOINT", "GCPHCPCTL_OIDC_ENDPOINT", "GCPHCPCTL_VERBOSITY"} {
					t.Setenv(name, "")
				}
				path := filepath.Join(t.TempDir(), "config.yaml")
				if err := os.WriteFile(path, []byte("project: file-project\noutput: "+format+"\n"), 0600); err != nil {
					t.Fatal(err)
				}
				root := newRootCmd()
				cmd := childCommand(t, root, "preflight")
				// Keep root configuration and reporting, replacing cloud reads.
				cmd.RunE = func(cmd *cobra.Command, _ []string) error {
					project, _ := cmd.Flags().GetString("project")
					report := &preflightReport{Project: project, Ready: true}
					report.add("Project readiness", nil)
					if blocked {
						report.add("Existing network", os.ErrPermission)
					}
					return report.write(cmd)
				}
				var out, stderr bytes.Buffer
				root.SetOut(&out)
				root.SetErr(&stderr)
				root.SetArgs([]string{"preflight", "--config", path, "--project", "flag-project"})
				err := root.Execute()
				if (err != nil) != blocked {
					t.Fatalf("error = %v, blocked = %v", err, blocked)
				}
				if format == "text" {
					status := "READY"
					if blocked {
						status = "BLOCKED"
					}
					if !strings.Contains(out.String(), "Preflight: "+status) {
						t.Fatalf("missing status: %s", out.String())
					}
				} else {
					body := out.Bytes()
					if format == "yaml" {
						body, err = yaml.YAMLToJSON(body)
						if err != nil {
							t.Fatal(err)
						}
					}
					var report preflightReport
					if err := json.Unmarshal(body, &report); err != nil {
						t.Fatalf("invalid structured output: %s\n%v", body, err)
					}
					if report.Ready == blocked || report.Project != "flag-project" || len(report.Checks) == 0 {
						t.Fatalf("unexpected report: %+v", report)
					}
				}
			})
		}
	}
}
