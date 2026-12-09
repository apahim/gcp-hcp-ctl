package iam

import (
	"errors"
	"strings"
	"testing"

	"github.com/openshift-online/gcp-hcp-ctl/internal/exit"
	"github.com/openshift-online/gcp-hcp-ctl/pkg/config"
)

// TestIAMUsageErrorsExitTwo checks pre-run failures — argument counts, flag
// validation, required flags — exit 2, never 1: the iam subcommands document
// exit 1 as a result (drift found, aborted at confirmation), and a usage
// error must not be readable as one.
func TestIAMUsageErrorsExitTwo(t *testing.T) {
	tests := []struct {
		name   string
		args   []string
		wantIn string
	}{
		{
			name:   "destroy without an argument",
			args:   []string{"destroy"},
			wantIn: "accepts 1 arg(s), received 0",
		},
		{
			name:   "verify without an argument",
			args:   []string{"verify"},
			wantIn: "accepts 1 arg(s), received 0",
		},
		{
			name:   "verify without a project",
			args:   []string{"verify", "my-cluster"},
			wantIn: "--project is required",
		},
		{
			name:   "create without an infra ID source",
			args:   []string{"create", "--version", "5.0.2", "--project", "test-project"},
			wantIn: "an infra ID is required",
		},
		{
			name:   "create without a version",
			args:   []string{"create", "abc", "--project", "test-project"},
			wantIn: "--version is required",
		},
		{
			name:   "production create with exact version",
			args:   []string{"create", "abc", "--version", "5.0.2", "--project", "test-project"},
			wantIn: "must be major.minor",
		},
		{
			name:   "update without a version",
			args:   []string{"update", "my-cluster", "--project", "test-project"},
			wantIn: "--version is required",
		},
	}
	for _, tt := range tests {
		t.Run("When "+tt.name+" it should exit 2", func(t *testing.T) {
			cmd := NewIAMCmd(&config.Config{})
			// --project is a root persistent flag in production; provide the
			// same surface to the standalone command tree.
			cmd.PersistentFlags().String("project", "", "GCP project ID")
			cmd.SetArgs(tt.args)
			err := cmd.Execute()
			if err == nil {
				t.Fatal("expected an error")
			}
			var coded *exit.Error
			if !errors.As(err, &coded) {
				t.Fatalf("error %v is not an exit.Error; want usage exit code 2", err)
			}
			if coded.Code != 2 {
				t.Fatalf("exit code = %d, want 2 (usage), error: %v", coded.Code, err)
			}
			if !strings.Contains(err.Error(), tt.wantIn) {
				t.Fatalf("error %q does not contain %q", err, tt.wantIn)
			}
		})
	}
}
