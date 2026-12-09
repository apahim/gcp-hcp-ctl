package update

import (
	"bytes"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

// failingReader simulates a stdin I/O failure: every read returns the error.
type failingReader struct{ err error }

func (r failingReader) Read(_ []byte) (int, error) { return 0, r.err }

func TestUpdateCmdAlreadyUpToDate(t *testing.T) {
	markReleaseBuild(t)
	server, _, _ := newFakeGitHub(t, "v0.2.0", nil)
	cmd := newUpdateCmd("v0.2.0", NewClient(WithBaseURL(server.URL)))
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetArgs([]string{})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("Execute: %v", err)
	}
	for _, want := range []string{"Current version: v0.2.0", "Latest version:  v0.2.0", "Already up to date."} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output missing %q:\n%s", want, out.String())
		}
	}
}

func TestUpdateCmdCheckOnly(t *testing.T) {
	markReleaseBuild(t)
	assets := releaseAssets(t, []byte("new-binary"))
	server, _, _ := newFakeGitHub(t, "v0.2.0", assets)
	exe := fakeExecutable(t, "old-binary")

	cmd := newUpdateCmd("v0.1.0", NewClient(WithBaseURL(server.URL)))
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetArgs([]string{"--check"})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if !strings.Contains(out.String(), "Update available: v0.1.0 -> v0.2.0") {
		t.Errorf("output missing the update-available line:\n%s", out.String())
	}
	got, _ := os.ReadFile(exe)
	if string(got) != "old-binary" {
		t.Error("--check replaced the executable")
	}
}

func TestUpdateCmdUpdatesWithYes(t *testing.T) {
	markReleaseBuild(t)
	assets := releaseAssets(t, []byte("new-binary"))
	server, _, _ := newFakeGitHub(t, "v0.2.0", assets)
	exe := fakeExecutable(t, "old-binary")

	cmd := newUpdateCmd("v0.1.0", NewClient(WithBaseURL(server.URL)))
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetArgs([]string{"--yes"})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("Execute: %v", err)
	}
	got, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "new-binary" {
		t.Errorf("executable content = %q, want the new binary", got)
	}
	if !strings.Contains(out.String(), "Successfully updated to v0.2.0") {
		t.Errorf("output missing the success line:\n%s", out.String())
	}
	if strings.Contains(out.String(), "[y/N]") {
		t.Errorf("--yes still prompted:\n%s", out.String())
	}
}

func TestUpdateCmdPromptAccepted(t *testing.T) {
	markReleaseBuild(t)
	assets := releaseAssets(t, []byte("new-binary"))
	server, _, _ := newFakeGitHub(t, "v0.2.0", assets)
	exe := fakeExecutable(t, "old-binary")

	cmd := newUpdateCmd("v0.1.0", NewClient(WithBaseURL(server.URL)))
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetIn(strings.NewReader("y\n"))
	cmd.SetArgs([]string{})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("Execute: %v", err)
	}
	got, _ := os.ReadFile(exe)
	if string(got) != "new-binary" {
		t.Errorf("executable content = %q, want the new binary", got)
	}
}

func TestUpdateCmdPromptDeclined(t *testing.T) {
	markReleaseBuild(t)
	assets := releaseAssets(t, []byte("new-binary"))
	server, _, _ := newFakeGitHub(t, "v0.2.0", assets)
	exe := fakeExecutable(t, "old-binary")

	cmd := newUpdateCmd("v0.1.0", NewClient(WithBaseURL(server.URL)))
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetIn(strings.NewReader("n\n"))
	cmd.SetArgs([]string{})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if !strings.Contains(out.String(), "Update aborted.") {
		t.Errorf("output missing the abort line:\n%s", out.String())
	}
	got, _ := os.ReadFile(exe)
	if string(got) != "old-binary" {
		t.Error("a declined prompt replaced the executable")
	}
}

func TestUpdateCmdPromptEofAborts(t *testing.T) {
	markReleaseBuild(t)
	assets := releaseAssets(t, []byte("new-binary"))
	server, _, _ := newFakeGitHub(t, "v0.2.0", assets)
	exe := fakeExecutable(t, "old-binary")

	cmd := newUpdateCmd("v0.1.0", NewClient(WithBaseURL(server.URL)))
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetIn(strings.NewReader(""))
	cmd.SetArgs([]string{})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("Execute: %v", err)
	}
	got, _ := os.ReadFile(exe)
	if string(got) != "old-binary" {
		t.Error("a closed stdin replaced the executable")
	}
}

// Affirmative input followed by EOF (without a trailing newline) must still
// be accepted.
func TestUpdateCmdPromptAcceptedWithoutNewline(t *testing.T) {
	markReleaseBuild(t)
	assets := releaseAssets(t, []byte("new-binary"))
	server, _, _ := newFakeGitHub(t, "v0.2.0", assets)
	exe := fakeExecutable(t, "old-binary")

	cmd := newUpdateCmd("v0.1.0", NewClient(WithBaseURL(server.URL)))
	cmd.SetOut(&bytes.Buffer{})
	cmd.SetIn(strings.NewReader("y"))
	cmd.SetArgs([]string{})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("Execute: %v", err)
	}
	got, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "new-binary" {
		t.Errorf("executable content = %q, want the new binary", got)
	}
}

// A stdin I/O failure must surface as an error, not a polite decline.
func TestUpdateCmdPromptInputError(t *testing.T) {
	markReleaseBuild(t)
	assets := releaseAssets(t, []byte("new-binary"))
	server, _, _ := newFakeGitHub(t, "v0.2.0", assets)
	exe := fakeExecutable(t, "old-binary")

	cmd := newUpdateCmd("v0.1.0", NewClient(WithBaseURL(server.URL)))
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetIn(failingReader{err: errors.New("stdin is broken")})
	cmd.SetArgs([]string{})
	err := cmd.Execute()
	if err == nil || !strings.Contains(err.Error(), "stdin is broken") {
		t.Fatalf("error = %v, want the stdin failure to surface", err)
	}
	got, _ := os.ReadFile(exe)
	if string(got) != "old-binary" {
		t.Error("an input failure replaced the executable")
	}
	if strings.Contains(out.String(), "Update aborted.") {
		t.Errorf("an input failure was reported as a user decline:\n%s", out.String())
	}
}

func TestUpdateCmdDevBuildRequiresForce(t *testing.T) {
	assets := releaseAssets(t, []byte("new-binary"))
	server, _, _ := newFakeGitHub(t, "v0.2.0", assets)
	exe := fakeExecutable(t, "old-binary")

	cmd := newUpdateCmd("dev", NewClient(WithBaseURL(server.URL)))
	cmd.SetOut(&bytes.Buffer{})
	cmd.SetArgs([]string{"--yes"})
	err := cmd.Execute()
	if err == nil || !strings.Contains(err.Error(), "--force") {
		t.Fatalf("error = %v, want a dev-build refusal mentioning --force", err)
	}
	got, _ := os.ReadFile(exe)
	if string(got) != "old-binary" {
		t.Error("a dev build was replaced without --force")
	}

	cmd = newUpdateCmd("dev", NewClient(WithBaseURL(server.URL)))
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetArgs([]string{"--yes", "--force"})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("Execute with --force: %v", err)
	}
	got, err = os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "new-binary" {
		t.Errorf("executable content = %q, want the new binary", got)
	}
}

// A local build at a clean release tag parses as a release version but
// lacks the release-pipeline stamp; it must not be replaced without
// --force, even though a newer release exists.
func TestUpdateCmdUnstampedTagRequiresForce(t *testing.T) {
	assets := releaseAssets(t, []byte("new-binary"))
	server, _, _ := newFakeGitHub(t, "v0.2.0", assets)
	exe := fakeExecutable(t, "old-binary")

	cmd := newUpdateCmd("v0.1.0", NewClient(WithBaseURL(server.URL)))
	cmd.SetOut(&bytes.Buffer{})
	cmd.SetArgs([]string{"--yes"})
	err := cmd.Execute()
	if err == nil || !strings.Contains(err.Error(), "--force") {
		t.Fatalf("error = %v, want an unstamped-build refusal mentioning --force", err)
	}
	got, _ := os.ReadFile(exe)
	if string(got) != "old-binary" {
		t.Error("an unstamped local build was replaced without --force")
	}

	cmd = newUpdateCmd("v0.1.0", NewClient(WithBaseURL(server.URL)))
	cmd.SetOut(&bytes.Buffer{})
	cmd.SetArgs([]string{"--yes", "--force"})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("Execute with --force: %v", err)
	}
	got, err = os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "new-binary" {
		t.Errorf("executable content = %q, want the new binary", got)
	}
}

func TestUpdateCmdAPIFailure(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer server.Close()

	cmd := newUpdateCmd("v0.1.0", NewClient(WithBaseURL(server.URL)))
	cmd.SetOut(&bytes.Buffer{})
	cmd.SetArgs([]string{"--yes"})
	err := cmd.Execute()
	if err == nil || !strings.Contains(err.Error(), "checking the latest release") {
		t.Fatalf("error = %v, want a latest-release check failure", err)
	}
}

func TestUpdateCmdInvalidLatestTag(t *testing.T) {
	server, _, _ := newFakeGitHub(t, "not-a-version", nil)
	cmd := newUpdateCmd("v0.1.0", NewClient(WithBaseURL(server.URL)))
	cmd.SetOut(&bytes.Buffer{})
	cmd.SetArgs([]string{"--yes"})
	err := cmd.Execute()
	if err == nil || !strings.Contains(err.Error(), "not a valid version") {
		t.Fatalf("error = %v, want an invalid-tag error", err)
	}
}
