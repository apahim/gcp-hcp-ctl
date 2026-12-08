package cli

import (
	"context"
	"time"

	"github.com/openshift-online/gcp-hcp-ctl/pkg/config"
	"github.com/openshift-online/gcp-hcp-ctl/pkg/update"
	"github.com/spf13/cobra"
)

// updateCheckTimeout bounds the once-daily GitHub request so an offline or
// slow network cannot meaningfully delay any command.
const updateCheckTimeout = 2 * time.Second

// newUpdateChecker builds the outdated-version checker; tests replace it to
// inject a fake GitHub API and cache location.
var newUpdateChecker = update.NewChecker

// maybeWarnOutdated prints a warning to stderr when a newer release exists.
// The check is best-effort and silent on every failure. It is skipped for
// machine-readable output formats, commands that manage the CLI itself
// (update, completion, help), development builds, and when disabled by the
// environment or the config file.
func maybeWarnOutdated(cmd *cobra.Command, cfg *config.Config) {
	if cfg.Output != "" && cfg.Output != "text" {
		return
	}
	if cfg.UpdateCheck != nil && !*cfg.UpdateCheck {
		return
	}
	if updateWarningSkipped(cmd) {
		return
	}
	ctx, cancel := context.WithTimeout(cmd.Context(), updateCheckTimeout)
	defer cancel()
	newUpdateChecker(version).WarnIfOutdated(ctx, cmd.ErrOrStderr())
}

// updateWarningSkipped reports whether the command's own output wins over the
// outdated warning: the update command reports versions itself, the
// completion and help output is consumed verbatim, and Cobra's hidden
// __complete request commands (shell tab completion) must never wait on a
// network check.
func updateWarningSkipped(cmd *cobra.Command) bool {
	switch cmd.Name() {
	case "update", "completion", "help", "__complete", "__completeNoDesc":
		return true
	}
	return false
}
