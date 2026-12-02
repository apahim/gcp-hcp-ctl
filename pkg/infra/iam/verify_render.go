package iam

import (
	"fmt"
	"io"
)

// renderVerification writes the human-readable verification report.
func renderVerification(w io.Writer, verification *Verification) error {
	write := func(format string, args ...any) error {
		_, err := fmt.Fprintf(w, format, args...)
		return err
	}
	if err := write("Cluster: %s (infra ID: %s)\n", verification.Cluster, verification.InfraID); err != nil {
		return err
	}
	if err := write("Project: %s (number: %s)\n", verification.ProjectID, verification.ProjectNumber); err != nil {
		return err
	}
	if err := write("Contract applications (%d):\n", len(verification.Applications)); err != nil {
		return err
	}
	for _, application := range verification.Applications {
		verified := "verified"
		if !application.Verified {
			verified = "UNVERIFIED"
		}
		if err := write("  %s (UID: %q, digest: %s): %s\n", application.Name, application.UID, application.Digest, verified); err != nil {
			return err
		}
	}
	if err := write("Worker service account: %s: %s\n", verification.Worker.ID, verification.Worker.Status); err != nil {
		return err
	}
	if err := write("Custom roles:\n"); err != nil {
		return err
	}
	for _, role := range verification.Roles {
		line := fmt.Sprintf("  %s: %s (%d permissions)", role.ID, role.Status, len(role.ExpectedPermissions))
		if role.Label != "" {
			line = fmt.Sprintf("  %s (%s): %s (%d permissions)", role.ID, role.Label, role.Status, len(role.ExpectedPermissions))
		}
		if role.Detail != "" {
			line += fmt.Sprintf(" — %s", role.Detail)
		}
		if err := write("%s\n", line); err != nil {
			return err
		}
	}
	if err := write("Service accounts:\n"); err != nil {
		return err
	}
	for _, account := range verification.Accounts {
		if err := write("  %s: %s\n", account.ID, account.Status); err != nil {
			return err
		}
	}
	if err := write("Workload identity pool %s: %s\n", verification.Pool.ID, verification.Pool.Status); err != nil {
		return err
	}
	provider := fmt.Sprintf("Workload identity provider %s: %s (issuer: %s)", verification.Provider.ID, verification.Provider.Status, verification.Provider.ExpectedIssuer)
	if verification.Provider.ActualIssuer != "" {
		provider += fmt.Sprintf(" (actual: %s)", verification.Provider.ActualIssuer)
	}
	if err := write("%s\n", provider); err != nil {
		return err
	}
	if err := write("Grants (%d):\n", len(verification.Grants)); err != nil {
		return err
	}
	for _, grant := range verification.Grants {
		line := fmt.Sprintf("  %s as %s on %s: %s", grant.Member, grant.Role, grant.On, grant.Status)
		if grant.Detail != "" {
			line += fmt.Sprintf(" — %s", grant.Detail)
		}
		if err := write("%s\n", line); err != nil {
			return err
		}
	}
	if err := write("Cluster wiring:\n"); err != nil {
		return err
	}
	for _, wiring := range verification.Wiring {
		line := fmt.Sprintf("  %s: %s", wiring.ID, wiring.Status)
		if wiring.Detail != "" {
			line += fmt.Sprintf(" — %s", wiring.Detail)
		}
		if err := write("%s\n", line); err != nil {
			return err
		}
	}
	if verification.InSync {
		return write("Verification: IN SYNC\n")
	}
	drift := verification.DriftCount()
	return write("Verification: DRIFT — %d finding(s) require attention\n", drift)
}
