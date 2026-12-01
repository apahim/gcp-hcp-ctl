// Package wifconfigtemplate provides read-only discovery of installation IAM
// contract templates and their canonical content digests.
package wifconfigtemplate

import (
	"context"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/openshift-online/gcp-hcp-ctl/pkg/auth"
	"github.com/openshift-online/gcp-hcp-ctl/pkg/config"
	"github.com/openshift-online/gcp-hcp-ctl/pkg/discovery"
	"github.com/openshift-online/gcp-hcp-ctl/pkg/internal/access"
	"github.com/openshift-online/gcp-hcp-ctl/pkg/output"
	"github.com/openshift-online/gcp-hcp-ctl/pkg/platformapi"
	gcpv1 "github.com/openshift-online/gecko/platform-api/api/public/v1"
	"github.com/spf13/cobra"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

type clientKey struct{}

type regionResolver interface {
	Region(context.Context, *config.Config) (discovery.RegionInfo, error)
}

// NewWIFConfigTemplateCmd returns the read-only wifconfigtemplate command group.
func NewWIFConfigTemplateCmd() *cobra.Command { return newCommand(discovery.NewResolver()) }

// newCommand builds the read-only catalog group and resolves its endpoint independently of
// project context.
func newCommand(resolver regionResolver) *cobra.Command {
	group := &cobra.Command{
		Args:  cobra.NoArgs,
		RunE:  func(cmd *cobra.Command, _ []string) error { return cmd.Help() },
		Use:   "wifconfigtemplate",
		Short: "Discover installation IAM contract templates",
		Long:  "List and inspect immutable installation IAM contract templates (WIFConfigTemplate). All authenticated users can read the catalog. Project values from flags, environment, and config are accepted but ignored; --region selects the service instance. Templates are managed privately, not through this command. The canonical content digest shown in text output is computed locally from the served contract.",
	}
	group.PersistentPreRunE = func(cmd *cobra.Command, args []string) error {
		if parent := group.Parent(); parent != nil && parent.PersistentPreRunE != nil {
			if err := parent.PersistentPreRunE(cmd, args); err != nil {
				return err
			}
		}
		if cmd == group {
			return nil
		}
		endpoint, _ := cmd.Flags().GetString("api-endpoint")
		environment, _ := cmd.Flags().GetString("environment")
		region, _ := cmd.Flags().GetString("region")
		// API-only discovery must not fetch an OIDC issuer when an explicit API
		// endpoint is already available, including during discovery outages.
		if strings.TrimSpace(endpoint) == "" {
			info, err := resolver.Region(cmd.Context(), &config.Config{Environment: environment, Region: region})
			if err != nil {
				return err
			}
			endpoint = info.PlatformAPIEndpoint
		}
		if strings.TrimSpace(endpoint) == "" {
			return discovery.EndpointRequiredError(discovery.KindAPI, environment)
		}
		if access.Client(cmd) != nil {
			return nil
		}
		client, err := platformapi.NewWIFConfigTemplateClient(endpoint, auth.NewTokenSource(auth.PlatformAPIAudience))
		if err != nil {
			return err
		}
		cmd.SetContext(context.WithValue(cmd.Context(), clientKey{}, client))
		return nil
	}
	group.AddCommand(newListCmd(), newGetCmd())
	return group
}

// client selects an injected test client or the authenticated catalog client created during
// pre-run.
func client(cmd *cobra.Command) platformapi.WIFConfigTemplateInterface {
	if c := access.Client(cmd); c != nil {
		return c.WIFConfigTemplates()
	}
	return cmd.Context().Value(clientKey{}).(platformapi.WIFConfigTemplateInterface)
}

// prepareTemplate applies the catalog's minimal CLI output contract without
// mutating the API response. In particular, do not surface managedFields or GitOps data.
func prepareTemplate(template *gcpv1.WIFConfigTemplate) *gcpv1.WIFConfigTemplate {
	template = template.DeepCopy()
	template.TypeMeta = metav1.TypeMeta{APIVersion: gcpv1.GroupVersion.String(), Kind: "WIFConfigTemplate"}
	template.ObjectMeta = metav1.ObjectMeta{Name: template.Name, CreationTimestamp: template.CreationTimestamp}
	return template
}

// newListCmd aggregates the catalog and prints stable, minimal metadata with the
// locally computed canonical digest in text output only.
func newListCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "List installation IAM contract templates (project is ignored)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			templates, err := client(cmd).List(cmd.Context())
			if err != nil {
				return fmt.Errorf("listing WIFConfigTemplates: %w", err)
			}
			templates = templates.DeepCopy()
			templates.TypeMeta = metav1.TypeMeta{APIVersion: gcpv1.GroupVersion.String(), Kind: "WIFConfigTemplateList"}
			templates.Continue = ""
			templates.RemainingItemCount = nil
			if templates.Items == nil {
				templates.Items = []gcpv1.WIFConfigTemplate{}
			}
			for i := range templates.Items {
				templates.Items[i] = *prepareTemplate(&templates.Items[i])
			}
			sort.SliceStable(templates.Items, func(i, j int) bool { return templates.Items[i].Name < templates.Items[j].Name })
			if access.Format(cmd) != output.FormatText {
				return access.Structured(cmd, templates)
			}
			digests := make([]string, len(templates.Items))
			for i := range templates.Items {
				digest, err := Digest(templates.Items[i].Spec)
				if err != nil {
					return fmt.Errorf("computing digest for %s: %w", templates.Items[i].Name, err)
				}
				digests[i] = digest
			}
			table := output.NewTable(cmd.OutOrStdout(), "NAME", "VERIFIED", "DIGEST", "AGE")
			for i, template := range templates.Items {
				table.AddRow(template.Name, strconv.FormatBool(Verified(template.Spec)), digests[i], access.Age(template.CreationTimestamp))
			}
			return table.Flush()
		},
	}
}

// newGetCmd prints one contract with its components, roles and grants, plus the locally
// computed canonical digest in text output only.
func newGetCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "get <name>",
		Short: "Get an installation IAM contract template (project is ignored)",
		Args:  access.Named,
		RunE: func(cmd *cobra.Command, args []string) error {
			template, err := client(cmd).Get(cmd.Context(), args[0])
			if err != nil {
				return fmt.Errorf("getting WIFConfigTemplate: %w", err)
			}
			template = prepareTemplate(template)
			if access.Format(cmd) != output.FormatText {
				return access.Structured(cmd, template)
			}
			return printTemplate(cmd, template)
		},
	}
}

// printTemplate renders the complete public contract in text form. The digest is
// computed locally and never added to structured API output.
func printTemplate(cmd *cobra.Command, template *gcpv1.WIFConfigTemplate) error {
	digest, err := Digest(template.Spec)
	if err != nil {
		return fmt.Errorf("computing digest: %w", err)
	}
	iam := template.Spec.IAM
	out := cmd.OutOrStdout()
	if _, err := fmt.Fprintf(out, "Name: %s\nVerified: %t\nAge: %s\nDigest: %s\n", template.Name, Verified(template.Spec), access.Age(template.CreationTimestamp), digest); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(out, "Components: %s\n", strings.Join(iam.RequiredComponents, ", ")); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(out, "Naming:\n  Custom role ID: %s\n  Workload identity pool: %s\n  Workload identity provider: %s\n", iam.Naming.CustomRoleIDTemplate, iam.Naming.WorkloadIdentityPoolIDTemplate, iam.Naming.WorkloadIdentityProviderIDTemplate); err != nil {
		return err
	}
	if _, err := fmt.Fprint(out, "Service accounts:\n"); err != nil {
		return err
	}
	accounts := make([]gcpv1.WIFConfigServiceAccount, len(iam.ServiceAccounts))
	copy(accounts, iam.ServiceAccounts)
	sort.SliceStable(accounts, func(i, j int) bool { return accounts[i].Name < accounts[j].Name })
	for _, account := range accounts {
		if _, err := fmt.Fprintf(out, "  %s (%s)\n", account.Name, account.AccountIDTemplate); err != nil {
			return err
		}
		for _, subject := range account.WorkloadIdentitySubjects {
			if _, err := fmt.Fprintf(out, "    subject: %s\n", subject); err != nil {
				return err
			}
		}
	}
	if _, err := fmt.Fprint(out, "Roles:\n"); err != nil {
		return err
	}
	roles := make([]gcpv1.WIFConfigRole, len(iam.Roles))
	copy(roles, iam.Roles)
	sort.SliceStable(roles, func(i, j int) bool { return roles[i].Name < roles[j].Name })
	for _, role := range roles {
		if _, err := fmt.Fprintf(out, "  %s (%d permissions)\n", role.Name, len(role.Permissions)); err != nil {
			return err
		}
	}
	if _, err := fmt.Fprint(out, "Role bindings:\n"); err != nil {
		return err
	}
	for _, binding := range iam.RoleBindings {
		if _, err := fmt.Fprintf(out, "  %s -> %s (%s)\n", binding.ServiceAccountReference, binding.RoleReference, binding.Scope.Kind); err != nil {
			return err
		}
	}
	if _, err := fmt.Fprintf(out, "Workload identity bindings:\n  %s -> %s\n", iam.WorkloadIdentityBindings.Role, strings.Join(iam.WorkloadIdentityBindings.ServiceAccountReferences, ", ")); err != nil {
		return err
	}
	for _, binding := range iam.ServiceAccountRoleBindings {
		if _, err := fmt.Fprintf(out, "Service account role bindings:\n  %s on %s -> %s\n", binding.Role, binding.Scope.Reference, strings.Join(binding.MemberServiceAccountReferences, ", ")); err != nil {
			return err
		}
	}
	return nil
}
