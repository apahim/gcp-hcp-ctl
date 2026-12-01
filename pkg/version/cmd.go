package version

import (
	"context"
	"fmt"
	"strings"

	"github.com/openshift-online/gcp-hcp-ctl/pkg/auth"
	"github.com/openshift-online/gcp-hcp-ctl/pkg/config"
	"github.com/openshift-online/gcp-hcp-ctl/pkg/discovery"
	"github.com/openshift-online/gcp-hcp-ctl/pkg/platformapi"
	"github.com/spf13/cobra"
)

type contextKey string

const clientKey contextKey = "platform-api-client"

type regionResolver interface {
	Region(context.Context, *config.Config) (discovery.RegionInfo, error)
}

// NewVersionCmd returns the "versions" command group.
func NewVersionCmd() *cobra.Command { return newCommand(discovery.NewResolver()) }

// newCommand builds the versions group with an injectable endpoint resolver.
// When no explicit API endpoint is configured, the endpoint is resolved from
// the selected environment and region, like the cluster and nodepool commands.
func newCommand(resolver regionResolver) *cobra.Command {
	var versionsCmd *cobra.Command
	versionsCmd = &cobra.Command{
		Use:   "versions",
		Short: "View supported OpenShift versions",
		Long:  "Get and list OpenShift versions supported by GCP HCP.",
		PersistentPreRunE: func(cmd *cobra.Command, args []string) error {
			if parent := versionsCmd.Parent(); parent != nil && parent.PersistentPreRunE != nil {
				if err := parent.PersistentPreRunE(cmd, args); err != nil {
					return err
				}
			}

			apiEndpoint, err := cmd.Flags().GetString("api-endpoint")
			if err != nil {
				return fmt.Errorf("reading platform API endpoint: %w", err)
			}
			project, err := cmd.Flags().GetString("project")
			if err != nil {
				return fmt.Errorf("reading project: %w", err)
			}
			environment, err := cmd.Flags().GetString("environment")
			if err != nil {
				return fmt.Errorf("reading environment: %w", err)
			}
			region, err := cmd.Flags().GetString("region")
			if err != nil {
				return fmt.Errorf("reading region: %w", err)
			}

			// Match platformrole: a whitespace-only endpoint is treated as absent
			// so discovery still runs.
			if strings.TrimSpace(apiEndpoint) == "" {
				info, err := resolver.Region(cmd.Context(), &config.Config{Environment: environment, Region: region})
				if err != nil {
					return err
				}
				apiEndpoint = info.PlatformAPIEndpoint
			}
			if strings.TrimSpace(apiEndpoint) == "" {
				return discovery.EndpointRequiredError(discovery.KindAPI, environment)
			}
			// Tests inject a client to exercise resolution without credentials.
			if cmd.Context().Value(clientKey) != nil {
				return nil
			}
			client, err := newClient(apiEndpoint, project)
			if err != nil {
				return err
			}
			cmd.SetContext(context.WithValue(cmd.Context(), clientKey, client))
			return nil
		},
	}

	versionsCmd.AddCommand(newGetCmd())
	versionsCmd.AddCommand(newListCmd())
	return versionsCmd
}

func newClient(apiEndpoint, project string) (*platformapi.Client, error) {
	return platformapi.NewClient(apiEndpoint, project, auth.NewTokenSource(auth.PlatformAPIAudience))
}

func clientFromCmd(cmd *cobra.Command) *platformapi.Client {
	client, ok := cmd.Context().Value(clientKey).(*platformapi.Client)
	if !ok {
		panic("bug: clientFromCmd called before PersistentPreRunE set the platform API client")
	}
	return client
}
