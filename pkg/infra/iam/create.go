package iam

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"strings"

	"github.com/go-logr/logr"
	"github.com/openshift-online/gcp-hcp-ctl/pkg/auth"
	"github.com/openshift-online/gcp-hcp-ctl/pkg/config"
	"github.com/openshift-online/gcp-hcp-ctl/pkg/discovery"
	gcpiam "github.com/openshift-online/gcp-hcp-ctl/pkg/gcp/iam"
	gcpservices "github.com/openshift-online/gcp-hcp-ctl/pkg/gcp/services"
	"github.com/openshift-online/gcp-hcp-ctl/pkg/internal/access"
	"github.com/openshift-online/gcp-hcp-ctl/pkg/output"
	"github.com/openshift-online/gcp-hcp-ctl/pkg/platformapi"
	"github.com/spf13/cobra"
)

// oidcResolver resolves the OIDC issuer for the region selected by the
// effective configuration.
type oidcResolver interface {
	Region(context.Context, *config.Config) (discovery.RegionInfo, error)
}

type CreateOptions struct {
	ProjectID           string
	InfraID             string
	ClusterOIDCJWKSFile string
	OutputFile          string
	OIDCIssuerURL       string
	EnableIngress       bool
	Version             string
	ChannelGroup        string
	DryRun              bool
}

type CreateOutput struct {
	ProjectID            string                 `json:"projectId"`
	ProjectNumber        string                 `json:"projectNumber"`
	InfraID              string                 `json:"infraId"`
	WorkloadIdentityPool WorkloadIdentityConfig `json:"workloadIdentityPool"`
	ServiceAccounts      map[string]string      `json:"serviceAccounts"`
}

type WorkloadIdentityConfig struct {
	PoolID     string `json:"poolId"`
	ProviderID string `json:"providerId"`
	Audience   string `json:"audience"`
}

// NewCreateCommand returns the "iam create" command. Unless the caller passes a
// complete --oidc-issuer-url or an --oidc-jwks-file, the OIDC issuer is taken
// from an explicit OIDC endpoint or discovered from --env/--region.
func NewCreateCommand(effective *config.Config) *cobra.Command {
	return newCreateCommand(effective, discovery.NewResolver())
}

func newCreateCommand(effective *config.Config, resolver oidcResolver) *cobra.Command {
	opts := &CreateOptions{}

	cmd := &cobra.Command{
		Use:   "create <infra-id>",
		Short: "Create GCP IAM infrastructure for a HyperShift cluster",
		Long: `Create Workload Identity Federation (WIF) infrastructure including:
  - Workload Identity Pool
  - OIDC Provider
  - 6 Google Service Accounts with IAM roles and WIF bindings

With --enable-ingress, the optional ingress-operator Google Service Account is
created as well and its email is added to the output under
serviceAccounts.ingress-op. Passing that output to
'gcphcpctl cluster create --iam-config-file' enables the cluster Ingress
capability.

All operations are idempotent and safe to run multiple times.`,
		Args:         cobra.ExactArgs(1),
		SilenceUsage: true,
		PreRunE: func(cmd *cobra.Command, args []string) error {
			opts.InfraID = args[0]
			opts.ProjectID, _ = cmd.Flags().GetString("project")

			// Reject ambiguous or unsupported flag combinations before any
			// discovery or network work.
			if err := opts.validateCatalogFlow(); err != nil {
				return err
			}

			// Derive the issuer URL only when the caller hasn't supplied a
			// complete issuer URL or a JWKS file. An explicit OIDC endpoint is
			// sufficient; IAM never needs the platform API endpoint, so do not
			// trigger discovery (or fail on a discovery outage) for it.
			if err := opts.resolveOIDCIssuerURL(cmd.Context(), effective, resolver); err != nil {
				return err
			}

			return opts.ValidateInputs()
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			logger := logr.FromSlogHandler(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
			if opts.Version != "" {
				return opts.runPreview(cmd, effective, resolver, logger)
			}
			return opts.Run(cmd.Context(), logger)
		},
	}

	cmd.Flags().StringVar(&opts.ClusterOIDCJWKSFile, "oidc-jwks-file", "", "Path to a local JSON file containing OIDC provider's public key in JWKS format")
	cmd.Flags().StringVar(&opts.OutputFile, "output-file", "", "Path to output JSON file with GSA details (default: stdout)")
	cmd.Flags().StringVar(&opts.OIDCIssuerURL, "oidc-issuer-url", "", "OIDC issuer URL for WIF provider (defaults to the discovered OIDC endpoint + /{infra-id})")
	cmd.Flags().BoolVar(&opts.EnableIngress, "enable-ingress", false, "Also create the optional ingress-operator service account, needed to enable the cluster Ingress capability")
	cmd.Flags().StringVar(&opts.Version, "version", "", "Exact release version whose catalog IAM contract to plan against (catalog-driven flow)")
	cmd.Flags().StringVar(&opts.ChannelGroup, "channel-group", "stable", "Channel group the release must belong to (catalog-driven flow)")
	cmd.Flags().BoolVar(&opts.DryRun, "dry-run", false, "Zero-write preview: resolve, plan and preflight without creating a journal or any cloud resource (requires --version)")

	return cmd
}

// resolveOIDCIssuerURL fills OIDCIssuerURL from an explicit OIDC endpoint or,
// when none is configured, from regional endpoint discovery. It is a no-op when
// the caller already supplied a complete issuer URL or a JWKS file.
func (o *CreateOptions) resolveOIDCIssuerURL(ctx context.Context, effective *config.Config, resolver oidcResolver) error {
	if o.OIDCIssuerURL != "" || o.ClusterOIDCJWKSFile != "" {
		return nil
	}

	issuerEndpoint := effective.OIDCEndpoint
	if issuerEndpoint == "" {
		info, err := resolver.Region(ctx, effective)
		if err != nil {
			return err
		}
		issuerEndpoint = info.OIDCIssuer
	}
	if issuerEndpoint == "" {
		return discovery.EndpointRequiredError(discovery.KindOIDC, effective.Environment)
	}

	o.OIDCIssuerURL = fmt.Sprintf("%s/%s", strings.TrimRight(issuerEndpoint, "/"), o.InfraID)
	return nil
}

// validateCatalogFlow rejects flag combinations that are ambiguous or
// unsupported in the catalog-driven flow.
func (o *CreateOptions) validateCatalogFlow() error {
	if o.Version == "" {
		if o.DryRun {
			return fmt.Errorf("--dry-run requires --version: the legacy flow has no preview")
		}
		return nil
	}
	if !o.DryRun {
		return fmt.Errorf("--version currently requires --dry-run: the confirmed create (with its ownership journal) is not implemented yet")
	}
	if o.ClusterOIDCJWKSFile != "" {
		return fmt.Errorf("--oidc-jwks-file is not supported with --version: the catalog-driven flow rejects inline JWKS, use --oidc-issuer-url")
	}
	if o.EnableIngress {
		return fmt.Errorf("--enable-ingress is not supported with --version: the ingress component is contract-required in the catalog-driven flow")
	}
	if o.ChannelGroup == "" {
		return fmt.Errorf("--channel-group is required with --version")
	}
	return nil
}

func (o *CreateOptions) ValidateInputs() error {
	if o.InfraID == "" {
		return fmt.Errorf("infra-id is required")
	}
	if o.ProjectID == "" {
		return fmt.Errorf("project is required")
	}
	if o.ClusterOIDCJWKSFile == "" && o.OIDCIssuerURL == "" {
		return fmt.Errorf("at least one of --oidc-jwks-file or --oidc-issuer-url is required")
	}

	if o.ClusterOIDCJWKSFile != "" {
		if err := o.ValidateJWKSFile(); err != nil {
			return fmt.Errorf("invalid JWKS file: %w", err)
		}
	}

	return nil
}

func (o *CreateOptions) Run(ctx context.Context, logger logr.Logger) error {
	if err := gcpservices.CheckEnabled(ctx, o.ProjectID, logger); err != nil {
		return err
	}

	results, err := o.CreateIAM(ctx, logger)
	if err != nil {
		return err
	}
	return o.writeOutput(results, logger)
}

// CreateIAM provisions the WIF pool, OIDC provider, and service accounts.
// It does not itself verify that the required Google Cloud services are
// enabled in the project; the iam create command checks this before calling,
// and programmatic callers must do the same (see gcpservices.CheckEnabled).
func (o *CreateOptions) CreateIAM(ctx context.Context, logger logr.Logger) (*CreateOutput, error) {
	iamManager, err := NewManager(ctx, o.ProjectID, o.InfraID, o.ClusterOIDCJWKSFile, logger)
	if err != nil {
		return nil, fmt.Errorf("failed to initialize GCP clients: %w", err)
	}

	if o.OIDCIssuerURL != "" {
		iamManager.SetOIDCIssuerURL(o.OIDCIssuerURL)
	}
	iamManager.SetEnableIngress(o.EnableIngress)

	projectNumber, err := iamManager.GetProjectNumber(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to validate project: %w", err)
	}

	results := &CreateOutput{
		ProjectID:     o.ProjectID,
		ProjectNumber: projectNumber,
		InfraID:       o.InfraID,
	}

	poolID, err := iamManager.CreateWorkloadIdentityPool(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to create Workload Identity Pool: %w", err)
	}

	providerID, providerAudience, err := iamManager.CreateOIDCProvider(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to create OIDC Provider: %w", err)
	}

	serviceAccountEmails, err := iamManager.CreateServiceAccounts(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to create service accounts: %w", err)
	}

	results.WorkloadIdentityPool = WorkloadIdentityConfig{
		PoolID:     poolID,
		ProviderID: providerID,
		Audience:   providerAudience,
	}
	results.ServiceAccounts = serviceAccountEmails

	logger.Info("Created GCP IAM infrastructure", "infraID", o.InfraID, "projectID", o.ProjectID, "serviceAccountsCreated", len(serviceAccountEmails))

	return results, nil
}

func (o *CreateOptions) writeOutput(results *CreateOutput, logger logr.Logger) error {
	out := os.Stdout
	if len(o.OutputFile) > 0 {
		var err error
		out, err = os.Create(o.OutputFile)
		if err != nil {
			return fmt.Errorf("cannot create output file: %w", err)
		}
		defer func(out *os.File) {
			if err := out.Close(); err != nil {
				logger.Error(err, "Failed to close output file", "file", o.OutputFile)
			}
		}(out)
	}
	outputBytes, err := json.MarshalIndent(results, "", "  ")
	if err != nil {
		return fmt.Errorf("failed to serialize result: %w", err)
	}
	_, err = out.Write(outputBytes)
	if err != nil {
		return fmt.Errorf("failed to write result: %w", err)
	}
	return nil
}

// runPreview executes the zero-write preview path of iam create: resolve the
// contract from the catalog, read current cloud state, plan, preflight and
// report. It never writes; blocking findings exit non-zero after the preview
// is printed.
func (o *CreateOptions) runPreview(cmd *cobra.Command, effective *config.Config, resolver oidcResolver, logger logr.Logger) error {
	ctx := cmd.Context()
	// The preview needs the platform API for catalog resolution. An explicit
	// endpoint wins; otherwise regional discovery provides it. This is
	// separate from the issuer resolution in PreRunE, which never triggers
	// platform API discovery.
	endpoint, _ := cmd.Flags().GetString("api-endpoint")
	if strings.TrimSpace(endpoint) == "" {
		info, err := resolver.Region(ctx, effective)
		if err != nil {
			return err
		}
		endpoint = info.PlatformAPIEndpoint
	}
	if strings.TrimSpace(endpoint) == "" {
		return discovery.EndpointRequiredError(discovery.KindAPI, effective.Environment)
	}
	platform := access.Client(cmd)
	if platform == nil {
		client, err := platformapi.NewClient(endpoint, o.ProjectID, auth.NewTokenSource(auth.PlatformAPIAudience))
		if err != nil {
			return err
		}
		platform = client
	}
	cloud, err := gcpiam.NewClient(ctx, o.ProjectID)
	if err != nil {
		return err
	}
	servicesClient, err := gcpservices.NewClient(ctx, o.ProjectID)
	if err != nil {
		return err
	}
	logger.Info("Running zero-write preview", "version", o.Version, "channelGroup", o.ChannelGroup, "infraID", o.InfraID, "projectID", o.ProjectID)
	preview, err := (&PreviewOptions{
		ProjectID:     o.ProjectID,
		InfraID:       o.InfraID,
		Version:       o.Version,
		ChannelGroup:  o.ChannelGroup,
		OIDCIssuerURL: o.OIDCIssuerURL,
	}).Run(ctx, cloud, servicesClient, platform.Versions(), platform.WIFConfigTemplates())
	if err != nil {
		return err
	}
	if access.Format(cmd) != output.FormatText {
		if err := access.Structured(cmd, preview); err != nil {
			return err
		}
	} else if err := renderPreview(cmd.OutOrStdout(), preview); err != nil {
		return err
	}
	if !preview.Ready {
		return fmt.Errorf("preview found %d blocking condition(s); no resources were created", len(preview.Blocking))
	}
	return nil
}

func (o *CreateOptions) ValidateJWKSFile() error {
	jwksData, err := os.ReadFile(o.ClusterOIDCJWKSFile)
	if err != nil {
		if os.IsNotExist(err) {
			return fmt.Errorf("cluster OIDC JWKS file does not exist: %s", o.ClusterOIDCJWKSFile)
		}
		return fmt.Errorf("failed to read JWKS file: %w", err)
	}

	var jwks map[string]interface{}
	if err := json.Unmarshal(jwksData, &jwks); err != nil {
		return fmt.Errorf("JWKS file contains invalid JSON: %w", err)
	}

	if _, exists := jwks["keys"]; !exists {
		return fmt.Errorf("JWKS file must contain a 'keys' field")
	}

	return nil
}
