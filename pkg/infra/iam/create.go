package iam

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"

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

// NewCreateCommand returns the "iam create" command. The issuer is taken from
// an explicit OIDC endpoint or discovered from --env/--region unless
// --oidc-issuer-url supplies the complete URL.
func NewCreateCommand(effective *config.Config) *cobra.Command {
	return newCreateCommand(effective, discovery.NewResolver())
}

func newCreateCommand(effective *config.Config, resolver oidcResolver) *cobra.Command {
	opts := &CreateOptions{}

	cmd := &cobra.Command{
		Use:   "create <infra-id>",
		Short: "Create GCP IAM infrastructure for a HyperShift cluster",
		Long: `Create Workload Identity Federation (WIF) infrastructure from the
IAM contract of a release:

  - Workload Identity Pool and OIDC Provider
  - Component Google Service Accounts with custom roles and WIF bindings

The --version release's catalog contract is resolved, planned and
preflighted against the project; blocking findings (collisions, tombstones,
ungrantable permissions, missing worker service account) stop the run before
anything is created. The run converges: existing resources with the planned
content are adopted, absent ones are created, and re-running after a partial
failure completes the remainder.

A receipt is written on every exit path (default: stdout; --output-file to
keep it). Pass it to 'gcphcpctl cluster create --iam-config-file'. Only a
complete receipt may be wired into a cluster.`,
		Args:         cobra.ExactArgs(1),
		SilenceUsage: true,
		PreRunE: func(cmd *cobra.Command, args []string) error {
			opts.InfraID = args[0]
			opts.ProjectID, _ = cmd.Flags().GetString("project")

			// Reject unsupported flag combinations before any discovery or
			// network work.
			if err := opts.validateCatalogFlow(); err != nil {
				return err
			}

			// Derive the issuer URL only when the caller hasn't supplied a
			// complete issuer URL. An explicit OIDC endpoint is sufficient;
			// IAM never needs the platform API endpoint, so do not trigger
			// discovery (or fail on a discovery outage) for it.
			if err := opts.resolveOIDCIssuerURL(cmd.Context(), effective, resolver); err != nil {
				return err
			}

			return opts.ValidateInputs()
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			logger := logr.FromSlogHandler(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
			return opts.runCreate(cmd, effective, resolver, logger)
		},
	}

	cmd.Flags().StringVar(&opts.OutputFile, "output-file", "", "Path to write the JSON receipt to (default: stdout)")
	cmd.Flags().StringVar(&opts.OIDCIssuerURL, "oidc-issuer-url", "", "OIDC issuer URL for WIF provider (defaults to the discovered OIDC endpoint + /{infra-id})")
	cmd.Flags().StringVar(&opts.Version, "version", "", "Exact release version whose catalog IAM contract to create (required)")
	cmd.Flags().StringVar(&opts.ChannelGroup, "channel-group", "stable", "Channel group the release must belong to")
	if err := cmd.MarkFlagRequired("version"); err != nil {
		panic(err)
	}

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

// validateCatalogFlow rejects unsupported flag combinations before any
// discovery or network work. The CLI is catalog-driven only; the legacy
// embedded-bindings flow was removed (the programmatic engine survives for
// `cluster create --setup-infra` until it is rewired).
func (o *CreateOptions) validateCatalogFlow() error {
	if o.Version == "" {
		return fmt.Errorf("--version is required: iam create is catalog-driven; pass the release version whose IAM contract to create")
	}
	if o.ChannelGroup == "" {
		return fmt.Errorf("--channel-group is required")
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
	if o.OIDCIssuerURL == "" {
		return fmt.Errorf("--oidc-issuer-url is required when no OIDC endpoint is configured or discoverable via --env/--region")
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

// runCreate executes the catalog-driven create: resolve the contract, read
// current cloud state, preflight, then converge the plan onto the project.
// A receipt is emitted on every exit path — blocked when preflight refused
// (nothing was created), partial when the run stopped mid-way, complete on
// success. Interrupts (SIGINT/SIGTERM) flush a partial receipt before
// exiting, so a well-formed JSON document is always produced.
func (o *CreateOptions) runCreate(cmd *cobra.Command, effective *config.Config, resolver oidcResolver, logger logr.Logger) error {
	ctx := cmd.Context()
	// The create needs the platform API for catalog resolution. An explicit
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
	logger.Info("Planning installation IAM", "version", o.Version, "channelGroup", o.ChannelGroup, "infraID", o.InfraID, "projectID", o.ProjectID)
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
	receipt := newReceipt(preview)
	flush := func(status string) {
		receipt.flush(status, func(rc *Receipt) error { return o.writeReceipt(cmd, rc) }, logger)
	}
	interrupted := make(chan os.Signal, 1)
	signal.Notify(interrupted, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(interrupted)
	go func() {
		if _, ok := <-interrupted; !ok {
			return
		}
		logger.Info("Interrupted; flushing partial receipt")
		receipt.mu.Lock()
		if receipt.Status == "" || receipt.pendingLocked() {
			receipt.Status = ReceiptPartial
		}
		receipt.mu.Unlock()
		flush("")
		os.Exit(130)
	}()

	// Preflight refused the plan: report and stop before any write.
	if !preview.Ready {
		if access.Format(cmd) == output.FormatText {
			if err := renderPreview(cmd.ErrOrStderr(), preview); err != nil {
				return err
			}
		}
		flush(ReceiptBlocked)
		return fmt.Errorf("preflight found %d blocking condition(s); nothing was created", len(preview.Blocking))
	}

	// Show the operator what is about to happen, then converge. Human-readable
	// progress goes to stderr; stdout stays clean for the receipt JSON.
	if access.Format(cmd) == output.FormatText {
		if err := renderPreview(cmd.ErrOrStderr(), preview); err != nil {
			return err
		}
	}
	logger.Info("Preflight clean, creating installation resources")
	if err := apply(ctx, preview, cloud, receipt, logger); err != nil {
		flush(ReceiptPartial)
		return err
	}
	created, preexisting := 0, 0
	for _, resource := range receipt.Resources {
		if resource.State == ReceiptCreated {
			created++
		} else {
			preexisting++
		}
	}
	logger.Info("Installation IAM converged", "created", created, "preexisting", preexisting, "fingerprint", preview.Fingerprint)
	flush(ReceiptComplete)
	return nil
}

// writeReceipt writes the receipt JSON to --output-file or stdout. In
// structured output modes (-o json/yaml) without --output-file the receipt
// goes through the structured writer. The caller must hold the receipt lock.
func (o *CreateOptions) writeReceipt(cmd *cobra.Command, receipt *Receipt) error {
	if o.OutputFile != "" {
		data, err := json.MarshalIndent(receipt, "", "  ")
		if err != nil {
			return fmt.Errorf("failed to serialize receipt: %w", err)
		}
		if err := os.WriteFile(o.OutputFile, data, 0o600); err != nil {
			return fmt.Errorf("cannot write receipt file: %w", err)
		}
		return nil
	}
	if access.Format(cmd) != output.FormatText {
		return access.Structured(cmd, receipt)
	}
	data, err := json.MarshalIndent(receipt, "", "  ")
	if err != nil {
		return fmt.Errorf("failed to serialize receipt: %w", err)
	}
	_, err = cmd.OutOrStdout().Write(data)
	return err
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
