package cli

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/openshift-online/gcp-hcp-ctl/internal/exit"
	"github.com/openshift-online/gcp-hcp-ctl/pkg/auth"
	"github.com/openshift-online/gcp-hcp-ctl/pkg/cluster"
	"github.com/openshift-online/gcp-hcp-ctl/pkg/config"
	"github.com/openshift-online/gcp-hcp-ctl/pkg/discovery"
	gcpiam "github.com/openshift-online/gcp-hcp-ctl/pkg/gcp/iam"
	"github.com/openshift-online/gcp-hcp-ctl/pkg/gcp/networking"
	"github.com/openshift-online/gcp-hcp-ctl/pkg/gcp/services"
	"github.com/openshift-online/gcp-hcp-ctl/pkg/infra/iam"
	"github.com/openshift-online/gcp-hcp-ctl/pkg/infra/iam/plan"
	"github.com/openshift-online/gcp-hcp-ctl/pkg/infra/network"
	"github.com/openshift-online/gcp-hcp-ctl/pkg/internal/access"
	"github.com/openshift-online/gcp-hcp-ctl/pkg/output"
	"github.com/openshift-online/gcp-hcp-ctl/pkg/platformapi"
	gcpv1 "github.com/openshift-online/gecko/platform-api/api/public/v1"
	"github.com/spf13/cobra"
)

type preflightOptions struct {
	iamConfigFile     string
	networkConfigFile string
	enableIngress     bool
}

type preflightClientsKey struct{}

type preflightClients struct {
	project  func(context.Context) error
	platform *platformapi.Client
	iam      *gcpiam.Client
	network  *networking.Client
}

type preflightCheck struct {
	Name   string `json:"name"`
	Passed bool   `json:"passed"`
	Detail string `json:"detail,omitempty"`
}

type preflightReport struct {
	Project           string                    `json:"project"`
	Checks            []preflightCheck          `json:"checks"`
	CallerPermissions *iam.CallerPermissionCheck `json:"callerPermissions,omitempty"`
	IAM               *iam.Verification         `json:"iam,omitempty"`
	Permissions       *iam.PermissionCheck      `json:"permissionSupport,omitempty"`
	Ready             bool                      `json:"ready"`
}

func newPreflightCmd(effective *config.Config) *cobra.Command {
	opts := &preflightOptions{}
	cmd := &cobra.Command{
		Use:   "preflight",
		Short: "Check a project and existing infrastructure before cluster creation",
		Long: `Check project status, billing and required Google Cloud APIs without
creating or modifying resources. Google Cloud read credentials are required.

To check existing IAM and network resources, also pass --iam-config-file and
--network-config-file in the same formats accepted by cluster create. These
files can describe infrastructure provisioned by your own tooling. IAM checks
use the pinned catalog contract and need Platform API read access; the cluster
does not need to exist. Neither configuration file is changed. Pass
--enable-ingress when the later cluster create will also enable ingress.

  gcphcpctl preflight --project PROJECT_ID
  gcphcpctl preflight --project PROJECT_ID --region us-central1 \
    --iam-config-file iam.json --network-config-file network.json

This checks the supplied IAM resources, grants, VPC and subnet. It does not
check worker capacity, allocation quota, routing, NAT or firewall reachability.
Unreadable checks fail; a successful report is not a capacity reservation.`,
		Args:         cobra.NoArgs,
		SilenceUsage: true,
		PreRunE: func(cmd *cobra.Command, _ []string) error {
			var err error
			switch {
			case strings.TrimSpace(effective.Project) == "":
				err = fmt.Errorf("project is required (set --project, GCPHCPCTL_PROJECT, or project in config)")
			case (opts.iamConfigFile == "") != (opts.networkConfigFile == ""):
				err = fmt.Errorf("pass both --iam-config-file and --network-config-file to check existing infrastructure")
			case opts.enableIngress && opts.iamConfigFile == "":
				err = fmt.Errorf("--enable-ingress requires --iam-config-file and --network-config-file")
			case opts.iamConfigFile != "" && effective.Region == "":
				err = fmt.Errorf("region is required when checking infrastructure (set --region, GCPHCPCTL_REGION, or region in config)")
			}
			if err != nil {
				return &exit.Error{Code: 2, Err: err}
			}
			return nil
		},
		RunE: func(cmd *cobra.Command, _ []string) error {
			return opts.run(cmd, effective)
		},
	}
	cmd.Flags().StringVar(&opts.iamConfigFile, "iam-config-file", "", "Existing IAM configuration in the cluster-create receipt format")
	cmd.Flags().StringVar(&opts.networkConfigFile, "network-config-file", "", "Existing network configuration in the cluster-create format")
	cmd.Flags().BoolVar(&opts.enableIngress, "enable-ingress", false, "Check ingress wiring for cluster creation with --enable-ingress")
	return cmd
}

func (o *preflightOptions) run(cmd *cobra.Command, effective *config.Config) error {
	ctx, cancel := context.WithTimeout(cmd.Context(), 2*time.Minute)
	defer cancel()
	clients, _ := ctx.Value(preflightClientsKey{}).(preflightClients)
	var proposed *gcpv1.Cluster
	platform := clients.platform
	if o.iamConfigFile != "" {
		info, err := discovery.NewResolver().Region(ctx, effective)
		if err != nil {
			return err
		}
		if info.OIDCIssuer == "" {
			return discovery.EndpointRequiredError(discovery.KindOIDC, effective.Environment)
		}
		if info.PlatformAPIEndpoint == "" {
			return discovery.EndpointRequiredError(discovery.KindAPI, effective.Environment)
		}
		proposed, err = cluster.LoadInfrastructureConfig(o.iamConfigFile, o.networkConfigFile, effective.Project, effective.Region, info.OIDCIssuer, o.enableIngress)
		if err != nil {
			return err
		}
		if proposed.Spec.Platform.GCP.Region != effective.Region {
			return fmt.Errorf("network config region %q does not match configured region %q", proposed.Spec.Platform.GCP.Region, effective.Region)
		}
		if platform == nil {
			platform, err = platformapi.NewClient(info.PlatformAPIEndpoint, effective.Project, auth.NewTokenSource(auth.PlatformAPIAudience))
			if err != nil {
				return err
			}
		}
	}
	checkProject := clients.project
	if checkProject == nil {
		serviceClient, err := services.NewClient(ctx, effective.Project)
		if err != nil {
			return err
		}
		checkProject = func(ctx context.Context) error { return serviceClient.CheckReadiness(ctx) }
	}
	report := &preflightReport{Project: effective.Project, Ready: true}
	fmt.Fprintln(cmd.ErrOrStderr(), "Checking project status, billing and required APIs...")
	report.add("Project readiness", checkProject(ctx))
	fmt.Fprintln(cmd.ErrOrStderr(), "Checking caller IAM permissions for resource creation...")
	callerCloud := clients.iam
	if callerCloud == nil {
		var err error
		callerCloud, err = gcpiam.NewClient(ctx, effective.Project)
		if err != nil {
			report.add("Caller IAM permissions", err)
		}
	}
	if callerCloud != nil {
		callerCheck := iam.CheckCallerPermissions(ctx, callerCloud)
		report.CallerPermissions = &callerCheck
		var callerErr error
		if len(callerCheck.Blocking) != 0 {
			callerErr = fmt.Errorf("%s\n%s", strings.Join(callerCheck.Blocking, "; "), callerCheck.Remediation(effective.Project))
		}
		report.add("Caller IAM permissions", callerErr)
	}
	if proposed != nil {
		fmt.Fprintln(cmd.ErrOrStderr(), "Checking existing IAM resources and grants...")
		cloud := clients.iam
		var err error
		if cloud == nil {
			cloud, err = gcpiam.NewClient(ctx, effective.Project)
		}
		if err == nil {
			report.IAM, err = (&iam.VerifyOptions{ProjectID: effective.Project, ClusterName: "proposed infrastructure"}).VerifyConfiguration(ctx, proposed, platform.WIFConfigTemplates(), cloud)
			if err == nil && !report.IAM.InSync {
				err = fmt.Errorf("%d IAM finding(s) require attention", report.IAM.DriftCount())
			}
		}
		report.add("Existing IAM", err)
		if report.IAM != nil && report.IAM.InSync {
			fmt.Fprintln(cmd.ErrOrStderr(), "Checking IAM permission support and required APIs...")
			roles := make([]plan.CustomRole, 0, len(report.IAM.Roles))
			for _, role := range report.IAM.Roles {
				roles = append(roles, plan.CustomRole{ID: role.ID, Permissions: role.ExpectedPermissions})
			}
			permissions := iam.CheckPermissions(ctx, cloud, roles)
			report.Permissions = &permissions
			var permissionErr error
			if len(permissions.Blocking) != 0 {
				permissionErr = fmt.Errorf("%s", strings.Join(permissions.Blocking, "; "))
			}
			report.add("IAM permission support", permissionErr)
		}
		fmt.Fprintln(cmd.ErrOrStderr(), "Checking existing VPC and subnet...")
		networkCloud := clients.network
		var networkErr error
		if networkCloud == nil {
			networkCloud, networkErr = networking.NewClient(ctx, effective.Project, effective.Region)
		}
		if networkErr == nil {
			gcp := proposed.Spec.Platform.GCP
			networkErr = network.Verify(ctx, networkCloud, gcp.Network, gcp.Subnet)
		}
		report.add("Existing network", networkErr)
	}
	return report.write(cmd)
}

func (r *preflightReport) add(name string, err error) {
	check := preflightCheck{Name: name, Passed: err == nil}
	if err != nil {
		check.Detail = err.Error()
		r.Ready = false
	}
	r.Checks = append(r.Checks, check)
}

func (r *preflightReport) write(cmd *cobra.Command) error {
	if access.Format(cmd) != output.FormatText {
		if err := access.Structured(cmd, r); err != nil {
			return err
		}
	} else {
		for _, check := range r.Checks {
			status := "PASS"
			if !check.Passed {
				status = "FAIL"
			}
			if _, err := fmt.Fprintf(cmd.OutOrStdout(), "%s: %s %s\n", check.Name, status, check.Detail); err != nil {
				return err
			}
		}
		if r.IAM != nil {
			if err := iam.ReportVerification(cmd, r.IAM); err != nil {
				return err
			}
		}
		if r.Permissions != nil {
			for _, warning := range r.Permissions.Warnings {
				if _, err := fmt.Fprintf(cmd.OutOrStdout(), "Warning: %s\n", warning); err != nil {
					return err
				}
			}
		}
		status := "READY"
		if !r.Ready {
			status = "BLOCKED"
		}
		if _, err := fmt.Fprintf(cmd.OutOrStdout(), "Preflight: %s\n", status); err != nil {
			return err
		}
	}
	if !r.Ready {
		return fmt.Errorf("preflight checks failed; nothing was changed")
	}
	return nil
}
