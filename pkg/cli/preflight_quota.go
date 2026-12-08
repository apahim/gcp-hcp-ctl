package cli

import (
	"context"
	"fmt"
	"strings"

	"github.com/openshift-online/gcp-hcp-ctl/pkg/config"
	"github.com/openshift-online/gcp-hcp-ctl/pkg/gcp/apierror"
	"github.com/openshift-online/gcp-hcp-ctl/pkg/gcp/dns"
	"github.com/openshift-online/gcp-hcp-ctl/pkg/gcp/networking"
	"google.golang.org/api/compute/v1"
)

type quotaFinding struct {
	Name          string               `json:"name"`
	Status        string               `json:"status"`
	Detail        string               `json:"detail"`
	Limit         *float64             `json:"limit,omitempty"`
	Usage         *float64             `json:"usage,omitempty"`
	Free          *float64             `json:"free,omitempty"`
	SuggestedFree float64              `json:"suggestedFree,omitempty"`
	Count         *int                 `json:"count,omitempty"`
	Error         *apierror.Diagnostic `json:"error,omitempty"`
}

type preflightQuotaReport struct {
	Region  string         `json:"region,omitempty"`
	Compute []quotaFinding `json:"compute"`
	Objects []quotaFinding `json:"objects"`
}

type quotaSuggestion struct {
	metric string
	free   float64
}

func quotaReadFailure(name string, err error) quotaFinding {
	diag := apierror.From(err)
	errStr := err.Error()
	fixPart := ""
	if diag != nil && diag.Fix != "" {
		// errStr already contains Fix after \n\n    - extract it
		if strings.HasSuffix(errStr, "\n\n    "+diag.Fix) {
			errStr = strings.TrimSuffix(errStr, "\n\n    "+diag.Fix)
		}
		fixPart = "\n\n    " + diag.Fix
	}
	detail := "We couldn't verify " + name + " - " + errStr + "." + fixPart + "\n\nThis doesn't mean there is a problem. Please verify with your GCP administrator that you have permission to view this information and that the relevant API is enabled."
	return quotaFinding{Name: name, Status: "WARN", Detail: detail, Error: diag}
}

func quotaMetrics(quotas []*compute.Quota, suggestions []quotaSuggestion) []quotaFinding {
	byName := map[string]*compute.Quota{}
	for _, quota := range quotas {
		if quota != nil {
			byName[quota.Metric] = quota
		}
	}
	var findings []quotaFinding
	for _, suggestion := range suggestions {
		finding := quotaFinding{Name: suggestion.metric, Status: "WARN", Detail: suggestion.metric + " quota is not reported by Google"}
		if quota, ok := byName[suggestion.metric]; ok {
			finding.Status = "OK"
			finding.Limit, finding.Usage = &quota.Limit, &quota.Usage
			finding.SuggestedFree = suggestion.free
			if quota.Limit < 0 {
				finding.Status = "WARN"
				finding.Detail = fmt.Sprintf("%s: Google reports limit %g and usage %g; finite headroom cannot be determined", quota.Metric, quota.Limit, quota.Usage)
			} else {
				free := quota.Limit - quota.Usage
				finding.Free = &free
				finding.Detail = fmt.Sprintf("%s: %g free (limit %g, usage %g)", quota.Metric, free, quota.Limit, quota.Usage)
				if free < suggestion.free {
					finding.Status = "WARN"
					finding.Detail += fmt.Sprintf("; suggested at least %g free", suggestion.free)
				}
			}
		}
		findings = append(findings, finding)
	}
	return findings
}

func (r *preflightReport) checkQuotas(ctx context.Context, effective *config.Config, clients preflightClients, iamErr error) {
	report := &preflightQuotaReport{Region: effective.Region}
	r.Quotas = report
	disabled := map[string]bool{}
	if r.Readiness != nil {
		for _, check := range r.Readiness.Services {
			disabled[check.Name] = check.State == "DISABLED"
		}
	}
	if disabled["compute.googleapis.com"] {
		report.Compute = []quotaFinding{{Name: "Compute quotas", Status: "SKIP", Detail: "Compute quota checks not run: compute.googleapis.com is disabled"}}
	} else {
		cloud := clients.network
		var err error
		if cloud == nil {
			cloud, err = networking.NewProjectClient(ctx, effective.Project)
		}
		if err != nil {
			report.Compute = append(report.Compute, quotaReadFailure("Compute quotas", err))
		} else {
			if effective.Region == "" {
				report.Compute = append(report.Compute, quotaFinding{Name: "Regional Compute quotas", Status: "SKIP", Detail: "Regional quotas not checked: select a region with --region"})
			} else {
				quotas, err := cloud.GetRegionalQuotas(ctx, effective.Region)
				if err != nil {
					report.Compute = append(report.Compute, quotaReadFailure("Regional Compute quotas", err))
				} else {
					report.Compute = append(report.Compute, quotaMetrics(quotas, []quotaSuggestion{{"N2_CPUS", 16}, {"DISKS_TOTAL_GB", 500}, {"IN_USE_ADDRESSES", 10}})...)
				}
			}
			quotas, err := cloud.GetProjectQuotas(ctx)
			if err != nil {
				report.Compute = append(report.Compute, quotaReadFailure("Project Compute quotas", err))
			} else {
				report.Compute = append(report.Compute, quotaMetrics(quotas, []quotaSuggestion{{"NETWORKS", 1}, {"FIREWALLS", 1}, {"ROUTERS", 1}})...)
			}
		}
	}
	if iamErr != nil {
		report.Objects = append(report.Objects, quotaReadFailure("IAM usage", iamErr))
	} else {
		accounts, err := clients.iam.ListServiceAccounts(ctx)
		if err != nil {
			report.Objects = append(report.Objects, quotaReadFailure("Service accounts", err))
		} else {
			count := len(accounts)
			finding := quotaFinding{Name: "Service accounts", Status: "OK", Count: &count, Detail: fmt.Sprintf("%d service accounts in use (typically 6–7 per cluster)", count)}
			if count >= 90 {
				finding.Status = "WARN"
				finding.Detail += "; verify available service-account quota before adding more"
			}
			report.Objects = append(report.Objects, finding)
		}
		pools, err := clients.iam.ListWorkloadIdentityPools(ctx)
		if err != nil {
			report.Objects = append(report.Objects, quotaReadFailure("Workload identity pools", err))
		} else {
			count := len(pools)
			report.Objects = append(report.Objects, quotaFinding{Name: "Workload identity pools", Status: "OK", Count: &count, Detail: fmt.Sprintf("%d workload identity pools, including soft-deleted pools (one per cluster)", count)})
		}
	}
	if disabled["dns.googleapis.com"] {
		report.Objects = append(report.Objects, quotaFinding{Name: "DNS zones", Status: "SKIP", Detail: "Cloud DNS zone count not checked: dns.googleapis.com is disabled"})
	} else {
		cloud := clients.dns
		var err error
		if cloud == nil {
			cloud, err = dns.NewClient(ctx, effective.Project)
		}
		count := 0
		if err == nil {
			count, err = cloud.CountManagedZones(ctx)
		}
		if err != nil {
			report.Objects = append(report.Objects, quotaReadFailure("DNS zones", err))
		} else {
			report.Objects = append(report.Objects, quotaFinding{Name: "DNS zones", Status: "OK", Count: &count, Detail: fmt.Sprintf("%d Cloud DNS managed zones in use (one private zone per cluster)", count)})
		}
	}
}