package services

import (
	"context"
	"errors"
	"fmt"
	"math"
	"strings"

	"github.com/go-logr/logr"
	"google.golang.org/api/cloudbilling/v1"
	"google.golang.org/api/cloudresourcemanager/v1"
	"google.golang.org/api/compute/v1"
	"google.golang.org/api/dns/v1"
	"google.golang.org/api/googleapi"
	"google.golang.org/api/iam/v1"
	"google.golang.org/api/option"
	quotaapi "google.golang.org/api/serviceusage/v1beta1"
)

// Check is a read-only readiness check used by create command handlers.
type Check func(context.Context, string, Plan, logr.Logger) error

// Plan describes only the resources a command intends to create. Existing
// infrastructure is accounted for before checking headroom, so retries at the
// allocation limit remain possible. Checks never reserve capacity or write IAM.
type Plan struct {
	Region            string
	NetworkInfraID    string
	IAMInfraID        string
	ServiceAccountIDs []string
	DNSZones          int64
	Workers           *WorkerPlan
}

// WorkerPlan carries the actual node-pool settings, rather than assuming a
// fixed two-worker N2 pool. Boot disk requirements exclude workload volumes and
// upgrade surge capacity, which must be planned separately.
type WorkerPlan struct {
	Zone        string
	MachineType string
	Count       int64
	DiskSizeGB  int64
	DiskType    string
}

type readinessClient struct {
	project  string
	services *Client
	crm      *cloudresourcemanager.Service
	billing  *cloudbilling.APIService
	compute  *compute.Service
	iam      *iam.Service
	quotas   *quotaapi.APIService
	dns      *dns.Service
}

// CheckReadiness extends the required-API preflight with project, billing and
// command-specific allocation checks. Failure to read a required check is an
// error, never an empty inventory or an assumed zero usage.
func CheckReadiness(ctx context.Context, project string, plan Plan, logger logr.Logger) error {
	c, err := newReadinessClient(ctx, project)
	if err != nil {
		return err
	}
	return c.check(ctx, plan, logger)
}

func newReadinessClient(ctx context.Context, project string, opts ...option.ClientOption) (*readinessClient, error) {
	s, err := NewClient(ctx, project, opts...)
	if err != nil {
		return nil, err
	}
	opts = append(opts, option.WithScopes(cloudresourcemanager.CloudPlatformScope))
	c := &readinessClient{project: project, services: s}
	if c.crm, err = cloudresourcemanager.NewService(ctx, opts...); err != nil {
		return nil, err
	}
	if c.billing, err = cloudbilling.NewService(ctx, opts...); err != nil {
		return nil, err
	}
	if c.compute, err = compute.NewService(ctx, opts...); err != nil {
		return nil, err
	}
	if c.iam, err = iam.NewService(ctx, opts...); err != nil {
		return nil, err
	}
	if c.quotas, err = quotaapi.NewService(ctx, opts...); err != nil {
		return nil, err
	}
	if c.dns, err = dns.NewService(ctx, opts...); err != nil {
		return nil, err
	}
	return c, nil
}

func (c *readinessClient) check(ctx context.Context, plan Plan, logger logr.Logger) error {
	project, err := c.crm.Projects.Get(c.project).Context(ctx).Do()
	if err != nil {
		return unverified("project status", err)
	}
	if project.LifecycleState != "ACTIVE" {
		return fmt.Errorf("project is not ACTIVE (state %q)", project.LifecycleState)
	}
	logger.Info("Project is ACTIVE")
	billing, err := c.billing.Projects.GetBillingInfo("projects/" + c.project).Context(ctx).Do()
	if err != nil {
		return unverified("project billing", err)
	}
	if !billing.BillingEnabled {
		return fmt.Errorf("billing is not enabled on the project; ask your billing administrator to enable billing")
	}
	logger.Info("Project billing is enabled")
	if err := c.services.CheckRequiredEnabled(ctx); err != nil {
		return err
	}
	logger.Info("Required Google Cloud services are enabled")
	if plan.NetworkInfraID != "" {
		if err := c.checkNetwork(ctx, plan, logger); err != nil {
			return err
		}
	}
	if plan.IAMInfraID != "" {
		if err := c.checkIAM(ctx, project.ProjectNumber, plan, logger); err != nil {
			return err
		}
	}
	if plan.DNSZones > 0 {
		if err := c.checkDNS(ctx, plan.DNSZones, logger); err != nil {
			return err
		}
	}
	if plan.Workers != nil {
		if err := c.checkWorkers(ctx, *plan.Workers, logger); err != nil {
			return err
		}
	}
	return nil
}

func unverified(check string, err error) error {
	return fmt.Errorf("cannot verify %s; no readiness pass: %w", check, err)
}

func missing(err error) bool {
	var apiErr *googleapi.Error
	return errors.As(err, &apiErr) && apiErr.Code == 404
}

func checkAllocation(metric string, limit, usage, needed float64, logger logr.Logger) error {
	if math.IsNaN(limit) || math.IsInf(limit, 0) || math.IsNaN(usage) || math.IsInf(usage, 0) || usage < 0 || limit < -1 {
		return fmt.Errorf("cannot verify %s: invalid allocation quota", metric)
	}
	if limit != -1 && limit-usage < needed {
		return fmt.Errorf("insufficient %s quota: need %g additional, %g available (limit %g, usage %g); request a quota increase or reduce the planned resources", metric, needed, limit-usage, limit, usage)
	}
	logger.Info("Allocation quota is sufficient", "metric", metric, "limit", limit, "usage", usage, "additional", needed)
	return nil
}

func checkComputeQuota(quotas []*compute.Quota, metric string, needed float64, logger logr.Logger) error {
	if needed == 0 {
		return nil
	}
	for _, quota := range quotas {
		if quota.Metric == metric {
			return checkAllocation(metric, quota.Limit, quota.Usage, needed, logger)
		}
	}
	return fmt.Errorf("cannot verify %s: quota was not reported; no readiness pass", metric)
}

func (c *readinessClient) checkNetwork(ctx context.Context, plan Plan, logger logr.Logger) error {
	region, err := c.compute.Regions.Get(c.project, plan.Region).Context(ctx).Do()
	if err != nil {
		return unverified("region and regional IP quota (use a GCP region such as us-east1)", err)
	}
	project, err := c.compute.Projects.Get(c.project).Context(ctx).Do()
	if err != nil {
		return unverified("project compute quotas", err)
	}
	_, err = c.compute.Networks.Get(c.project, plan.NetworkInfraID+"-network").Context(ctx).Do()
	if err != nil && !missing(err) {
		return unverified("existing network", err)
	}
	if missing(err) {
		if err := checkComputeQuota(project.Quotas, "NETWORKS", 1, logger); err != nil {
			return err
		}
	}
	router, err := c.compute.Routers.Get(c.project, plan.Region, plan.NetworkInfraID+"-router").Context(ctx).Do()
	if err != nil && !missing(err) {
		return unverified("existing router", err)
	}
	natNeeded := true
	if missing(err) {
		if err := checkComputeQuota(project.Quotas, "ROUTERS", 1, logger); err != nil {
			return err
		}
	} else {
		for _, nat := range router.Nats {
			if nat.Name == plan.NetworkInfraID+"-nat" {
				natNeeded = false
			}
		}
	}
	if natNeeded {
		if err := checkComputeQuota(region.Quotas, "IN_USE_ADDRESSES", 1, logger); err != nil {
			return err
		}
	}
	// CPO creates this rule later; reserve headroom in the plan, not in GCP.
	_, err = c.compute.Firewalls.Get(c.project, plan.NetworkInfraID+"-internal-cluster").Context(ctx).Do()
	if err != nil && !missing(err) {
		return unverified("existing cluster firewall", err)
	}
	if missing(err) {
		return checkComputeQuota(project.Quotas, "FIREWALLS", 1, logger)
	}
	return nil
}

func (c *readinessClient) checkIAM(ctx context.Context, number int64, plan Plan, logger logr.Logger) error {
	accounts := make(map[string]bool)
	err := c.iam.Projects.ServiceAccounts.List("projects/"+c.project).Pages(ctx, func(page *iam.ListServiceAccountsResponse) error {
		for _, sa := range page.Accounts {
			accounts[sa.Email] = true
		}
		return nil
	})
	if err != nil {
		return unverified("service-account inventory", err)
	}
	needed := 0
	for _, id := range plan.ServiceAccountIDs {
		if !accounts[id+"@"+c.project+".iam.gserviceaccount.com"] {
			needed++
		}
	}
	var metrics []*quotaapi.ConsumerQuotaMetric
	err = c.quotas.Services.ConsumerQuotaMetrics.List(fmt.Sprintf("projects/%d/services/iam.googleapis.com", number)).View("FULL").Pages(ctx, func(page *quotaapi.ListConsumerQuotaMetricsResponse) error {
		metrics = append(metrics, page.Metrics...)
		return nil
	})
	if err != nil {
		return unverified("IAM allocation limits", err)
	}
	if needed > 0 {
		limit, found := allocationLimit(metrics, "iam.googleapis.com/quota/service-account-count")
		if !found {
			return fmt.Errorf("cannot verify service-account capacity: project allocation limit was not reported; no readiness pass")
		}
		if err := checkAllocation("service accounts", float64(limit), float64(len(accounts)), float64(needed), logger); err != nil {
			return err
		}
	}
	parent := fmt.Sprintf("projects/%d/locations/global", number)
	poolID := plan.IAMInfraID + "-wi-pool"
	poolCount, providerCount := 0, 0
	poolExists := false
	// Soft-deleted pools and providers can be undeleted by iam create. Include
	// them when determining whether this invocation allocates a new object.
	err = c.iam.Projects.Locations.WorkloadIdentityPools.List(parent).ShowDeleted(true).Pages(ctx, func(page *iam.ListWorkloadIdentityPoolsResponse) error {
		for _, pool := range page.WorkloadIdentityPools {
			poolCount++
			if pool.Name == parent+"/workloadIdentityPools/"+poolID {
				poolExists = true
			}
		}
		return nil
	})
	if err != nil {
		return unverified("workload identity pool inventory", err)
	}
	if poolExists {
		err = c.iam.Projects.Locations.WorkloadIdentityPools.Providers.List(parent+"/workloadIdentityPools/"+poolID).ShowDeleted(true).Pages(ctx, func(page *iam.ListWorkloadIdentityPoolProvidersResponse) error {
			providerCount += len(page.WorkloadIdentityPoolProviders)
			return nil
		})
		if err != nil {
			return unverified("workload identity provider inventory", err)
		}
	}
	// The IAM quota API currently exposes service-account allocation but no
	// pool/provider allocation limit. Do not invent one from object counts.
	logger.Info("Workload identity inventory read; pool/provider allocation headroom is not verified because IAM does not report an allocation limit", "poolsIncludingDeleted", poolCount, "providersInTargetPoolIncludingDeleted", providerCount)
	return nil
}

func allocationLimit(metrics []*quotaapi.ConsumerQuotaMetric, metric string) (int64, bool) {
	for _, item := range metrics {
		if item.Metric != metric {
			continue
		}
		for _, limit := range item.ConsumerQuotaLimits {
			if limit.Unit != "1/{project}" {
				continue
			}
			for _, bucket := range limit.QuotaBuckets {
				if len(bucket.Dimensions) == 0 {
					return bucket.EffectiveLimit, true
				}
			}
		}
	}
	return 0, false
}

func (c *readinessClient) checkDNS(ctx context.Context, needed int64, logger logr.Logger) error {
	project, err := c.dns.Projects.Get(c.project).Context(ctx).Do()
	if err != nil {
		return unverified("Cloud DNS quota", err)
	}
	if project.Quota == nil {
		return fmt.Errorf("cannot verify Cloud DNS capacity: quota was not reported")
	}
	var count int64
	err = c.dns.ManagedZones.List(c.project).Pages(ctx, func(page *dns.ManagedZonesListResponse) error {
		count += int64(len(page.ManagedZones))
		return nil
	})
	if err != nil {
		return unverified("Cloud DNS zone inventory", err)
	}
	return checkAllocation("Cloud DNS managed zones", float64(project.Quota.ManagedZones), float64(count), float64(needed), logger)
}

func (c *readinessClient) checkWorkers(ctx context.Context, workers WorkerPlan, logger logr.Logger) error {
	if workers.Count < 0 || workers.DiskSizeGB <= 0 {
		return fmt.Errorf("worker count must be non-negative and boot disk size must be positive")
	}
	zone, err := c.compute.Zones.Get(c.project, workers.Zone).Context(ctx).Do()
	if err != nil {
		return unverified("worker zone", err)
	}
	regionName := zone.Region[strings.LastIndex(zone.Region, "/")+1:]
	if regionName == "" {
		return fmt.Errorf("cannot verify worker region: zone response omitted its region")
	}
	region, err := c.compute.Regions.Get(c.project, regionName).Context(ctx).Do()
	if err != nil {
		return unverified("worker regional quotas", err)
	}
	if workers.Count == 0 {
		return nil
	}
	machine, err := c.compute.MachineTypes.Get(c.project, workers.Zone, workers.MachineType).Context(ctx).Do()
	if err != nil {
		return unverified("worker machine type", err)
	}
	if machine.GuestCpus <= 0 || len(machine.Accelerators) > 0 {
		return fmt.Errorf("cannot verify CPU/GPU quota for this machine type; automatic preflight currently supports CPU-only machine types")
	}
	family := strings.SplitN(workers.MachineType, "-", 2)[0]
	metric := strings.ToUpper(family) + "_CPUS"
	if family == "n1" || family == "e2" || family == "f1" || family == "g1" || family == "custom" {
		metric = "CPUS"
	}
	if err := checkComputeQuota(region.Quotas, metric, float64(machine.GuestCpus)*float64(workers.Count), logger); err != nil {
		return err
	}
	project, err := c.compute.Projects.Get(c.project).Context(ctx).Do()
	if err != nil {
		return unverified("global CPU quota", err)
	}
	// Google only assigns the all-regions CPU quota to some projects.
	for _, quota := range project.Quotas {
		if quota.Metric == "CPUS_ALL_REGIONS" {
			if err := checkAllocation(quota.Metric, quota.Limit, quota.Usage, float64(machine.GuestCpus)*float64(workers.Count), logger); err != nil {
				return err
			}
		}
	}
	switch workers.DiskType {
	case "pd-standard":
		metric = "DISKS_TOTAL_GB"
	case "pd-balanced", "pd-ssd":
		metric = "SSD_TOTAL_GB"
	default:
		return fmt.Errorf("cannot verify boot disk quota: unsupported disk type %q", workers.DiskType)
	}
	return checkComputeQuota(region.Quotas, metric, float64(workers.DiskSizeGB)*float64(workers.Count), logger)
}
