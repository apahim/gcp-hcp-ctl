package services

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-logr/logr"
	"google.golang.org/api/option"
)

type readinessResponse struct {
	code int
	body any
}

func readinessResponses() map[string]readinessResponse {
	var enabled []map[string]string
	for _, service := range RequiredServices {
		enabled = append(enabled, map[string]string{"name": "projects/123/services/" + service, "state": "ENABLED"})
	}
	return map[string]readinessResponse{
		"/crm/v1/projects/test-project":                        {body: map[string]any{"projectNumber": "123", "lifecycleState": "ACTIVE"}},
		"/billing/v1/projects/test-project/billingInfo":        {body: map[string]any{"billingEnabled": true}},
		"/services/v1/projects/test-project/services:batchGet": {body: map[string]any{"services": enabled}},
		"/compute/projects/test-project": {body: map[string]any{"quotas": []any{
			map[string]any{"metric": "NETWORKS", "limit": 5}, map[string]any{"metric": "FIREWALLS", "limit": 100},
			map[string]any{"metric": "ROUTERS", "limit": 5}, map[string]any{"metric": "CPUS_ALL_REGIONS", "limit": 100},
		}}},
		"/compute/projects/test-project/regions/us-central1": {body: map[string]any{"quotas": []any{
			map[string]any{"metric": "N2_CPUS", "limit": 16}, map[string]any{"metric": "CPUS", "limit": 16},
			map[string]any{"metric": "DISKS_TOTAL_GB", "limit": 500}, map[string]any{"metric": "SSD_TOTAL_GB", "limit": 500},
			map[string]any{"metric": "IN_USE_ADDRESSES", "limit": 10},
		}}},
		"/compute/projects/test-project/global/networks/test-infra-network":            {code: 404},
		"/compute/projects/test-project/regions/us-central1/routers/test-infra-router": {code: 404},
		"/compute/projects/test-project/global/firewalls/test-infra-internal-cluster":  {code: 404},
		"/iam/v1/projects/test-project/serviceAccounts":                                {body: map[string]any{"accounts": []any{}}},
		"/quotas/v1beta1/projects/123/services/iam.googleapis.com/consumerQuotaMetrics": {body: map[string]any{"metrics": []any{
			map[string]any{"metric": "iam.googleapis.com/quota/service-account-count", "consumerQuotaLimits": []any{
				map[string]any{"unit": "1/{project}", "quotaBuckets": []any{map[string]any{"effectiveLimit": "100"}}},
			}},
		}}},
		"/iam/v1/projects/123/locations/global/workloadIdentityPools":                              {body: map[string]any{}},
		"/iam/v1/projects/123/locations/global/workloadIdentityPools/test-infra-wi-pool/providers": {body: map[string]any{}},
		"/dns/dns/v1/projects/test-project":                                                        {body: map[string]any{"quota": map[string]any{"managedZones": 100}}},
		"/dns/dns/v1/projects/test-project/managedZones":                                           {body: map[string]any{}},
		"/compute/projects/test-project/zones/us-central1-a":                                       {body: map[string]any{"region": "projects/test-project/regions/us-central1"}},
		"/compute/projects/test-project/zones/us-central1-a/machineTypes/n2-standard-4":            {body: map[string]any{"guestCpus": 4}},
	}
}

func newReadinessTestClient(t *testing.T, responses map[string]readinessResponse) *readinessClient {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Every preflight request, including dry runs, must remain read-only.
		if r.Method != http.MethodGet {
			t.Errorf("preflight attempted mutation: %s %s", r.Method, r.URL.Path)
			http.Error(w, "mutation forbidden", http.StatusMethodNotAllowed)
			return
		}
		response, ok := responses[r.URL.Path+"?pageToken="+r.URL.Query().Get("pageToken")]
		if !ok {
			response, ok = responses[r.URL.Path]
		}
		if !ok {
			t.Errorf("unexpected request: %s", r.URL.Path)
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if response.code != 0 {
			w.WriteHeader(response.code)
		}
		if response.body == nil {
			response.body = map[string]any{"error": map[string]any{"code": response.code, "message": "test API error"}}
		}
		if err := json.NewEncoder(w).Encode(response.body); err != nil {
			t.Errorf("encoding response: %v", err)
		}
	}))
	t.Cleanup(server.Close)
	c, err := newReadinessClient(t.Context(), "test-project", option.WithHTTPClient(server.Client()), option.WithEndpoint(server.URL+"/"))
	if err != nil {
		t.Fatal(err)
	}
	c.crm.BasePath = server.URL + "/crm/"
	c.billing.BasePath = server.URL + "/billing/"
	c.services.service.BasePath = server.URL + "/services/"
	c.compute.BasePath = server.URL + "/compute/"
	c.iam.BasePath = server.URL + "/iam/"
	c.quotas.BasePath = server.URL + "/quotas/"
	c.dns.BasePath = server.URL + "/dns/"
	return c
}

func TestProjectReadiness(t *testing.T) {
	for _, tc := range []struct {
		name, path, want string
		response         readinessResponse
	}{
		{name: "active billed project succeeds"},
		{name: "inactive project", path: "/crm/v1/projects/test-project", response: readinessResponse{body: map[string]any{"lifecycleState": "DELETE_REQUESTED"}}, want: "not ACTIVE"},
		{name: "billing disabled", path: "/billing/v1/projects/test-project/billingInfo", response: readinessResponse{body: map[string]any{"billingEnabled": false}}, want: "billing is not enabled"},
		{name: "billing unreadable is not a pass", path: "/billing/v1/projects/test-project/billingInfo", response: readinessResponse{code: 403}, want: "cannot verify project billing"},
		{name: "project unreadable", path: "/crm/v1/projects/test-project", response: readinessResponse{code: 403}, want: "cannot verify project status"},
		{name: "API lookup failure stops readiness", path: "/services/v1/projects/test-project/services:batchGet", response: readinessResponse{code: 403}, want: "permission denied"},
		{name: "disabled APIs stop readiness", path: "/services/v1/projects/test-project/services:batchGet", response: readinessResponse{body: map[string]any{}}, want: "gcloud services enable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			responses := readinessResponses()
			if tc.path != "" {
				responses[tc.path] = tc.response
			}
			err := newReadinessTestClient(t, responses).check(t.Context(), Plan{}, logr.Discard())
			assertReadinessError(t, err, tc.want)
		})
	}
}

func assertReadinessError(t *testing.T, err error, want string) {
	t.Helper()
	if want == "" {
		if err != nil {
			t.Fatalf("expected readiness success, got %v", err)
		}
	} else if err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("expected error containing %q, got %v", want, err)
	}
}

func TestNetworkReadiness(t *testing.T) {
	for _, tc := range []struct {
		name, metric, path, want string
		exists                   bool
	}{
		{name: "new network has sufficient quotas"},
		{name: "network quota exhausted", metric: "NETWORKS", want: "insufficient NETWORKS"},
		{name: "router quota exhausted", metric: "ROUTERS", want: "insufficient ROUTERS"},
		{name: "firewall quota exhausted", metric: "FIREWALLS", want: "insufficient FIREWALLS"},
		{name: "IP quota exhausted", metric: "IN_USE_ADDRESSES", want: "insufficient IN_USE_ADDRESSES"},
		{name: "invalid region or permission", path: "/compute/projects/test-project/regions/us-central1", want: "use a GCP region such as us-east1"},
		{name: "unreadable network is not considered missing", path: "/compute/projects/test-project/global/networks/test-infra-network", want: "cannot verify existing network"},
		{name: "retry reuses existing resources at allocation limit", exists: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			responses := readinessResponses()
			for _, path := range []string{"/compute/projects/test-project", "/compute/projects/test-project/regions/us-central1"} {
				for _, item := range responses[path].body.(map[string]any)["quotas"].([]any) {
					quota := item.(map[string]any)
					if quota["metric"] == tc.metric || tc.exists {
						quota["usage"] = quota["limit"]
					}
				}
			}
			if tc.path != "" {
				responses[tc.path] = readinessResponse{code: 403}
			}
			if tc.exists {
				responses["/compute/projects/test-project/global/networks/test-infra-network"] = readinessResponse{body: map[string]any{}}
				responses["/compute/projects/test-project/global/firewalls/test-infra-internal-cluster"] = readinessResponse{body: map[string]any{}}
				responses["/compute/projects/test-project/regions/us-central1/routers/test-infra-router"] = readinessResponse{body: map[string]any{"nats": []any{map[string]any{"name": "test-infra-nat"}}}}
			}
			err := newReadinessTestClient(t, responses).check(t.Context(), Plan{Region: "us-central1", NetworkInfraID: "test-infra"}, logr.Discard())
			assertReadinessError(t, err, tc.want)
		})
	}
}

func TestIAMReadiness(t *testing.T) {
	for _, tc := range []struct {
		name, limit, denied, want string
		existing, paginated       bool
	}{
		{name: "new six-account setup", limit: "6"},
		{name: "insufficient service account capacity", limit: "5", want: "insufficient service accounts"},
		{name: "unlimited allocation is supported", limit: "-1"},
		{name: "missing allocation is not assumed to be 100", want: "allocation limit was not reported"},
		{name: "unreadable service accounts are not zero", denied: "/iam/v1/projects/test-project/serviceAccounts", want: "cannot verify service-account inventory"},
		{name: "unreadable pools are not zero", limit: "6", denied: "/iam/v1/projects/123/locations/global/workloadIdentityPools", want: "cannot verify workload identity pool inventory"},
		{name: "unreadable quota fails", denied: "/quotas/v1beta1/projects/123/services/iam.googleapis.com/consumerQuotaMetrics", want: "cannot verify IAM allocation limits"},
		{name: "retry at full quota needs no new accounts", limit: "6", existing: true},
		{name: "all inventory pages contribute to usage", limit: "6", paginated: true, want: "insufficient service accounts"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			responses := readinessResponses()
			ids := []string{"test-infra-a", "test-infra-b", "test-infra-c", "test-infra-d", "test-infra-e", "test-infra-f"}
			quotaPath := "/quotas/v1beta1/projects/123/services/iam.googleapis.com/consumerQuotaMetrics"
			if tc.limit == "" {
				responses[quotaPath] = readinessResponse{body: map[string]any{}}
			} else {
				metric := responses[quotaPath].body.(map[string]any)["metrics"].([]any)[0].(map[string]any)
				metric["consumerQuotaLimits"].([]any)[0].(map[string]any)["quotaBuckets"].([]any)[0].(map[string]any)["effectiveLimit"] = tc.limit
			}
			if tc.existing {
				var accounts []any
				for _, id := range ids {
					accounts = append(accounts, map[string]any{"email": id + "@test-project.iam.gserviceaccount.com"})
				}
				responses["/iam/v1/projects/test-project/serviceAccounts"] = readinessResponse{body: map[string]any{"accounts": accounts}}
			}
			if tc.paginated {
				responses["/iam/v1/projects/test-project/serviceAccounts"] = readinessResponse{body: map[string]any{"nextPageToken": "page-2"}}
				responses["/iam/v1/projects/test-project/serviceAccounts?pageToken=page-2"] = readinessResponse{body: map[string]any{"accounts": []any{map[string]any{"email": "other@test-project.iam.gserviceaccount.com"}}}}
			}
			if tc.denied != "" {
				responses[tc.denied] = readinessResponse{code: 403}
			}
			err := newReadinessTestClient(t, responses).check(t.Context(), Plan{IAMInfraID: "test-infra", ServiceAccountIDs: ids}, logr.Discard())
			assertReadinessError(t, err, tc.want)
		})
	}
}

func TestDNSReadiness(t *testing.T) {
	for _, tc := range []struct {
		name, want             string
		denied, full, paginate bool
	}{
		{name: "zone quota is available"},
		{name: "full allocation", full: true, want: "insufficient Cloud DNS"},
		{name: "unreadable zone count", denied: true, want: "cannot verify Cloud DNS zone inventory"},
		{name: "pagination counts all zones", paginate: true, want: "insufficient Cloud DNS"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			responses := readinessResponses()
			if tc.full {
				responses["/dns/dns/v1/projects/test-project"] = readinessResponse{body: map[string]any{"quota": map[string]any{"managedZones": 0}}}
			}
			if tc.denied {
				responses["/dns/dns/v1/projects/test-project/managedZones"] = readinessResponse{code: 403}
			}
			if tc.paginate {
				responses["/dns/dns/v1/projects/test-project"] = readinessResponse{body: map[string]any{"quota": map[string]any{"managedZones": 1}}}
				responses["/dns/dns/v1/projects/test-project/managedZones"] = readinessResponse{body: map[string]any{"nextPageToken": "page-2"}}
				responses["/dns/dns/v1/projects/test-project/managedZones?pageToken=page-2"] = readinessResponse{body: map[string]any{"managedZones": []any{map[string]any{"name": "existing"}}}}
			}
			err := newReadinessTestClient(t, responses).check(t.Context(), Plan{DNSZones: 1}, logr.Discard())
			assertReadinessError(t, err, tc.want)
		})
	}
}

func TestWorkerReadiness(t *testing.T) {
	for _, tc := range []struct {
		name, diskType, metric, want string
		count, cpus                  int64
		unavailable                  bool
	}{
		{name: "two default workers", diskType: "pd-balanced", count: 2, cpus: 4},
		{name: "balanced disks use SSD quota", diskType: "pd-balanced", count: 2, cpus: 4, metric: "SSD_TOTAL_GB", want: "insufficient SSD_TOTAL_GB"},
		{name: "SSD disks use SSD quota", diskType: "pd-ssd", count: 2, cpus: 4, metric: "SSD_TOTAL_GB", want: "insufficient SSD_TOTAL_GB"},
		{name: "standard disks use standard quota", diskType: "pd-standard", count: 2, cpus: 4, metric: "DISKS_TOTAL_GB", want: "insufficient DISKS_TOTAL_GB"},
		{name: "standard disk quota does not constrain balanced disks", diskType: "pd-balanced", count: 2, cpus: 4, metric: "DISKS_TOTAL_GB"},
		{name: "CPU family exhausted", diskType: "pd-balanced", count: 2, cpus: 4, metric: "N2_CPUS", want: "insufficient N2_CPUS"},
		{name: "global CPU exhausted", diskType: "pd-balanced", count: 2, cpus: 4, metric: "CPUS_ALL_REGIONS", want: "insufficient CPUS_ALL_REGIONS"},
		{name: "actual machine CPU count is used", diskType: "pd-balanced", count: 3, cpus: 8, want: "need 24 additional"},
		{name: "zero replicas require no CPU or disk allocation", diskType: "pd-balanced", count: 0, cpus: 4, metric: "N2_CPUS"},
		{name: "missing quota is unverified", diskType: "pd-balanced", count: 2, cpus: 4, unavailable: true, want: "quota was not reported"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			responses := readinessResponses()
			for _, path := range []string{"/compute/projects/test-project", "/compute/projects/test-project/regions/us-central1"} {
				for _, item := range responses[path].body.(map[string]any)["quotas"].([]any) {
					quota := item.(map[string]any)
					if quota["metric"] == tc.metric {
						quota["usage"] = quota["limit"]
					}
				}
			}
			if tc.unavailable {
				responses["/compute/projects/test-project/regions/us-central1"] = readinessResponse{body: map[string]any{}}
			}
			responses["/compute/projects/test-project/zones/us-central1-a/machineTypes/n2-standard-4"] = readinessResponse{body: map[string]any{"guestCpus": tc.cpus}}
			plan := Plan{Workers: &WorkerPlan{Zone: "us-central1-a", MachineType: "n2-standard-4", Count: tc.count, DiskSizeGB: 100, DiskType: tc.diskType}}
			err := newReadinessTestClient(t, responses).check(context.Background(), plan, logr.Discard())
			assertReadinessError(t, err, tc.want)
		})
	}
}

func TestAllocationBoundaries(t *testing.T) {
	for _, tc := range []struct {
		limit, used, needed float64
		want                bool
	}{
		{100, 94, 6, true}, {100, 95, 6, false}, {-1, 1000, 6, true}, {0, 0, 1, false}, {0, 0, 0, true},
	} {
		t.Run(fmt.Sprintf("%g-%g-needs-%g", tc.limit, tc.used, tc.needed), func(t *testing.T) {
			err := checkAllocation("test", tc.limit, tc.used, tc.needed, logr.Discard())
			if (err == nil) != tc.want {
				t.Fatalf("unexpected allocation result: %v", err)
			}
		})
	}
}

func TestIAMInventoryPaginationAndDefaults(t *testing.T) {
	for _, tc := range []struct {
		name, want                      string
		providerDenied, quotaPagination bool
	}{
		{name: "default accounts are included in project inventory", want: "insufficient service accounts"},
		{name: "quota allocation is found on later pages", quotaPagination: true},
		{name: "pool on later page requires readable providers", quotaPagination: true, providerDenied: true, want: "cannot verify workload identity provider inventory"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			responses := readinessResponses()
			path := "/quotas/v1beta1/projects/123/services/iam.googleapis.com/consumerQuotaMetrics"
			if tc.quotaPagination {
				responses[path+"?pageToken=page-2"] = responses[path]
				responses[path] = readinessResponse{body: map[string]any{"nextPageToken": "page-2"}}
			} else {
				metric := responses[path].body.(map[string]any)["metrics"].([]any)[0].(map[string]any)
				metric["consumerQuotaLimits"].([]any)[0].(map[string]any)["quotaBuckets"].([]any)[0].(map[string]any)["effectiveLimit"] = "1"
				responses["/iam/v1/projects/test-project/serviceAccounts"] = readinessResponse{body: map[string]any{"accounts": []any{map[string]any{"email": "123-compute@developer.gserviceaccount.com"}}}}
			}
			if tc.providerDenied {
				poolPath := "/iam/v1/projects/123/locations/global/workloadIdentityPools"
				responses[poolPath] = readinessResponse{body: map[string]any{"nextPageToken": "page-2"}}
				responses[poolPath+"?pageToken=page-2"] = readinessResponse{body: map[string]any{"workloadIdentityPools": []any{map[string]any{"name": "projects/123/locations/global/workloadIdentityPools/test-infra-wi-pool", "state": "DELETED"}}}}
				responses[poolPath+"/test-infra-wi-pool/providers"] = readinessResponse{code: 403}
			}
			err := newReadinessTestClient(t, responses).check(t.Context(), Plan{IAMInfraID: "test-infra", ServiceAccountIDs: []string{"test-infra-new"}}, logr.Discard())
			assertReadinessError(t, err, tc.want)
		})
	}
}
