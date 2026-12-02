package nodepool

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-logr/logr"
	gcpservices "github.com/openshift-online/gcp-hcp-ctl/pkg/gcp/services"
	"github.com/openshift-online/gcp-hcp-ctl/pkg/platformapi"
	gcpv1 "github.com/openshift-online/gecko/platform-api/api/public/v1"
)

func TestCreateOptionsValidate(t *testing.T) {
	valid := func() *createOptions {
		return &createOptions{
			clusterRef:   "my-cluster",
			replicas:     2,
			instanceType: "n2-standard-4",
			diskSize:     100,
			diskType:     "pd-balanced",
			zone:         "us-central1-a",
			subnet:       "cluster-subnet",
			version:      "5.0.0",
			channelGroup: "stable",
		}
	}

	t.Run("When all options are valid it should not error", func(t *testing.T) {
		if err := valid().validate(); err != nil {
			t.Errorf("expected no error, got %v", err)
		}
	})

	t.Run("When version is empty it should error", func(t *testing.T) {
		o := valid()
		o.version = ""
		if err := o.validate(); err == nil {
			t.Error("expected error for empty version")
		}
	})

	t.Run("When zone is empty it should error", func(t *testing.T) {
		o := valid()
		o.zone = ""
		if err := o.validate(); err == nil {
			t.Error("expected error for empty zone")
		}
	})

	t.Run("When subnet is empty it should error", func(t *testing.T) {
		o := valid()
		o.subnet = ""
		if err := o.validate(); err == nil {
			t.Error("expected error for empty subnet")
		}
	})

	t.Run("When channel group is invalid it should error", func(t *testing.T) {
		o := valid()
		o.channelGroup = "nightly"
		if err := o.validate(); err == nil {
			t.Error("expected error for invalid channel group")
		}
	})

	t.Run("When channel group is empty it should error", func(t *testing.T) {
		o := valid()
		o.channelGroup = ""
		if err := o.validate(); err == nil {
			t.Error("expected error for empty channel group")
		}
	})

	t.Run("When disk type is invalid it should error", func(t *testing.T) {
		o := valid()
		o.diskType = "pd-extreme"
		if err := o.validate(); err == nil {
			t.Error("expected error for invalid disk type")
		}
	})

	t.Run("When replicas is negative it should error", func(t *testing.T) {
		o := valid()
		o.replicas = -1
		if err := o.validate(); err == nil {
			t.Error("expected error for negative replicas")
		}
	})
}

func TestBuildNodePool(t *testing.T) {
	t.Run("When given valid options it should produce a correct NodePool object", func(t *testing.T) {
		o := &createOptions{
			clusterRef:   "my-cluster",
			replicas:     3,
			instanceType: "n2-standard-8",
			diskSize:     200,
			diskType:     "pd-ssd",
			zone:         "us-central1-a",
			subnet:       "projects/my-project/regions/us-central1/subnetworks/cluster-subnet",
			version:      "5.0.0",
			channelGroup: "candidate",
		}

		np := o.buildNodePool("workers")

		if np.Name != "workers" {
			t.Errorf("expected name 'workers', got %q", np.Name)
		}
		if np.Kind != "NodePool" {
			t.Errorf("expected kind 'NodePool', got %q", np.Kind)
		}
		if np.APIVersion != gcpv1.GroupVersion.String() {
			t.Errorf("expected apiVersion %q, got %q", gcpv1.GroupVersion.String(), np.APIVersion)
		}
		if np.Spec.ClusterID != "my-cluster" {
			t.Errorf("expected clusterID 'my-cluster', got %q", np.Spec.ClusterID)
		}
		if np.Spec.NodeCount == nil || *np.Spec.NodeCount != 3 {
			t.Errorf("expected nodeCount 3, got %v", np.Spec.NodeCount)
		}
		if np.Spec.Platform.Type != "GCP" {
			t.Errorf("expected platform type 'GCP', got %q", np.Spec.Platform.Type)
		}
		if np.Spec.Platform.GCP == nil {
			t.Fatal("expected GCP platform to be non-nil")
		}
		if np.Spec.Platform.GCP.MachineType != "n2-standard-8" {
			t.Errorf("expected machineType 'n2-standard-8', got %q", np.Spec.Platform.GCP.MachineType)
		}
		if np.Spec.Platform.GCP.DiskSizeGB != 200 {
			t.Errorf("expected diskSizeGB 200, got %d", np.Spec.Platform.GCP.DiskSizeGB)
		}
		if np.Spec.Platform.GCP.DiskType != "pd-ssd" {
			t.Errorf("expected diskType 'pd-ssd', got %q", np.Spec.Platform.GCP.DiskType)
		}
		if np.Spec.Platform.GCP.Zone != "us-central1-a" {
			t.Errorf("expected zone 'us-central1-a', got %q", np.Spec.Platform.GCP.Zone)
		}
		if np.Spec.Platform.GCP.Subnet != "projects/my-project/regions/us-central1/subnetworks/cluster-subnet" {
			t.Errorf("expected the selected cluster subnet, got %q", np.Spec.Platform.GCP.Subnet)
		}
		if np.Spec.Release.Version != "5.0.0" {
			t.Errorf("expected version '5.0.0', got %q", np.Spec.Release.Version)
		}
		if np.Spec.Release.ChannelGroup != "candidate" {
			t.Errorf("expected channelGroup 'candidate', got %q", np.Spec.Release.ChannelGroup)
		}
	})

	t.Run("When zone is empty it should leave zone unset", func(t *testing.T) {
		o := &createOptions{
			clusterRef:   "my-cluster",
			replicas:     1,
			instanceType: "n2-standard-4",
			diskSize:     100,
			diskType:     "pd-balanced",
			version:      "5.0.0",
			channelGroup: "stable",
		}

		np := o.buildNodePool("workers")
		if np.Spec.Platform.GCP.Zone != "" {
			t.Errorf("expected empty zone, got %q", np.Spec.Platform.GCP.Zone)
		}
	})
}

func TestFilterNodePoolsByCluster(t *testing.T) {
	pools := []gcpv1.NodePool{
		{Spec: gcpv1.NodePoolSpec{ClusterID: "cluster-a"}},
		{Spec: gcpv1.NodePoolSpec{ClusterID: "cluster-b"}},
		{Spec: gcpv1.NodePoolSpec{ClusterID: "cluster-a"}},
	}

	t.Run("When cluster name is empty it should return all pools", func(t *testing.T) {
		got := filterNodePoolsByCluster(pools, "")
		if len(got) != 3 {
			t.Errorf("expected 3 pools, got %d", len(got))
		}
	})

	t.Run("When cluster name matches it should return only matching pools", func(t *testing.T) {
		got := filterNodePoolsByCluster(pools, "cluster-a")
		if len(got) != 2 {
			t.Errorf("expected 2 pools, got %d", len(got))
		}
		for _, np := range got {
			if np.Spec.ClusterID != "cluster-a" {
				t.Errorf("expected clusterID 'cluster-a', got %q", np.Spec.ClusterID)
			}
		}
	})

	t.Run("When cluster name does not match it should return no pools", func(t *testing.T) {
		got := filterNodePoolsByCluster(pools, "cluster-z")
		if len(got) != 0 {
			t.Errorf("expected 0 pools, got %d", len(got))
		}
	})
}

func TestCreateReadinessAndDryRun(t *testing.T) {
	for _, tc := range []struct {
		name         string
		dryRun, fail bool
	}{
		{name: "dry run prints request without posting", dryRun: true},
		{name: "failed preflight blocks posting", fail: true},
		{name: "failed preflight blocks dry run", fail: true, dryRun: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			requests := 0
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests++
				t.Errorf("unexpected resource request: %s %s", r.Method, r.URL.Path)
			}))
			defer server.Close()
			client, err := platformapi.NewClientForTest(server.URL, "my-project")
			if err != nil {
				t.Fatal(err)
			}
			failure := errors.New("insufficient SSD_TOTAL_GB quota")
			called := false
			check := func(_ context.Context, project string, plan gcpservices.Plan, _ logr.Logger) error {
				called = true
				if project != "my-project" || plan.Workers == nil || plan.Workers.Count != 3 || plan.Workers.MachineType != "n2-standard-8" || plan.Workers.DiskSizeGB != 200 || plan.Workers.DiskType != "pd-balanced" || plan.Workers.Zone != "us-east1-b" {
					t.Fatalf("unexpected readiness plan: %s %+v", project, plan)
				}
				if tc.fail {
					return failure
				}
				return nil
			}
			cmd := newCreateCmdWithReadiness(check)
			cmd.SetContext(context.WithValue(t.Context(), clientKey, client))
			var out bytes.Buffer
			cmd.SetOut(&out)
			cmd.SetErr(io.Discard)
			args := []string{"workers", "--cluster", "my-cluster", "--zone", "us-east1-b", "--subnet", "workers", "--version", "5.0.0", "--replicas", "3", "--instance-type", "n2-standard-8", "--disk-size", "200"}
			if tc.dryRun {
				args = append(args, "--dry-run")
			}
			cmd.SetArgs(args)
			err = cmd.Execute()
			if !called || requests != 0 || (tc.fail && !errors.Is(err, failure)) || (!tc.fail && err != nil) {
				t.Fatalf("unexpected readiness result: called=%v requests=%d err=%v", called, requests, err)
			}
			if tc.fail && out.Len() != 0 {
				t.Fatalf("failed preflight printed success output: %s", out.String())
			}
			if !tc.fail {
				var np gcpv1.NodePool
				if err := json.Unmarshal(out.Bytes(), &np); err != nil || np.Name != "workers" || *np.Spec.NodeCount != 3 {
					t.Fatalf("invalid dry-run request: %s %v", out.String(), err)
				}
			}
		})
	}
}
