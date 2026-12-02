package platformapi

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	gcpv1 "github.com/openshift-online/gecko/platform-api/api/public/v1"
)

// appendClusterServer serves one Cluster for GET and applies JSON merge
// patches for PATCH, like a minimal platform API. The handler records the
// raw patch bodies it received.
type appendClusterServer struct {
	t        *testing.T
	mu       sync.Mutex
	cluster  *gcpv1.Cluster
	patches  []map[string]any
	getCalls int
}

func (s *appendClusterServer) start() *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet {
			s.getCalls++
			json.NewEncoder(w).Encode(s.cluster)
			return
		}
		if r.Method == http.MethodPatch {
			var body map[string]any
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				s.t.Errorf("invalid patch body: %v", err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			s.patches = append(s.patches, body)
			raw, _ := json.Marshal(body)
			if err := json.Unmarshal(raw, s.cluster); err != nil {
				s.t.Errorf("applying patch: %v", err)
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			json.NewEncoder(w).Encode(s.cluster)
			return
		}
		w.WriteHeader(http.StatusMethodNotAllowed)
	}))
}

// appendFixture builds a cluster with one pinned contract application.
func appendFixture() *gcpv1.Cluster {
	first := gcpv1.WIFConfigTemplateReference{Name: "5.0.0", UID: "uid-1", Digest: "sha256:" + strings.Repeat("1", 64)}
	return &gcpv1.Cluster{
		Spec: gcpv1.ClusterSpec{
			Platform: gcpv1.ClusterPlatformSpec{
				GCP: &gcpv1.GCPClusterPlatform{
					IAM: &gcpv1.ClusterIAMSpec{
						WorkerServiceAccount: "123456789-compute@developer.gserviceaccount.com",
						TemplateApplications: []gcpv1.WIFConfigTemplateReference{first},
					},
				},
			},
		},
	}
}

func TestAppendTemplateApplication(t *testing.T) {
	second := gcpv1.WIFConfigTemplateReference{Name: "5.0.1", UID: "uid-2", Digest: "sha256:" + strings.Repeat("2", 64)}

	t.Run("When the live list matches the expectation it should append and return the patched cluster", func(t *testing.T) {
		server := &appendClusterServer{t: t, cluster: appendFixture()}
		srv := server.start()
		defer srv.Close()
		client, err := NewClientForTest(srv.URL, "customer")
		if err != nil {
			t.Fatal(err)
		}
		patched, err := client.Clusters().AppendTemplateApplication(t.Context(), "customer", "my-cluster", appendFixture().Spec.Platform.GCP.IAM.TemplateApplications, second)
		if err != nil {
			t.Fatal(err)
		}
		if got := patched.Spec.Platform.GCP.IAM.TemplateApplications; len(got) != 2 || got[1] != second {
			t.Fatalf("applications = %+v", got)
		}
		if len(server.patches) != 1 {
			t.Fatalf("patches = %d, want 1", len(server.patches))
		}
		// The patch must address exactly spec.platform.gcp.iam.templateApplications with the full list.
		path := "spec.platform.gcp.iam.templateApplications"
		raw := any(server.patches[0])
		for _, key := range strings.Split(path, ".") {
			node, ok := raw.(map[string]any)
			if !ok {
				t.Fatalf("patch does not address %s: %v", path, server.patches[0])
			}
			raw = node[key]
		}
		if _, ok := raw.([]any); !ok {
			t.Fatalf("patch %s is not a list: %v", path, raw)
		}
		// And nothing else may be touched by the patch.
		if len(server.patches[0]) != 1 || len(server.patches[0]["spec"].(map[string]any)) != 1 {
			t.Fatalf("patch touches more than the application list: %v", server.patches[0])
		}
	})

	t.Run("When the live list changed it should refuse without writing", func(t *testing.T) {
		cluster := appendFixture()
		server := &appendClusterServer{t: t, cluster: cluster}
		srv := server.start()
		defer srv.Close()
		client, err := NewClientForTest(srv.URL, "customer")
		if err != nil {
			t.Fatal(err)
		}
		// The caller read a state that no longer matches: the cluster pins a third contract live.
		cluster.Spec.Platform.GCP.IAM.TemplateApplications = append(cluster.Spec.Platform.GCP.IAM.TemplateApplications,
			gcpv1.WIFConfigTemplateReference{Name: "5.0.2", UID: "uid-3", Digest: "sha256:" + strings.Repeat("3", 64)})
		_, err = client.Clusters().AppendTemplateApplication(t.Context(), "customer", "my-cluster", appendFixture().Spec.Platform.GCP.IAM.TemplateApplications, second)
		if err == nil || !strings.Contains(err.Error(), "changed while updating") {
			t.Fatalf("error = %v, want race refusal", err)
		}
		if len(server.patches) != 0 {
			t.Fatalf("race refusal wrote %d patches", len(server.patches))
		}
	})

	t.Run("When the contract name is already pinned it should refuse without writing", func(t *testing.T) {
		cluster := appendFixture()
		server := &appendClusterServer{t: t, cluster: cluster}
		srv := server.start()
		defer srv.Close()
		client, err := NewClientForTest(srv.URL, "customer")
		if err != nil {
			t.Fatal(err)
		}
		duplicate := gcpv1.WIFConfigTemplateReference{Name: "5.0.0", UID: "uid-1", Digest: "sha256:" + strings.Repeat("1", 64)}
		_, err = client.Clusters().AppendTemplateApplication(t.Context(), "customer", "my-cluster", cluster.Spec.Platform.GCP.IAM.TemplateApplications, duplicate)
		if err == nil || !strings.Contains(err.Error(), "already pins contract 5.0.0") {
			t.Fatalf("error = %v, want duplicate refusal", err)
		}
		if len(server.patches) != 0 {
			t.Fatalf("duplicate refusal wrote %d patches", len(server.patches))
		}
	})

	t.Run("When the cluster has no catalog-driven IAM spec it should refuse", func(t *testing.T) {
		cluster := appendFixture()
		cluster.Spec.Platform.GCP.IAM = nil
		server := &appendClusterServer{t: t, cluster: cluster}
		srv := server.start()
		defer srv.Close()
		client, err := NewClientForTest(srv.URL, "customer")
		if err != nil {
			t.Fatal(err)
		}
		_, err = client.Clusters().AppendTemplateApplication(t.Context(), "customer", "my-cluster", nil, second)
		if err == nil || !strings.Contains(err.Error(), "no catalog-driven IAM spec") {
			t.Fatalf("error = %v, want missing-IAM refusal", err)
		}
	})

	t.Run("When the cluster is missing it should surface the normalized read error", func(t *testing.T) {
		calls := 0
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls++
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusNotFound)
			fmt.Fprint(w, `{"kind":"Status","apiVersion":"v1","message":"not found"}`)
		}))
		defer srv.Close()
		client, err := NewClientForTest(srv.URL, "customer")
		if err != nil {
			t.Fatal(err)
		}
		_, err = client.Clusters().AppendTemplateApplication(t.Context(), "customer", "missing", nil, second)
		if err == nil {
			t.Fatal("expected error")
		}
		var httpErr *HTTPError
		if !errors.As(err, &httpErr) || httpErr.StatusCode() != http.StatusNotFound {
			t.Fatalf("error = %v, want normalized 404", err)
		}
	})

	t.Run("When the append is empty it should still write the full list", func(t *testing.T) {
		cluster := appendFixture()
		cluster.Spec.Platform.GCP.IAM.TemplateApplications = nil
		server := &appendClusterServer{t: t, cluster: cluster}
		srv := server.start()
		defer srv.Close()
		client, err := NewClientForTest(srv.URL, "customer")
		if err != nil {
			t.Fatal(err)
		}
		patched, err := client.Clusters().AppendTemplateApplication(t.Context(), "customer", "my-cluster", nil, second)
		if err != nil {
			t.Fatal(err)
		}
		got := patched.Spec.Platform.GCP.IAM.TemplateApplications
		if len(got) != 1 || !slices.Equal(got, []gcpv1.WIFConfigTemplateReference{second}) {
			t.Fatalf("applications = %+v", got)
		}
	})
}
