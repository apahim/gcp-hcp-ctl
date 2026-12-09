package platformapi

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	gcpv1 "github.com/openshift-online/gecko/platform-api/api/public/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestSelectVersion(t *testing.T) {
	release := func(name string, groups ...string) gcpv1.Version {
		return gcpv1.Version{ObjectMeta: metav1.ObjectMeta{Name: name}, Spec: gcpv1.VersionSpec{ChannelGroups: groups}}
	}
	for _, tc := range []struct {
		name, requested, channel string
		releases                 []gcpv1.Version
		want, wantErr            string
	}{
		{name: "numeric patch ordering", requested: "5.0", channel: "stable", releases: []gcpv1.Version{release("5.0.9", "stable"), release("5.0.10", "stable"), release("5.0.2", "stable")}, want: "5.0.10"},
		{name: "selected channel only", requested: "5.0", channel: "stable", releases: []gcpv1.Version{release("5.0.10", "stable"), release("5.0.20", "fast")}, want: "5.0.10"},
		{name: "selected line only", requested: "5.0", channel: "stable", releases: []gcpv1.Version{release("5.0.10", "stable"), release("5.1.0", "stable"), release("6.0.0", "stable")}, want: "5.0.10"},
		{name: "prerelease ordering", requested: "5.1", channel: "candidate", releases: []gcpv1.Version{release("5.1.0-ec.9", "candidate"), release("5.1.0-ec.10", "candidate")}, want: "5.1.0-ec.10"},
		{name: "final release after prerelease", requested: "5.0", channel: "stable", releases: []gcpv1.Version{release("5.0.0-ec.6", "stable"), release("5.0.0", "stable")}, want: "5.0.0"},
		{name: "exact release stays pinned", requested: "5.0.2", channel: "stable", releases: []gcpv1.Version{release("5.0.10", "stable"), release("5.0.2", "stable")}, want: "5.0.2"},
		{name: "exact prerelease", requested: "5.0.0-ec.6", channel: "candidate", releases: []gcpv1.Version{release("5.0.0-ec.6", "candidate")}, want: "5.0.0-ec.6"},
		{name: "malformed catalog entry ignored", requested: "5.0", channel: "stable", releases: []gcpv1.Version{release("5.0.invalid", "stable"), release("5.0.2", "stable")}, want: "5.0.2"},
		{name: "wrong channel", requested: "5.0", channel: "stable", releases: []gcpv1.Version{release("5.0.2", "fast")}, wantErr: "not available in channel group"},
		{name: "empty catalog", requested: "5.0", channel: "stable", wantErr: "not supported"},
		{name: "missing line", requested: "5.0", channel: "stable", releases: []gcpv1.Version{release("5.1.0", "stable")}, wantErr: "not supported"},
		{name: "noncanonical line rejected", requested: "05.0", channel: "stable", releases: []gcpv1.Version{release("5.0.2", "stable")}, wantErr: "not supported"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := SelectVersion(tc.releases, tc.requested, tc.channel)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("error = %v, want %q", err, tc.wantErr)
				}
				return
			}
			if err != nil || got != tc.want {
				t.Fatalf("version = %q, error = %v, want %q", got, err, tc.want)
			}
		})
	}
}

func TestResolveVersionRetainsSelectedPatch(t *testing.T) {
	latest := "5.0.10"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/apis/gcp.managed.openshift.io/v1/versions" {
			t.Errorf("unexpected request: %s", r.URL.Path)
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		catalog := &gcpv1.VersionList{
			TypeMeta: metav1.TypeMeta{APIVersion: gcpv1.GroupVersion.String(), Kind: "VersionList"},
			Items:    []gcpv1.Version{{ObjectMeta: metav1.ObjectMeta{Name: latest}, Spec: gcpv1.VersionSpec{ChannelGroups: []string{"stable"}}}},
		}
		if err := json.NewEncoder(w).Encode(catalog); err != nil {
			t.Error(err)
		}
	}))
	defer server.Close()
	client, err := NewClientForTest(server.URL, "test-project")
	if err != nil {
		t.Fatal(err)
	}
	selected, err := ResolveVersion(t.Context(), client.Versions(), "5.0", "stable")
	if err != nil || selected != "5.0.10" {
		t.Fatalf("selected = %q, error = %v", selected, err)
	}
	latest = "5.0.11"
	pinned, err := ResolveVersion(t.Context(), client.Versions(), selected, "stable")
	if err != nil || pinned != selected {
		t.Fatalf("pinned = %q, error = %v, want %q", pinned, err, selected)
	}
}

func TestResolveVersionCatalogFailure(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusServiceUnavailable)
		fmt.Fprint(w, `{"kind":"Status","apiVersion":"v1","status":"Failure","reason":"ServiceUnavailable","code":503}`)
	}))
	defer server.Close()
	client, err := NewClientForTest(server.URL, "test-project")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ResolveVersion(t.Context(), client.Versions(), "5.0", "stable"); err == nil || !strings.Contains(err.Error(), "resolving version") {
		t.Fatalf("error = %v, want catalog failure", err)
	}
}
