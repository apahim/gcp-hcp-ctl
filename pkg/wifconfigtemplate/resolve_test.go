package wifconfigtemplate

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/openshift-online/gcp-hcp-ctl/pkg/platformapi"
	gcpv1 "github.com/openshift-online/gecko/platform-api/api/public/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// templateServer serves the golden template as verified and usable for new
// work, for exact-name GETs and a fixed error otherwise.
func templateServer(t *testing.T) *httptest.Server {
	t.Helper()
	template := loadGoldenTemplate(t)
	verified := true
	template.Spec.Verified = &verified
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/apis/gcp.managed.openshift.io/v1/wifconfigtemplates/"+template.Name {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, templateJSON(t, template))
	}))
}

// versionJSON renders a Version resource with an optional template reference.
func versionJSON(t *testing.T, name string, ref *gcpv1.WIFConfigTemplateReference, condition metav1.Condition) string {
	t.Helper()
	version := &gcpv1.Version{}
	version.TypeMeta = metav1.TypeMeta{APIVersion: gcpv1.GroupVersion.String(), Kind: "Version"}
	version.Name = name
	version.UID = "version-uid"
	version.Generation = 7
	version.Spec.ChannelGroups = []string{"stable"}
	if ref != nil {
		version.Spec.WIFConfigTemplateReference = ref
	}
	version.Status.Conditions = []metav1.Condition{condition}
	data, err := json.Marshal(version)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// templateJSON renders a servable template response.
func templateJSON(t *testing.T, template *gcpv1.WIFConfigTemplate) string {
	t.Helper()
	servable := template.DeepCopy()
	servable.TypeMeta = metav1.TypeMeta{APIVersion: gcpv1.GroupVersion.String(), Kind: "WIFConfigTemplate"}
	data, err := json.Marshal(servable)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// TestResolveHappyPath checks the full resolution chain returns the verified
// contract pinned to the release.
func TestResolveHappyPath(t *testing.T) {
	template := loadGoldenTemplate(t)
	ref := referenceFor(t, template)
	templates := templateServer(t)
	defer templates.Close()
	versions := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, versionJSON(t, "5.0.2", &ref, metav1.Condition{Type: "Available", Status: "True", ObservedGeneration: 7}))
	}))
	defer versions.Close()
	resolved, err := Resolve(t.Context(), fixedVersionReader(t, versions.URL), fixedTemplateReader(t, templates.URL), "5.0.2", "stable")
	if err != nil {
		t.Fatal(err)
	}
	if resolved.Template.Name != template.Name || resolved.Reference != ref {
		t.Fatalf("resolved: %+v", resolved.Reference)
	}
}

// TestResolveFailures checks every gate fails closed.
func TestResolveFailures(t *testing.T) {
	template := loadGoldenTemplate(t)
	ref := referenceFor(t, template)
	drifted := ref
	drifted.UID = "other-uid"
	for _, tc := range []struct {
		name        string
		versionBody string
		wantError   string
	}{
		{name: "unavailable", versionBody: versionJSON(t, "5.0.2", &ref, metav1.Condition{Type: "Available", Status: "False", ObservedGeneration: 7}), wantError: "not currently available"},
		{name: "unknown availability", versionBody: versionJSON(t, "5.0.2", &ref, metav1.Condition{Type: "Available", Status: "Unknown", ObservedGeneration: 7}), wantError: "not currently available"},
		{name: "missing condition", versionBody: versionJSON(t, "5.0.2", &ref, metav1.Condition{Type: "Other", Status: "True", ObservedGeneration: 7}), wantError: "availability is not observed"},
		{name: "stale observation", versionBody: versionJSON(t, "5.0.2", &ref, metav1.Condition{Type: "Available", Status: "True", ObservedGeneration: 6}), wantError: "stale"},
		{name: "absent reference", versionBody: versionJSON(t, "5.0.2", nil, metav1.Condition{Type: "Available", Status: "True", ObservedGeneration: 7}), wantError: "no installation IAM contract"},
		{name: "reference drift", versionBody: versionJSON(t, "5.0.2", &drifted, metav1.Condition{Type: "Available", Status: "True", ObservedGeneration: 7}), wantError: "UID mismatch"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			templates := templateServer(t)
			defer templates.Close()
			versions := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				fmt.Fprint(w, tc.versionBody)
			}))
			defer versions.Close()
			resolved, err := Resolve(t.Context(), fixedVersionReader(t, versions.URL), fixedTemplateReader(t, templates.URL), "5.0.2", "stable")
			if err == nil || resolved != nil || !strings.Contains(err.Error(), tc.wantError) {
				t.Fatalf("error = %v, want %q", err, tc.wantError)
			}
		})
	}
}

// TestResolveRejectsWrongChannelGroup checks a release outside the requested
// channel group fails closed.
func TestResolveRejectsWrongChannelGroup(t *testing.T) {
	template := loadGoldenTemplate(t)
	ref := referenceFor(t, template)
	templates := templateServer(t)
	defer templates.Close()
	versions := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, versionJSON(t, "5.0.2", &ref, metav1.Condition{Type: "Available", Status: "True", ObservedGeneration: 7}))
	}))
	defer versions.Close()
	if _, err := Resolve(t.Context(), fixedVersionReader(t, versions.URL), fixedTemplateReader(t, templates.URL), "5.0.2", "fast"); err == nil || !strings.Contains(err.Error(), "channel group") {
		t.Fatalf("error = %v", err)
	}
}

// TestResolveRejectsUnverified checks an unverified contract never authorizes
// new use even when every other gate passes. The golden fixture ships with
// verification omitted.
func TestResolveRejectsUnverified(t *testing.T) {
	template := loadGoldenTemplate(t)
	ref := referenceFor(t, template)
	templates := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, templateJSON(t, template))
	}))
	defer templates.Close()
	versions := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, versionJSON(t, "5.0.2", &ref, metav1.Condition{Type: "Available", Status: "True", ObservedGeneration: 7}))
	}))
	defer versions.Close()
	if _, err := Resolve(t.Context(), fixedVersionReader(t, versions.URL), fixedTemplateReader(t, templates.URL), "5.0.2", "stable"); err == nil || !strings.Contains(err.Error(), "not verified") {
		t.Fatalf("error = %v", err)
	}
}

// fixedVersionReader adapts a test server to the VersionReader interface
// through the loopback client.
func fixedVersionReader(t *testing.T, url string) VersionReader {
	t.Helper()
	client, err := platformapi.NewClientForTest(url, "")
	if err != nil {
		t.Fatal(err)
	}
	return client.Versions()
}

// fixedTemplateReader adapts a test server to the TemplateReader interface
// through the loopback client.
func fixedTemplateReader(t *testing.T, url string) TemplateReader {
	t.Helper()
	client, err := platformapi.NewClientForTest(url, "")
	if err != nil {
		t.Fatal(err)
	}
	return client.WIFConfigTemplates()
}
