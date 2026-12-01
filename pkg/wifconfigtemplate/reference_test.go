package wifconfigtemplate

import (
	"testing"

	gcpv1 "github.com/openshift-online/gecko/platform-api/api/public/v1"
)

// referenceFor derives the exact reference of the golden template.
func referenceFor(t *testing.T, template *gcpv1.WIFConfigTemplate) gcpv1.WIFConfigTemplateReference {
	t.Helper()
	digest, err := Digest(template.Spec)
	if err != nil {
		t.Fatal(err)
	}
	return gcpv1.WIFConfigTemplateReference{Name: template.Name, UID: string(template.UID), Digest: digest}
}

// TestVerifyReferenceAcceptsExactMatch checks the pinned source assertion
// accepts the template a reference actually pins.
func TestVerifyReferenceAcceptsExactMatch(t *testing.T) {
	template := loadGoldenTemplate(t)
	if err := VerifyReference(template, referenceFor(t, template)); err != nil {
		t.Fatal(err)
	}
}

// TestVerifyReferenceRejectsDrift checks name, UID and digest mismatches each
// fail closed.
func TestVerifyReferenceRejectsDrift(t *testing.T) {
	template := loadGoldenTemplate(t)
	base := referenceFor(t, template)
	for name, mutate := range map[string]func(*gcpv1.WIFConfigTemplateReference){
		"name":   func(r *gcpv1.WIFConfigTemplateReference) { r.Name = "4.22.0" },
		"UID":    func(r *gcpv1.WIFConfigTemplateReference) { r.UID = "other-uid" },
		"digest": func(r *gcpv1.WIFConfigTemplateReference) { r.Digest = "sha256:" + repeat("0", 64) },
	} {
		t.Run(name, func(t *testing.T) {
			ref := base
			mutate(&ref)
			if err := VerifyReference(template, ref); err == nil {
				t.Fatalf("%s mismatch accepted", name)
			}
		})
	}
}

// TestVerifyReferenceRejectsNil checks a missing template fails closed.
func TestVerifyReferenceRejectsNil(t *testing.T) {
	ref := gcpv1.WIFConfigTemplateReference{Name: "5.0.0", UID: "uid", Digest: "sha256:" + repeat("0", 64)}
	if err := VerifyReference(nil, ref); err == nil {
		t.Fatal("missing template accepted")
	}
}

// TestVerifyReferenceRejectsContentDrift checks that a modified contract with
// the original reference fails on digest, not name or UID.
func TestVerifyReferenceRejectsContentDrift(t *testing.T) {
	template := loadGoldenTemplate(t)
	ref := referenceFor(t, template)
	mutated := template.DeepCopy()
	mutated.Spec.IAM.Roles[0].Permissions[0] += "x"
	if err := VerifyReference(mutated, ref); err == nil {
		t.Fatal("content drift accepted")
	}
}

func repeat(s string, n int) string {
	out := make([]byte, 0, len(s)*n)
	for i := 0; i < n; i++ {
		out = append(out, s...)
	}
	return string(out)
}
