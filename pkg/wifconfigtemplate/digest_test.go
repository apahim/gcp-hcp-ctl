package wifconfigtemplate

import (
	"encoding/json"
	"os"
	"testing"

	gcpv1 "github.com/openshift-online/gecko/platform-api/api/public/v1"
	"sigs.k8s.io/yaml"
)

// baselineGoldenDigest is Gecko's reviewed executable baseline contract digest.
// It pins this CLI's canonicalization to the catalog's digest protocol; any
// change here means rendered IAM permissions or trust changed.
const baselineGoldenDigest = "sha256:63975f7b264368634bc10a4bff7474142492e833257578a42c912d57336f2971"

// loadGoldenTemplate decodes the published baseline contract fixture.
func loadGoldenTemplate(t *testing.T) *gcpv1.WIFConfigTemplate {
	t.Helper()
	data, err := os.ReadFile("testdata/wifconfigtemplate-baseline-golden.yaml")
	if err != nil {
		t.Fatal(err)
	}
	template := &gcpv1.WIFConfigTemplate{}
	if err := yaml.UnmarshalStrict(data, template); err != nil {
		t.Fatal(err)
	}
	return template
}

// TestDigestMatchesGoldenBaseline checks that the CLI canonicalization computes
// the same digest as the Gecko catalog for the published 5.0.0 baseline.
func TestDigestMatchesGoldenBaseline(t *testing.T) {
	template := loadGoldenTemplate(t)
	digest, err := Digest(template.Spec)
	if err != nil {
		t.Fatal(err)
	}
	if digest != baselineGoldenDigest {
		t.Fatalf("baseline digest = %q, want %q (canonicalization drifted from the catalog protocol)", digest, baselineGoldenDigest)
	}
}

// TestDigestIgnoresVerificationAndMetadata checks that verification flips and
// resource metadata never participate in the executable digest.
func TestDigestIgnoresVerificationAndMetadata(t *testing.T) {
	template := loadGoldenTemplate(t)
	want, err := Digest(template.Spec)
	if err != nil {
		t.Fatal(err)
	}
	for _, verified := range []bool{false, true} {
		mutated := template.DeepCopy()
		mutated.Spec.Verified = &verified
		mutated.Name = "4.22.0"
		mutated.UID = "other-uid"
		mutated.ResourceVersion = "42"
		digest, err := Digest(mutated.Spec)
		if err != nil {
			t.Fatal(err)
		}
		if digest != want {
			t.Fatalf("digest changed with verified=%t: %q != %q", verified, digest, want)
		}
	}
}

// TestDigestIsInvariantToListReordering checks that canonical sorting makes the
// digest independent of set/map list order in the served contract.
func TestDigestIsInvariantToListReordering(t *testing.T) {
	template := loadGoldenTemplate(t)
	want, err := Digest(template.Spec)
	if err != nil {
		t.Fatal(err)
	}
	mutated := template.DeepCopy()
	mutated.Spec.IAM.RequiredComponents = reverseStrings(mutated.Spec.IAM.RequiredComponents)
	for i := range mutated.Spec.IAM.ServiceAccounts {
		sa := &mutated.Spec.IAM.ServiceAccounts[i]
		sa.WorkloadIdentitySubjects = reverseStrings(sa.WorkloadIdentitySubjects)
	}
	for i := range mutated.Spec.IAM.Roles {
		role := &mutated.Spec.IAM.Roles[i]
		role.Permissions = reverseStrings(role.Permissions)
	}
	mutated.Spec.IAM.RoleBindings = reverseBindings(mutated.Spec.IAM.RoleBindings)
	mutated.Spec.IAM.WorkloadIdentityBindings.ServiceAccountReferences = reverseStrings(mutated.Spec.IAM.WorkloadIdentityBindings.ServiceAccountReferences)
	for i := range mutated.Spec.IAM.ServiceAccountRoleBindings {
		grant := &mutated.Spec.IAM.ServiceAccountRoleBindings[i]
		grant.MemberServiceAccountReferences = reverseStrings(grant.MemberServiceAccountReferences)
	}
	digest, err := Digest(mutated.Spec)
	if err != nil {
		t.Fatal(err)
	}
	if digest != want {
		t.Fatalf("digest changed under list reordering: %q != %q", digest, want)
	}
}

// TestDigestDoesNotMutateSpec checks that canonicalization copies before
// sorting.
func TestDigestDoesNotMutateSpec(t *testing.T) {
	template := loadGoldenTemplate(t)
	before := template.DeepCopy()
	if _, err := Digest(template.Spec); err != nil {
		t.Fatal(err)
	}
	if string(mustJSON(t, before.Spec)) != string(mustJSON(t, template.Spec)) {
		t.Fatal("digest sorted the caller's spec in place")
	}
}

// TestDigestDistinguishesContent checks that permission and subject changes
// produce different digests.
func TestDigestDistinguishesContent(t *testing.T) {
	template := loadGoldenTemplate(t)
	base, err := Digest(template.Spec)
	if err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*gcpv1.WIFConfigTemplate){
		"permission": func(m *gcpv1.WIFConfigTemplate) { m.Spec.IAM.Roles[0].Permissions[0] += "x" },
		"subject":    func(m *gcpv1.WIFConfigTemplate) { m.Spec.IAM.ServiceAccounts[0].WorkloadIdentitySubjects[0] += "x" },
		"naming":     func(m *gcpv1.WIFConfigTemplate) { m.Spec.IAM.Naming.MaximumInfraIDLength = 11 },
		"grant member": func(m *gcpv1.WIFConfigTemplate) {
			m.Spec.IAM.ServiceAccountRoleBindings[0].MemberServiceAccountReferences[0] += "x"
		},
	} {
		t.Run(name, func(t *testing.T) {
			mutated := template.DeepCopy()
			mutate(mutated)
			digest, err := Digest(mutated.Spec)
			if err != nil {
				t.Fatal(err)
			}
			if digest == base {
				t.Fatalf("%s change did not alter the digest", name)
			}
		})
	}
}

// TestVerifiedOmissionMeansFalse checks the eligibility helper.
func TestVerifiedOmissionMeansFalse(t *testing.T) {
	if Verified(gcpv1.WIFConfigTemplateSpec{}) {
		t.Fatal("omitted verification must mean false")
	}
	if Verified(gcpv1.WIFConfigTemplateSpec{Verified: boolPtr(false)}) {
		t.Fatal("explicit false must mean false")
	}
	if !Verified(gcpv1.WIFConfigTemplateSpec{Verified: boolPtr(true)}) {
		t.Fatal("explicit true must mean true")
	}
}

func reverseStrings(in []string) []string {
	out := make([]string, len(in))
	for i, v := range in {
		out[len(in)-1-i] = v
	}
	return out
}

func reverseBindings(in []gcpv1.WIFConfigRoleBinding) []gcpv1.WIFConfigRoleBinding {
	out := make([]gcpv1.WIFConfigRoleBinding, len(in))
	for i, v := range in {
		out[len(in)-1-i] = v
	}
	return out
}

func boolPtr(b bool) *bool { return &b }

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return data
}
