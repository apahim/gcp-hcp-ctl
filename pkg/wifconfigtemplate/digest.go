// Package wifconfigtemplate provides read-only discovery of installation IAM
// contract templates and their canonical content digests.
package wifconfigtemplate

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"reflect"
	"sort"

	gcpv1 "github.com/openshift-online/gecko/platform-api/api/public/v1"
)

// Digest returns sha256:<hex> over the canonical encoding of the schemaVersion
// and IAM fields, with all set/map lists and grants sorted by their complete
// keys and every object key sorted alphabetically. Verification and resource
// metadata are excluded. Sorting never mutates input.
//
// The canonicalization replicates the Gecko catalog's executable digest
// protocol (WIFCONFIGTEMPLATE.md): it is typed Go JSON with verification
// omitted, not RFC 8785. The same rules govern later plan fingerprints and
// ownership journal hashes.
func Digest(spec gcpv1.WIFConfigTemplateSpec) (string, error) {
	// A new spec field must receive an explicit protocol/immutability decision.
	// Do not silently include it in, or omit it from, existing v1 digests.
	fields := reflect.TypeOf(spec)
	if fields.NumField() != 3 || fields.Field(0).Name != "Verified" || fields.Field(1).Name != "SchemaVersion" || fields.Field(2).Name != "IAM" {
		return "", fmt.Errorf("WIFConfigTemplateSpec changed; review executable digest protocol")
	}
	data, err := json.Marshal(spec.IAM)
	if err != nil {
		return "", fmt.Errorf("encode IAM contract: %w", err)
	}
	var iam gcpv1.WIFConfigIAM
	if err := json.Unmarshal(data, &iam); err != nil {
		return "", fmt.Errorf("copy IAM contract: %w", err)
	}
	sort.Strings(iam.RequiredComponents)
	sort.Slice(iam.ServiceAccounts, func(i, j int) bool { return iam.ServiceAccounts[i].Name < iam.ServiceAccounts[j].Name })
	for i := range iam.ServiceAccounts {
		sort.Strings(iam.ServiceAccounts[i].WorkloadIdentitySubjects)
	}
	sort.Slice(iam.Roles, func(i, j int) bool { return iam.Roles[i].Name < iam.Roles[j].Name })
	for i := range iam.Roles {
		sort.Strings(iam.Roles[i].Permissions)
	}
	sort.Slice(iam.RoleBindings, func(i, j int) bool {
		a, b := iam.RoleBindings[i], iam.RoleBindings[j]
		return a.ServiceAccountReference+"/"+a.RoleReference < b.ServiceAccountReference+"/"+b.RoleReference
	})
	sort.Strings(iam.WorkloadIdentityBindings.ServiceAccountReferences)
	for i := range iam.ServiceAccountRoleBindings {
		sort.Strings(iam.ServiceAccountRoleBindings[i].MemberServiceAccountReferences)
	}
	// Encode only the explicitly versioned executable envelope. Verification,
	// metadata and boundary name are never digest inputs. The envelope is
	// re-encoded through generic JSON so every object key sorts alphabetically:
	// the digest must depend only on contract content, never on Go struct
	// declaration order at any nesting level.
	data, err = json.Marshal(struct {
		SchemaVersion int32              `json:"schemaVersion"`
		IAM           gcpv1.WIFConfigIAM `json:"iam"`
	}{SchemaVersion: spec.SchemaVersion, IAM: iam})
	if err != nil {
		return "", fmt.Errorf("encode canonical IAM contract: %w", err)
	}
	var canonical any
	if err := json.Unmarshal(data, &canonical); err != nil {
		return "", fmt.Errorf("normalize canonical IAM contract: %w", err)
	}
	if data, err = json.Marshal(canonical); err != nil {
		return "", fmt.Errorf("encode sorted IAM contract: %w", err)
	}
	return fmt.Sprintf("sha256:%x", sha256.Sum256(data)), nil
}

// Verified reports whether the contract explicitly permits new use. Omission
// means false.
func Verified(spec gcpv1.WIFConfigTemplateSpec) bool {
	return spec.Verified != nil && *spec.Verified
}
