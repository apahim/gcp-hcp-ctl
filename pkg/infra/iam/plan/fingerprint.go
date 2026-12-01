package plan

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
)

// Fingerprint returns a stable sha256:<hex> over the canonical encoding of
// the resolved plan. It binds the exact rendered resources, permissions,
// members, grants and the source contract reference — never cosmetic
// ordering. It is the value a user confirms before any RPC and re-checks on
// resume; it deliberately does not include status-only state such as
// resourceVersions or refresh times.
//
// The canonicalization matches the contract digest protocol: typed JSON
// re-encoded through generic JSON so every object key sorts alphabetically.
// The fingerprint changes whenever any rendered resource, permission, member
// or the source reference changes.
func (p *Plan) Fingerprint() (string, error) {
	data, err := json.Marshal(p)
	if err != nil {
		return "", fmt.Errorf("encode plan: %w", err)
	}
	var canonical any
	if err := json.Unmarshal(data, &canonical); err != nil {
		return "", fmt.Errorf("normalize plan: %w", err)
	}
	if data, err = json.Marshal(canonical); err != nil {
		return "", fmt.Errorf("encode sorted plan: %w", err)
	}
	return fmt.Sprintf("sha256:%x", sha256.Sum256(data)), nil
}
