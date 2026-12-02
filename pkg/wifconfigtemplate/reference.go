package wifconfigtemplate

import (
	"fmt"

	gcpv1 "github.com/openshift-online/gecko/platform-api/api/public/v1"
)

// VerifyReference asserts that the fetched template is exactly the contract a
// reference pins: identical boundary name, resource UID and executable content
// digest. It is the pinned source assertion reused by create, reverify and
// update. Any mismatch fails closed; an equal digest alone never covers a
// different name or UID reference.
func VerifyReference(template *gcpv1.WIFConfigTemplate, ref gcpv1.WIFConfigTemplateReference) error {
	if template == nil {
		return fmt.Errorf("template reference %s: template is missing", ref.Name)
	}
	if template.Name != ref.Name {
		return fmt.Errorf("template reference %s: fetched template name is %s", ref.Name, template.Name)
	}
	if string(template.UID) != ref.UID {
		return fmt.Errorf("template reference %s: resource UID mismatch", ref.Name)
	}
	digest, err := Digest(template.Spec)
	if err != nil {
		return fmt.Errorf("template reference %s: %w", ref.Name, err)
	}
	if digest != ref.Digest {
		return fmt.Errorf("template reference %s: executable contract digest mismatch", ref.Name)
	}
	return nil
}
