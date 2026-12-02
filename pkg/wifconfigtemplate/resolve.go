package wifconfigtemplate

import (
	"context"
	"fmt"

	gcpv1 "github.com/openshift-online/gecko/platform-api/api/public/v1"
)

// versionAvailableCondition matches the Gecko versionsync availability
// condition consumers must observe as True before selecting a release for new
// work. Missing, False, Unknown or stale conditions never authorize.
const versionAvailableCondition = "Available"

// VersionReader reads cluster-scoped Version catalog entries.
type VersionReader interface {
	Get(ctx context.Context, name string) (*gcpv1.Version, error)
}

// TemplateReader reads cluster-scoped WIFConfigTemplate catalog entries.
type TemplateReader interface {
	Get(ctx context.Context, name string) (*gcpv1.WIFConfigTemplate, error)
}

// ResolvedContract is a verified, eligibility-checked contract pinned to an
// exact catalog resource, ready for planning.
type ResolvedContract struct {
	// Template is the fetched contract resource.
	Template *gcpv1.WIFConfigTemplate
	// Reference is the exact name/UID/digest pin the release resolved to.
	Reference gcpv1.WIFConfigTemplateReference
}

// Resolve pins an exact release to its installation IAM contract. It requires
// a currently Available Version in the requested channel group, a resolved
// template reference, an exact reference match against the fetched template
// and explicit verification for new use. A missing reference means IAM cannot
// be resolved for the release and fails closed.
func Resolve(ctx context.Context, versions VersionReader, templates TemplateReader, version, channelGroup string) (*ResolvedContract, error) {
	release, err := versions.Get(ctx, version)
	if err != nil {
		return nil, fmt.Errorf("resolving version %s: %w", version, err)
	}
	if !containsChannelGroup(release.Spec.ChannelGroups, channelGroup) {
		return nil, fmt.Errorf("resolving version %s: not in channel group %s", version, channelGroup)
	}
	if err := requireAvailable(release); err != nil {
		return nil, fmt.Errorf("resolving version %s: %w", version, err)
	}
	ref := release.Spec.WIFConfigTemplateReference
	if ref == nil {
		return nil, fmt.Errorf("resolving version %s: no installation IAM contract is resolved for this release", version)
	}
	template, err := templates.Get(ctx, ref.Name)
	if err != nil {
		return nil, fmt.Errorf("resolving version %s: %w", version, err)
	}
	if err := VerifyReference(template, *ref); err != nil {
		return nil, err
	}
	if !Verified(template.Spec) {
		return nil, fmt.Errorf("template %s is not verified for new use", ref.Name)
	}
	return &ResolvedContract{Template: template, Reference: *ref}, nil
}

// requireAvailable checks the Version availability condition is currently
// True. A stale observation (observed generation behind the object
// generation) never authorizes new work.
func requireAvailable(release *gcpv1.Version) error {
	for i := range release.Status.Conditions {
		condition := &release.Status.Conditions[i]
		if condition.Type != versionAvailableCondition {
			continue
		}
		if condition.ObservedGeneration < release.Generation {
			return fmt.Errorf("availability observation is stale")
		}
		if condition.Status != "True" {
			return fmt.Errorf("version is not currently available")
		}
		return nil
	}
	return fmt.Errorf("version availability is not observed")
}

func containsChannelGroup(groups []string, channelGroup string) bool {
	for _, group := range groups {
		if group == channelGroup {
			return true
		}
	}
	return false
}
