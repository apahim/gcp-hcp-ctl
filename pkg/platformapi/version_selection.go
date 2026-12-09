package platformapi

import (
	"context"
	"fmt"
	"regexp"
	"slices"

	gcpv1 "github.com/openshift-online/gecko/platform-api/api/public/v1"
	utilversion "k8s.io/apimachinery/pkg/util/version"
)

var minorVersionPattern = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$`)

// IsMinorVersion reports whether version is a canonical major.minor release line.
func IsMinorVersion(version string) bool { return minorVersionPattern.MatchString(version) }

// SelectVersion selects the newest published release in a requested major.minor
// and channel, or matches an exact release. Availability and IAM contract gates
// remain the responsibility of the consumer, so an unavailable newest release
// cannot silently fall back to an older contract.
func SelectVersion(releases []gcpv1.Version, requested, channelGroup string) (string, error) {
	minor := IsMinorVersion(requested)
	supported := false
	selected := ""
	var newest *utilversion.Version
	for _, release := range releases {
		candidate := release.Name
		var parsed *utilversion.Version
		if minor {
			var err error
			parsed, err = utilversion.ParseSemantic(candidate)
			if err != nil {
				continue
			}
			candidate = fmt.Sprintf("%d.%d", parsed.Major(), parsed.Minor())
		}
		if candidate != requested {
			continue
		}
		supported = true
		if !slices.Contains(release.Spec.ChannelGroups, channelGroup) {
			continue
		}
		if !minor {
			return release.Name, nil
		}
		if newest == nil || newest.LessThan(parsed) {
			selected, newest = release.Name, parsed
		}
	}
	if selected != "" {
		return selected, nil
	}
	if !supported {
		return "", fmt.Errorf("version %q is not supported", requested)
	}
	return "", fmt.Errorf("version %q is not available in channel group %q", requested, channelGroup)
}

// ResolveVersion resolves a major.minor request against a catalog snapshot.
// Exact requests are retained without a list lookup, so once resolved, a
// command can use the returned version throughout planning and receipt creation.
func ResolveVersion(ctx context.Context, versions VersionInterface, requested, channelGroup string) (string, error) {
	if !IsMinorVersion(requested) {
		return requested, nil
	}
	catalog, err := versions.List(ctx)
	if err != nil {
		return "", fmt.Errorf("resolving version %q: %w", requested, err)
	}
	return SelectVersion(catalog.Items, requested, channelGroup)
}
