package update

import (
	"fmt"
	"testing"
)

func TestParseVersion(t *testing.T) {
	for _, tc := range []struct {
		input  string
		want   Version
		wantOK bool
	}{
		{input: "v1.2.3", want: Version{Major: 1, Minor: 2, Patch: 3}, wantOK: true},
		{input: "1.2.3", want: Version{Major: 1, Minor: 2, Patch: 3}, wantOK: true},
		{input: " v1.2.3 ", want: Version{Major: 1, Minor: 2, Patch: 3}, wantOK: true},
		{input: "v1.2.3-rc.1", want: Version{Major: 1, Minor: 2, Patch: 3, PreRelease: "rc.1"}, wantOK: true},
		{input: "v1.2.3+build.5", want: Version{Major: 1, Minor: 2, Patch: 3}, wantOK: true},
		{input: "v1.2.3-rc.1+build.5", want: Version{Major: 1, Minor: 2, Patch: 3, PreRelease: "rc.1"}, wantOK: true},
		{input: "v0.0.0", want: Version{}, wantOK: true},
		{input: "dev"},
		{input: ""},
		{input: "unknown"},
		{input: "abc1234"},
		{input: "v1.2"},
		{input: "1.2.3.4"},
		{input: "v1.2.x"},
		{input: "vv1.2.3"},
		{input: "v1..3"},
		{input: "v1.2.3-"},       // empty pre-release
		{input: "v1.2.3+"},       // empty build metadata
		{input: "v1.2.3-rc..1"},  // empty pre-release identifier
		{input: "v1.2.3-rc.1!"},  // invalid character
		{input: "v1.2.3+bu ild"}, // invalid metadata character
	} {
		t.Run(tc.input, func(t *testing.T) {
			got, ok := ParseVersion(tc.input)
			if ok != tc.wantOK {
				t.Fatalf("ParseVersion(%q) ok = %t, want %t", tc.input, ok, tc.wantOK)
			}
			if ok && got != tc.want {
				t.Errorf("ParseVersion(%q) = %+v, want %+v", tc.input, got, tc.want)
			}
		})
	}
}

func TestVersionCompare(t *testing.T) {
	// Each entry must order below the next (semver 11.4 example chain plus
	// numeric-field cases).
	chain := []string{
		"v1.0.0-alpha",
		"v1.0.0-alpha.1",
		"v1.0.0-alpha.beta",
		"v1.0.0-beta",
		"v1.0.0-beta.2",
		"v1.0.0-beta.11",
		"v1.0.0-rc.1",
		"v1.0.0",
		"v1.0.1",
		"v1.1.0",
		"v1.9.0",
		"v1.10.0",
		"v2.0.0",
		"v10.0.0",
	}
	for i, lower := range chain {
		if i == 0 {
			continue
		}
		upper := chain[i-1]
		lowerVersion, ok := ParseVersion(lower)
		if !ok {
			t.Fatalf("ParseVersion(%q) failed", lower)
		}
		upperVersion, ok := ParseVersion(upper)
		if !ok {
			t.Fatalf("ParseVersion(%q) failed", upper)
		}
		if got := lowerVersion.Compare(upperVersion); got <= 0 {
			t.Errorf("%s.Compare(%s) = %d, want positive", lower, upper, got)
		}
		if got := upperVersion.Compare(lowerVersion); got >= 0 {
			t.Errorf("%s.Compare(%s) = %d, want negative", upper, lower, got)
		}
	}

	for _, equal := range [][2]string{
		{"v1.2.3", "1.2.3"},
		{"v1.2.3", "v1.2.3+build.7"},
		{"v1.2.3-rc.1", "v1.2.3-rc.1"},
	} {
		a, ok := ParseVersion(equal[0])
		if !ok {
			t.Fatalf("ParseVersion(%q) failed", equal[0])
		}
		b, ok := ParseVersion(equal[1])
		if !ok {
			t.Fatalf("ParseVersion(%q) failed", equal[1])
		}
		if got := a.Compare(b); got != 0 {
			t.Errorf("%s.Compare(%s) = %d, want zero", equal[0], equal[1], got)
		}
	}
}

func TestIsReleaseBuild(t *testing.T) {
	for _, tc := range []struct {
		version string
		stamped bool // release-pipeline stamp (pkg/update.ReleaseBuild)
		want    bool
	}{
		// Stamped builds with clean tagged versions are releases.
		{version: "v0.2.0", stamped: true, want: true},
		{version: "v0.2.0-rc.1", stamped: true, want: true},
		{version: "v1.2.3-0.1.0", stamped: true, want: true},
		{version: "v0.2.0-14-github", stamped: true, want: true}, // not a hex hash: still a release pre-release
		{version: "v0.2.0-rc.1-14-github", stamped: true, want: true},
		{version: " v0.2.0 ", stamped: true, want: true},
		// Without the release stamp nothing is a release build, including a
		// clean tag built locally with make build.
		{version: "v0.2.0"},
		{version: "v0.2.0-rc.1"},
		// Development versions never count, stamped or not.
		{version: "dev"},
		{version: "dev", stamped: true},
		{version: "unknown", stamped: true},
		{version: "abc1234", stamped: true},
		{version: "0.2.0", stamped: true}, // no v prefix: not a release tag
		{version: "v0.2.0-14-gabc1234"},   // git describe with commits since the tag
		{version: "v0.2.0-14-gabc1234", stamped: true},
		{version: "v0.2.0-dirty", stamped: true}, // git describe with uncommitted changes
		{version: "v0.2.0-rc.1-dirty", stamped: true},
		{version: "v0.2.0-rc.1-14-gabc1234-dirty", stamped: true},
		{version: "v0.2.0-14-gabc1234-dirty", stamped: true},
		{version: "v0.2.0-14.ga1b2c3d4", stamped: true}, // long unambiguous hash
		{version: "v1.2.3-", stamped: true},             // empty pre-release: not a valid version
	} {
		t.Run(fmt.Sprintf("%s/stamped=%t", tc.version, tc.stamped), func(t *testing.T) {
			orig := ReleaseBuild
			if tc.stamped {
				ReleaseBuild = "true"
			} else {
				ReleaseBuild = ""
			}
			t.Cleanup(func() { ReleaseBuild = orig })
			if got := IsReleaseBuild(tc.version); got != tc.want {
				t.Errorf("IsReleaseBuild(%q) = %t, want %t", tc.version, got, tc.want)
			}
		})
	}
}
