#!/usr/bin/env bash
set -euo pipefail

# Like ROSA's original release-build.sh, build the binaries for an existing tag.
release_tag="${1:-$(git describe --tags --exact-match 2>/dev/null || true)}"
if [[ ! "$release_tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]]; then
    echo "Usage: $0 v0.0.5 (or run at a tagged commit without an argument)" >&2
    exit 1
fi
for required in git go tar zip; do
    command -v "$required" >/dev/null || { echo "Required command not found: $required" >&2; exit 1; }
done

repo_root=$(git rev-parse --show-toplevel)
release_commit=$(git rev-parse --verify "refs/tags/${release_tag}^{commit}")
release_dir="$repo_root/bin/releases/$release_tag"
build_dir=$(mktemp -d "${TMPDIR:-/tmp}/gcphcpctl-release.XXXXXX")
trap 'rm -rf "$build_dir"' EXIT
mkdir -p "$build_dir/source" "$release_dir"

# Build the tagged source, even when this helper is on a different branch.
git archive "$release_commit" | tar -x -C "$build_dir/source"
module=github.com/openshift-online/gcp-hcp-ctl
build_date=$(date -u '+%Y-%m-%dT%H:%M:%SZ')
ldflags="-X $module/pkg/cli.version=$release_tag -X $module/pkg/cli.commit=$release_commit -X $module/pkg/cli.date=$build_date"

for target_os in linux darwin windows; do
    for target_arch in amd64 arm64; do
        binary=gcphcpctl
        if [[ "$target_os" == windows ]]; then
            binary=gcphcpctl.exe
        fi
        platform_dir="$build_dir/${target_os}_${target_arch}"
        mkdir -p "$platform_dir"
        printf 'Building %s for %s/%s at %s\n' "$release_tag" "$target_os" "$target_arch" "$release_commit"
        (
            cd "$build_dir/source"
            CGO_ENABLED=0 GOOS="$target_os" GOARCH="$target_arch" \
                go build -trimpath -buildvcs=false -ldflags "$ldflags" \
                -o "$platform_dir/$binary" ./cmd/gcphcpctl
        )
        archive="$release_dir/gcphcpctl_${target_os}_${target_arch}"
        if [[ "$target_os" == windows ]]; then
            zip -q -j -X "$archive.zip" "$platform_dir/$binary"
        else
            COPYFILE_DISABLE=1 tar -czf "$archive.tar.gz" -C "$platform_dir" "$binary"
        fi
    done
done

(
    cd "$release_dir"
    if command -v sha256sum >/dev/null; then
        sha256sum ./*.tar.gz ./*.zip
    else
        shasum -a 256 ./*.tar.gz ./*.zip
    fi > "gcphcpctl_${release_tag}_SHA256SUMS"
)
printf 'Release archives and checksums: %s\n' "$release_dir"
