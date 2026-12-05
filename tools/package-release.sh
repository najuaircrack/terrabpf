#!/usr/bin/env bash
set -euo pipefail

tag=${1:?usage: bash tools/package-release.sh TAG ARCH}
arch=${2:?usage: bash tools/package-release.sh TAG ARCH}
if [[ ! $tag =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z]+([.-][0-9A-Za-z]+)*)?$ ]]; then
    printf 'Invalid release tag: %s\n' "$tag" >&2
    exit 1
fi
case "$arch" in
    amd64|arm64) ;;
    *) printf 'Unsupported release architecture: %s\n' "$arch" >&2; exit 1 ;;
esac

cd "$(dirname "$0")/.."
if [[ ! -f build/terrabpf || ! -f build/terrabpf.bpf.o ]]; then
    printf 'Run make all before packaging a release.\n' >&2
    exit 1
fi
metadata=$(go version -m build/terrabpf)
if ! grep -Fxq $'\tbuild\tGOOS=linux' <<<"$metadata" ||
   ! grep -Fxq $'\tbuild\tGOARCH='"$arch" <<<"$metadata"; then
    printf 'Expected a Linux %s build in build/terrabpf.\n' "$arch" >&2
    exit 1
fi
epoch=${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct)}
name="terrabpf-$tag-linux-$arch"
stage=$(mktemp -d)
trap 'rm -rf -- "$stage"' EXIT
install -D -m 0755 build/terrabpf "$stage/$name/bin/terrabpf"
install -D -m 0644 build/terrabpf.bpf.o "$stage/$name/lib/terrabpf/terrabpf.bpf.o"
install -D -m 0644 examples/lab.terra "$stage/$name/examples/lab.terra"
install -m 0644 LICENSE README.md CHANGELOG.md SECURITY.md CONTRIBUTING.md \
    CODE_OF_CONDUCT.md AGENTS.md "$stage/$name/"
install -d "$stage/$name/docs" "$stage/$name/wiki"
install -m 0644 docs/*.md "$stage/$name/docs/"
install -m 0644 wiki/*.md "$stage/$name/wiki/"
install -D -m 0644 assets/brand/wordmark-light.svg "$stage/$name/assets/brand/wordmark-light.svg"
install -D -m 0644 assets/brand/wordmark-dark.svg "$stage/$name/assets/brand/wordmark-dark.svg"

mkdir -p build/release
tar --sort=name --mtime="@$epoch" --owner=0 --group=0 --numeric-owner \
    -C "$stage" -cf - "$name" | gzip -n >"$stage/$name.tar.gz"
mv "$stage/$name.tar.gz" "build/release/$name.tar.gz"
printf 'Packaged build/release/%s.tar.gz\n' "$name"
