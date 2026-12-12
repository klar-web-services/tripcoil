#!/bin/sh
# Builds ./tripcoil from this checkout the way a release is built. At a release tag, in a full
# clone without local changes, it gives exactly the bytes of that release's binary.
# GOARCH=arm64 ./build.sh builds for arm64.
set -eu
cd "$(dirname "$0")"

version=$(tr -d '[:space:]' <VERSION)
if [ "$(git describe --tags --exact-match 2>/dev/null)" != "v$version" ]; then
	echo "build.sh: this is not the release tag v$version, so the build is a development build (version dev)." >&2
	version=dev
fi
[ "$(git rev-parse --is-shallow-repository)" = false ] ||
	echo "build.sh: this is a shallow clone; its build differs from the release (clone without --depth to compare)." >&2
[ -z "$(git status --porcelain)" ] ||
	echo "build.sh: the checkout has local changes; its build differs from the release." >&2

arch=${GOARCH:-$(go env GOARCH)}
CGO_ENABLED=0 GOOS=linux GOARCH=$arch GOFLAGS= go build -trimpath \
	-ldflags "-s -w -X github.com/klar-web-services/tripcoil/internal/buildinfo.Version=$version" \
	-o tripcoil ./cmd/tripcoil
echo "Built ./tripcoil $version for linux/$arch, SHA-256 $(sha256sum tripcoil | cut -d' ' -f1)"
