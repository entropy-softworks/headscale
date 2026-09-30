#!/usr/bin/env bash
# Build the multi-arch (linux/amd64, linux/arm64) headscale release image.
#
# Usage:
#   scripts/build-release-image.sh                 # build an OCI archive locally
#   scripts/build-release-image.sh --push REPO [--insecure]
#                                                  # push REPO:<version> (index),
#                                                  # REPO:<version>-<arch> and
#                                                  # REPO:latest with crane
#                                                  # (--insecure for plain HTTP)
#
# <version> follows the estate convention <YYYY.MM.DD>.<shortsha>. Pushing
# needs `crane auth login` for the registry first. The index and both images
# are OCI (zot rejects Docker v2 schema 2 manifests), without provenance, so
# the index is a plain list of the two images.
set -euo pipefail

cd "$(git rev-parse --show-toplevel)"

if [[ -n "$(git status --porcelain)" ]]; then
	echo "refusing to build from a dirty tree: the binary would be stamped modified" >&2
	exit 1
fi

sha="$(git rev-parse --short=8 HEAD)"
version="$(date -u +%Y.%m.%d).${sha}"
dist="$(mktemp -d)"
trap 'rm -rf "$dist"' EXIT

export GOTOOLCHAIN=auto CGO_ENABLED=0

for arch in amd64 arm64; do
	echo "building headscale for linux/${arch}"
	mkdir -p "${dist}/linux-${arch}"
	GOOS=linux GOARCH="${arch}" go build -trimpath -o "${dist}/linux-${arch}/headscale" ./cmd/headscale
done

go version -m "${dist}/linux-amd64/headscale" | grep -E '^\s+(mod|build\s+vcs)'

out="${dist}/image.oci.tar"
docker buildx build --platform linux/amd64,linux/arm64 --provenance=false \
	-f Dockerfile.release --output "type=oci,dest=${out}" "${dist}"

if [[ "${1:-}" != "--push" ]]; then
	cp "${out}" "headscale-${version}.oci.tar"
	echo "wrote headscale-${version}.oci.tar (version ${version})"
	exit 0
fi

repo="${2:?usage: --push REPO [--insecure]}"
craneflags=()
if [[ "${3:-}" == "--insecure" ]]; then
	craneflags+=(--insecure)
fi

layout="${dist}/layout"
mkdir -p "${layout}"
tar -xf "${out}" -C "${layout}"

# The OCI archive's index.json is a one-entry wrapper around the multi-arch
# index. `crane push --index` pushes the wrapper (and everything under it), so
# point the version tag at the inner index -- the one whose manifests carry a
# platform -- then tag each architecture by digest.
crane push "${craneflags[@]}" --index "${layout}" "${repo}:${version}"
inner="$(python3 -c "import json,sys; m=json.load(open(sys.argv[1]))['manifests']; print(m[0]['digest'] if len(m)==1 and m[0]['mediaType'].endswith('image.index.v1+json') else '')" "${layout}/index.json")"
if [[ -n "${inner}" ]]; then
	crane tag "${craneflags[@]}" "${repo}@${inner}" "${version}"
fi

for arch in amd64 arm64; do
	digest="$(crane manifest "${craneflags[@]}" "${repo}:${version}" |
		python3 -c "import json,sys; print(next(m['digest'] for m in json.load(sys.stdin)['manifests'] if m['platform']['architecture']=='${arch}'))")"
	crane tag "${craneflags[@]}" "${repo}@${digest}" "${version}-${arch}"
done

crane tag "${craneflags[@]}" "${repo}:${version}" latest
echo "pushed ${repo}:${version}, ${repo}:${version}-{amd64,arm64} and ${repo}:latest"
