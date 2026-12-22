#!/usr/bin/env bash
# Scan an already loaded local image or a published manifest by digest.
set -Eeuo pipefail
image=${1:?provide the candidate image}
arch=${2:?provide amd64 or arm64}
trap 'echo "linux/$arch scan failed at line $LINENO: $BASH_COMMAND" >&2' ERR
case "$arch" in
  amd64) lib=x86_64; sbom=auth-portal-sbom.cdx.json ;;
  arm64) lib=aarch64; sbom=auth-portal-arm64-sbom.cdx.json ;;
  *) exit 2 ;;
esac

tmp=$(mktemp -d)
cleanup() {
  if [[ -n "${container:-}" ]]; then docker rm "$container" >/dev/null; fi
  rm -f "$tmp/libc" "$tmp/result.json"
  rmdir "$tmp"
}
trap cleanup EXIT
if [[ "$image" == *@sha256:* ]]; then
  # Some Docker stores bind an index digest to the first platform pulled.
  digest=$(docker buildx imagetools inspect --raw "$image" |
    node scripts/select-platform-digest.mjs "$arch")
  image="${image%@*}@$digest"
  echo "Scanning linux/$arch manifest $image"
  docker pull --platform "linux/$arch" "$image"
fi
# Read the final image without starting it. Pin Syft to the same local
# image ID so the library and inventory come from the same platform.
container=$(docker create --pull never --platform "linux/$arch" "$image")
id=$(docker container inspect --format '{{.Image}}' "$container")
actual=$(docker image inspect --format '{{.Os}}/{{.Architecture}}' "$id")
if [[ "$actual" != "linux/$arch" ]]; then
  echo "Expected linux/$arch, got $actual for $id ($image)" >&2
  exit 1
fi
docker cp "$container:/lib/ld-musl-$lib.so.1" "$tmp/libc"
syft "docker:$id" -o cyclonedx-json > "$sbom"

echo "=== linux/$arch before VEX ===" | tee -a grype-report.txt
grype "sbom:$sbom" -o table | tee -a grype-report.txt
echo "=== linux/$arch with reviewed fixes ===" | tee -a grype-report.txt
grype "sbom:$sbom" --vex docs/dhi-musl.vex.json --show-suppressed \
    -o "json=$tmp/result.json" -o table --fail-on high | tee -a grype-report.txt
node scripts/verify-grype.mjs "$arch" "$sbom" "$tmp/libc" "$tmp/result.json"
