# Grype review for Docker Hardened musl 1.2.6-r3

Reviewed 2026-12-22 for AuthPortal v2.0.8, linux/amd64 and linux/arm64.
The [OpenVEX document](dhi-musl.vex.json) is an AuthPortal assessment.
Docker did not issue this document. No runtime files or distribution
identifiers were changed to resolve the findings.

## Evidence

Grype 0.124.0 with database v6.1.11 built December 22 reported two
NVD CPE matches for upstream musl 1.2.6, without its APK revision.
The raw report retains the high CVE-2026-40200 and medium CVE-2026-6042.
The [APK matcher](https://github.com/anchore/grype/blob/v0.124.0/grype/matcher/apk/matcher.go)
falls back to CPE data when its package feed does not settle the match.

1. Docker Scout obtained the attached inventories for both manifests of
   the [pinned runtime](../auth-portal/Dockerfile). Both identify Docker
   Hardened Images as the supplier of pkg:apk/dhi/musl@1.2.6-r3.
   The Docker advisory records for
   [40200](https://github.com/docker-hardened-images/advisories/blob/b75ad721d890beaca96eb6fb70fe9e88ed4691b2/dhi/osv/2026/DHI-6upr-3dya-uwmn-fx3x.json)
   and [6042](https://github.com/docker-hardened-images/advisories/blob/b75ad721d890beaca96eb6fb70fe9e88ed4691b2/dhi/osv/2026/DHI-r56m-ue2u-s764-xlu7.json)
   cover Alpine 3.23. Their absence for 3.24 alone does not prove a fix.
2. [Docker's 3.24 recipe](https://github.com/docker-hardened-images/catalog/blob/78bd449eeb47f00c3cf2ca2b2146761ea40d63f2/package/apk/main/musl/alpine-3.24/1.yaml)
   pins [this Alpine APKBUILD](https://github.com/alpinelinux/aports/blob/8f79d39391b46d6dbf1800fb68b8212a21d5ee2e/main/musl/APKBUILD).
   It includes and checksums both patches. The [Alpine 3.24 feed](https://secdb.alpinelinux.org/v3.24/main.json)
   lists 1.2.6-r1 for 6042 and 1.2.6-r2 for 40200.
3. The executable .text sections of the installed loaders matched the
   corresponding [Alpine 3.24 main](https://dl-cdn.alpinelinux.org/alpine/v3.24/main/)
   musl-1.2.6-r3.apk files byte for byte. The complete files differ.
   The release verifier pins the full Docker file SHA-256 and APK checksum
   separately for each architecture.

| Architecture | ELF .text SHA-256 shared by the two builds |
| --- | --- |
| x86_64 | d74685cadd7d3dbb0326e132e230f011d1b78dc81beb694cee1130f97d549ec0 |
| aarch64 | 810314994cb79af6e34b6537f61de4ecc32a83ac4d5d1f2e044e0b7e19336afc |

## Release behavior and revalidation

The [scan script](../scripts/scan-release-image.sh) inventories each
image without running it. For a published release index, Buildx reads the
pinned index and the script requires exactly one Linux manifest per requested
architecture. It pulls each manifest by its own digest and checks the local
image platform before extracting the loader or generating the SBOM.
Grype first reports unfiltered findings, then
runs with the scoped VEX and --fail-on high. The [verifier](../scripts/verify-grype.mjs)
requires the reviewed package URL, APK checksum and complete loader hash.
Only the two listed NVD APK CPE matches may be suppressed as fixed.
A vendor match, unknown suppression or changed package fails the check.

On any base update, rerun both scans. If the fixes no longer require VEX,
remove the obsolete assessment and its checks together. Otherwise repeat
the source and binary review before changing the pins. Extract
/lib/ld-musl-ARCH.so.1 from both the final image and matching Alpine APK,
use readelf -WS to locate .text, compare its bytes, and record the
SHA-256 of the complete installed file. Never substitute an Alpine distro
override for verification of a Docker-built package.

For a local rehearsal on a Linux AMD64 host with Docker, Node 26 and the
pinned Syft and Grype tools, run from the repository root:

```bash
node --test scripts/verify-grype.test.mjs
for arch in amd64 arm64; do
  docker buildx build --load --platform "linux/$arch" --build-arg APP_VERSION=2.0.8 \
    -t "auth-portal:review-$arch" auth-portal
  bash scripts/scan-release-image.sh "auth-portal:review-$arch" "$arch"
done
```

Use a disposable checkout for generated reports. In a negative control,
a test inventory with musl 1.2.6-r2 still failed Grype with exit status 2.
