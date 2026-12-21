# Versioning and Release Policy

AuthPortal follows [Semantic Versioning 2.0.0](https://semver.org/). Git tags use
the conventional `v` prefix; the version itself does not.

## Compatibility surface

Version decisions account for documented HTTP, Admin, OAuth/OIDC, and health
APIs; environment variables and persisted configuration; RBAC permission names
and behavior; backup/import formats; supported database migrations; and
documented container/deployment interfaces.

- **Major** (`X.0.0`): an incompatible change to the compatibility surface.
- **Minor** (`X.Y.0`): backward-compatible functionality or deprecation.
- **Patch** (`X.Y.Z`): backward-compatible bug or security fixes only.

Supported prereleases are `X.Y.Z-alpha.N`, `X.Y.Z-beta.N`, and `X.Y.Z-rc.N`.
Build metadata is not used for release tags.

## Branches

- `main` is protected and represents the current stable line.
- `next` is the temporary protected integration branch for the next major
  release. Its container channel is `edge`.
- Short-lived `feat/*`, `fix/*`, `chore/*`, and `release/*` branches merge by
  pull request.
- Ordinary branches never publish stable packages or GitHub Releases.

Maintenance fixes target the current stable line and are merged forward into
`next` while the next major is in development.

## Release readiness

1. Check the release version, upgrade guide and changelog. Prepare
   `docs/release-X.Y.Z.md` with a matching `# AuthPortal vX.Y.Z` heading.
   Run `node scripts/render-release-notes.mjs vX.Y.Z` with the intended tag
   and inspect the output. Relative links resolve against that tag. The
   release workflow prepends the reviewed body to GitHub's generated notes.
2. Confirm PR checks and test the previous release against disposable data.
   Check session continuity and revocation, MFA, roles, and rollback. Keep
   the session secret and data key unchanged during the upgrade.
3. Before tagging, build local linux/amd64 and linux/arm64 candidates with
   the release APP_VERSION. Scan both using the workflow's pinned tools.
   Verify the Syft CycloneDX inventory, Grype high-severity gate, Trivy
   results, Docker Scout summary extraction and evidence checksums.
4. Stop on a failed gate. Review package revisions and vendor evidence.
   Rebuild and rerun the unmodified gate before tagging. A clean PR check
   does not exercise publication, attestation or the release-only scans.
5. After publication, verify both registries, image digests, release text,
   asset checksums and attestations. Retain the prior version for rollback.

### v2.0.8 rehearsal

The local rehearsal on 2026-12-21 used application source from 84da207.
Grype 0.124.0 with the December 21 DB returned a blocking high match on
both platforms for [CVE-2026-40200](https://nvd.nist.gov/vuln/detail/CVE-2026-40200).
Its generic CPE match uses musl 1.2.6 and omits the APK revision.
[Alpine 3.24](https://secdb.alpinelinux.org/v3.24/main.json) lists fixes
for CVE-2026-6042 in r1 and CVE-2026-40200 in r2. The pinned runtime
reports ID=dhi and ships Docker's build of 1.2.6-r3. Treat Alpine results
as supporting evidence. Check the [Docker advisory feed](https://github.com/docker-hardened-images/advisories)
for the actual package. No exception or distribution override is configured.
The tagged workflow pushes candidate images before scanning and promotes
tags only after the scan steps succeed.

## CI and publication

Run `node scripts/check-templates.mjs` from the repository root with Node 26
and Docker Compose before release. The checker uses /usr/bin/docker on Linux
and the default Docker Desktop installation on Windows and macOS. CI renders both image selections with
disposable credentials and checks variable mappings, provider versions and
the README image tag against `VERSION`. Preserve existing operator secrets
when merging template changes.

Keep the stock PostgreSQL pin in the base Compose file aligned with the
optional build in postgres/Dockerfile. Keep historical test fixtures pinned.
The release workflow publishes only the application. Review both PostgreSQL
scan reports and lifecycle tests before a Compose update.

- Pull requests and pushes to `main` or `next` run CI without publishing a
  stable package.
- Pushes to `next` publish only `edge` and `sha-<commit>` container tags.
- Only a validated Git tag whose value exactly matches `VERSION` can publish a
  GitHub Release or versioned container tags.
- Stable tags publish `vX.Y.Z`, `vX.Y`, `vX`, and `latest`.
- Prerelease tags publish only their exact `vX.Y.Z-<stage>.N` tag.
- Candidate images are scanned by immutable digest before stable tags are
  promoted.

Release containers are published to both:

- `docker.io/modomofn/auth-portal`
- `ghcr.io/modom-ofn/auth-portal`

GitHub Releases include the SBOM, vulnerability reports, and checksums. Released
GHCR images receive provenance and SBOM attestations.

## Release sequence

Merging a maintenance PR into `main` runs CI but does not automatically choose
or increment a version. Version changes come from the reviewed files in the PR.
A merge does not create a Git tag or GitHub Release, publish container images,
or update `latest`.
The edge workflow runs only for `next`, so a `main` merge does not publish edge
images either. A release-drafter configuration file alone does not execute a
release workflow or change the application version.

The dev maintenance PR combines backward-compatible dependency/security maintenance with
**v2.0.8 patch release preparation**. It sets `VERSION`, the local-build fallback,
and provider client-version defaults to 2.0.8. Merging it completes release
preparation; tagging the reviewed merge commit is still a separate step.
Docker builds can override the display version through `APP_VERSION` without
creating a release (for example, temporary UAT images).

1. Update `VERSION`, release notes, upgrade guidance, and any fallback display
   version in a short-lived `release/X.Y.Z` branch or the maintenance PR being
   prepared for release. Audit README title/upgrade
   links, SECURITY support policy, provider metadata/defaults, Compose/env
   examples, admin help, and issue-template version examples. Preserve historical
   changelog entries, feature-introduction labels, and test fixture versions.
2. Merge the release pull request after all required checks pass.
3. Create the protected release tag on the exact merge commit.
4. The tag-only release workflow builds immutable candidates, scans their
   digest, promotes approved tags, uploads evidence, and publishes the GitHub
   Release.
5. Published tags and release assets are never moved or replaced. Corrections
   require a new version.

For a stable v2.0.8 release, successful publication would create the GitHub
Release `AuthPortal v2.0.8` with reviewed and generated notes, SBOM, scan reports, and
checksums. Both Docker Hub and GHCR would receive `v2.0.8`, `v2.0`, `v2`, and
`latest`; the existing exact `v2.0.7` tag and release remain intact. Publication
is conditional on the workflow gates succeeding. A failed run can leave
candidate images or partially completed publication; inspect the run before
recovery rather than assuming that all registries/releases changed together.

If a release run fails after its tag is created, fix the workflow through a
pull request and manually run the Release workflow from `main` with the existing
tag as its `tag` input. The recovery path checks out only `refs/tags/<tag>`,
revalidates SemVer and `VERSION`, and verifies that the tagged commit is
reachable from `main`. Secret scanning uses the validated tag commit and its
parent as explicit bounds, so tag-triggered and manual recovery runs enforce
the same check. Do not move or recreate the tag.
Recovery rebuilds the existing tagged source; rerunning an old tag cannot
include maintenance changes merged after that tag. Do not use recovery to
replace an already published release with newer source or build contents.
