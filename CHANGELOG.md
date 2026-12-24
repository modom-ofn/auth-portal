# AuthPortal Changelog

## Unreleased

### v2.0.9 candidate

- Render authenticator QR codes locally, retain manual entry, and explain how to retry a failed MFA challenge.

- Address [#193](https://github.com/modom-ofn/auth-portal/issues/193) by consuming each authenticator time step once per enrollment. See the [migration and rollback guide](docs/upgrade-2.0.9.md).

## v2.0.8 - 2026-12-22

- Rehearse the Grype release gate for both architectures in CI. Retain raw results and verify [two backported musl fixes](docs/grype-musl.md) against the installed package and binary.

- Validate versioned release notes and include them with GitHub-generated changes. Align the release TruffleHog binary with its pinned action.

- Compose now forwards all eight portal branding defaults and the session lifetime and SameSite settings. Merge the environment template into existing settings without replacing credentials. New installations must fill in the required values. See the [deployment commands](README.md#quick-start) for local builds and published application images.
- Resolve five Go standard library advisories by building with Go 1.27.5.
- Upgrade JWT to 5.4.0 and x/crypto to 0.62.0. Refresh the hardened Alpine 3.24 images, CI actions and release scanners.
- Keep stock PostgreSQL 15.20 as the Compose default. Offer non-root PostgreSQL without gosu and internal networking through an optional override. See the [upgrade paths](docs/upgrade-2.0.8.md). See the [release notes](docs/release-2.0.8.md) for remaining image findings, verification and rollback.

## v2.0.7 - 2026-11-13

- Prepared the 2.0.7 release identity across application/provider defaults,
  deployment examples, issue templates, support policy, and upgrade guidance.
- Documented the separate merge/tag/publication steps and aligned security-scan
  descriptions with the workflows and verified repository CodeQL checks.

- Updated Go to 1.26.11, LDAP to 3.4.15, and x/crypto to 0.59.0;
  refreshed digest-pinned hardened builder/runtime images.
- Added reachable Go vulnerability scanning to PR/default-branch CI, corrected
  Dependabot's Go module path, and added Dockerfile update coverage.
- Refreshed immutable CI action pins and release scanners with verified
  download checksums; corrected root Makefile module and Docker build paths.

- Fixed Docker Scout authentication in the release workflow and added a
  guarded manual-dispatch path for publishing an existing immutable release
  tag after a recoverable workflow failure.
- Made release secret scans deterministic across tag pushes and manual recovery
  runs by scanning the validated release commit range with a pinned TruffleHog
  version instead of falling back to a full-history scan.

## v2.0.6 - 2026-10-07

- Split CI, edge publication, and releases into separate least-privilege
  workflows. Ordinary `main` and `v*` branch pushes no longer publish stable
  images or GitHub Releases; only validated SemVer tags matching `VERSION` can
  promote scan-approved images.
- Added GitHub Container Registry publishing alongside Docker Hub, release SBOM
  and vulnerability evidence, provenance/SBOM attestations, and an explicit
  Semantic Versioning and release policy.

### Added
- Added App Settings controls for a custom portal background URL and display mode (`span`, `fit`, `centered`, `original`, `stretch`, or `tile`). A custom background URL overrides only `portalBackgroundColor`; other portal styling colors continue to apply.

### Fixed
- Added accessible names to configuration import, change-reason, and MFA verification fields.
- Resolved static-analysis maintainability findings in routing, login flow, admin smoke tests, consent styling, and MFA autocomplete markup.
- Updated the declared Go toolchain, CI setup, and Docker builder image to Go
  1.26.8, closing the reachable standard-library vulnerabilities present in Go
  1.26.5.
- Updated current direct Go dependencies, including `go-ldap` v3.4.14,
  `jwt/v5` v5.3.1, `lib/pq` v1.12.3, `x/crypto` v0.57.0, and `x/time`
  v0.16.0. Reachability analysis reports no application-callable CVEs, and the
  rebuilt AuthPortal image reports no critical, high, medium, or low findings.
- Pinned the development Compose database image to the tested PostgreSQL 15.19
  multi-platform digest to avoid silently drifting to a different patch image.
- Aligned the compiled fallback version, provider client metadata, environment
  examples, admin help, and issue templates with the v2.0.6 release identity.
- Updated pinned GitHub Actions build dependencies, including Checkout, Cache, Buildx, TruffleHog, and the GitHub release action.
- Enforced HTTPS for Syft and Grype download redirects in the build workflow.
- Prevented the authorized portal page from showing transient vertical overflow when moving the mouse by letting the portal layout reserve footer space and keeping the animated grain layer out of scrollable layout.

## v2.0.5 - 2026-04-08

### Highlights
- Switched the builder stage to `dhi.io/golang:1.26.2-alpine3.23-dev` and the final runtime to `dhi.io/alpine-base:3.23-alpine3.23`, removing the explicit `openssl` install from shipped layers to clear the `CVE-2026-2673` scan finding.
- Added RBAC to AuthPortal with database-backed roles, permissions, role-permission mappings, and user-role bindings; seeded system roles are `admin`, `viewer`, and `user`.
- Added an `Access Control` admin tab for role CRUD, permission CRUD, and manual user-role binding management, including support for custom downstream-app permissions.
- Added permission middleware and route enforcement so admin/API access is checked through explicit permissions instead of a broad legacy admin flag.
- Added permission-aware App Settings service buttons so portal app links can be shown to all users or gated by a selected custom permission.
- Extended OAuth client management to use the RBAC permission catalog as selectable scopes, enabling downstream apps to request custom entitlements such as app-specific `*.read` permissions.
- Added persistent server-side OAuth audit history and explicit admin-supplied change reasons for create, update, delete, and secret rotation actions.
- Merged LDAP sync into AuthPortal as a built-in admin module, removing the need for the old standalone `ldap-sync` workflow in the recommended deployment path.
- Added a dedicated `LDAP Sync` admin tab with persisted config, manual `Run Sync`, connection testing, and audit-history integration.
- Added built-in LDAP scheduling with hourly/daily/weekly cadence, next-run calculation, scheduled/manual run history, and per-run summary reporting in the UI.
- Added optional LDAP group-to-role mapping and group synchronization so LDAP directory groups can grant or revoke RBAC roles during sync.
- Added structured LDAP connection-test diagnostics for connect, bind, Base DN existence, and Base DN creatability, including inline status badges and clearer helper text.
- Added LDAP Sync config import/export support from the tab so operators can move settings between environments without hand-editing JSON.
- Added optional stale-entry cleanup that only deletes LDAP entries previously marked as AuthPortal-managed under the configured Base DN.
- Improved LDAP observability: per-user add/update/failure logging, stale-delete failure logging, and final run summary lines now appear in application logs.
- Added a dedicated `Logs` admin tab that replaces the older fragmented Recent Changes experience with a single consolidated audit table.
- Added tab and user filters plus date sorting so operators can quickly isolate admin activity in the Logs view.
- Added a live admin log stream viewer with explicit start, pause, manual refresh, and configurable auto-refresh behavior; the stream stays off by default until an admin starts it.
- Added `/api/admin/logs/history` and `/api/admin/logs/stream` endpoints to back the new Logs UI.
- Expanded persistent server-side audit coverage so Access Control and Backups actions now appear in consolidated admin history alongside config, OAuth, and LDAP-related entries.
- Refined the admin shell with a dedicated sidebar navigation, collapsible layout toggle, theme picker (`light` / `dark` / `system`), and header user menu so the larger admin surface remains easier to navigate.
- Hardened RBAC migrations for legacy or partially migrated databases, including `user_roles` compatibility upgrades, missing-column repair, unique/index repair, and sequence recovery during startup.
- Simplified docs and example compose files by removing the bundled `openldap` / `phpldapadmin` stack; LDAP is now documented as an optional external integration chosen by the operator.
- Updated Backups documentation to reflect correct disk location at `./app/backups/`.

### Upgrade Notes
- Bump image tags/config references to `v2.0.5` and rebuild so you pick up RBAC, built-in LDAP Sync, and OAuth audit improvements.
- Review the new `Access Control` tab after upgrade; existing legacy admin users are migrated into the seeded `admin` role automatically.
- If you expose downstream apps through the portal or OAuth, define custom permissions/roles first so app links and client scopes can be permission-gated cleanly.
- If you previously used the standalone `ldap-sync` repo or container, migrate those settings into `Admin -> LDAP Sync` and retire the external workflow.
- If you plan to use LDAP group sync, verify the group search base DN, group name/member attributes, and group-to-role mappings before enabling scheduled runs.
- If you enable stale-entry deletion, wait until at least one successful built-in sync has touched the entries you want AuthPortal to own before turning deletion on.
- Point `LDAP_HOST` and related LDAP variables at your existing directory service; the sample compose no longer ships a bundled LDAP implementation.
- No manual database migration is required beyond normal startup migrations.

### Pre-release Scan Summary
- Docker Scout: `0` HIGH/CRITICAL findings.
- Additional CI scan outputs were not archived in this working tree at release-note update time; attach the final Trivy/Grype artifacts to the release record if they are generated during the cut.

## v2.0.4 - 2026-03-11

### Highlights
- Refactored the admin UX into modular tab controllers so tab state/actions are isolated; fixes regressions where editing one tab could break others.
- Standardized Recent Changes into a shared module and aligned behavior/layout across config tabs and Backups, including reason capture for backup schedule updates.
- Replaced ad-hoc config JSON editing with structured form-driven editing in Admin for key sections, while preserving import/export JSON compatibility.
- Reworked OAuth client management UI from table rows to card-based presentation with detail modal workflows; retained edit, rotate-secret, and delete actions.
- Unified button interaction tokens/styles across admin and portal surfaces, with consistent action coloring and improved modal close-button interactions.
- Removed legacy help `?` popups and moved guidance into per-field hover help/tooltips for Providers, Security, MFA, and App Settings.
- Expanded Authorized User service buttons: add/remove/edit entries, per-button color selection, and removed legacy single-link behavior from both config and portal rendering.
- Simplified portal styling model to secure color-only controls (background + modal), removed custom image upload/mode paths, and cleaned related dead UI/API/backend code.
- Improved Plex web-login resilience under rate limiting (429 poll responses) to reduce false `Auth failed` outcomes during provider callback flow.
- Hardened container runtime base image from standard Alpine to `dhi.io/alpine-base:3.23-alpine3.23-dev`, and updated compose/dev defaults to build and run the hardened image path.
- Mitigated BusyBox CVE coverage gaps by enforcing `busybox>=1.37.0-r27` in both Docker build and runtime stages.
- Reduced backend cognitive complexity in high-traffic auth/router handlers (routing assembly, MFA verification/challenge, OIDC token grant, and provider forward flows) by extracting focused helper functions without behavior changes.
- Improved SonarQube maintainability posture by centralizing repeated auth literals (post-login redirects/messages, OIDC error codes/messages, MFA error payloads) and removing unnecessary temporary variables in conditional paths.

### Upgrade Notes
- Bump image tags/config references to `v2.0.4` and rebuild so you pick up the modular admin UX + hardened runtime image changes.
- Rebuild images after upgrading to ensure the BusyBox minimum (`>=1.37.0-r27`) is present in both builder and runtime layers.
- If you maintained portal background image settings in prior versions, note that `v2.0.4` enforces color-only portal styling; use `portalBackgroundColor` and `portalModalColor`.
- For local full-stack compose usage, the dev compose file now builds AuthPortal locally by default (`AUTH_PORTAL_IMAGE` can override the output tag).
- No manual database migration steps are required beyond normal startup migrations.

### Pre-release Scan Summary
- Image scanned: local hardened build (`auth-portal:hardened-test`), plus Go 1.26.1 validation image (`auth-portal:go1261-test`).
- Docker Scout: `0` HIGH/CRITICAL findings.
- Trivy: `0` HIGH/CRITICAL findings; after Go 1.26.1 bump, `0` findings across all severities.
- Grype: `0` findings (HIGH/CRITICAL and all-severity pass).
- Artifacts generated locally during validation: `scout-auth-portal.sarif`, `trivy-auth-portal*.json`, `grype-auth-portal*.json`.

## v2.0.3

### Highlights
- Introduced the admin console with JSON-backed Providers/Security/MFA configuration, optimistic locking, change history, and inline editing at `/admin`.
- Added OAuth client management UI plus `/api/admin/oauth/*` endpoints (list/create/update/delete/rotate) to control authorization-server registrations.
- Shipped a first-party OAuth 2.1 / OpenID Connect authorization server featuring discovery, PKCE, consent tracking, RS256-signed ID tokens (with nonce), and refresh-token rotation gated on `offline_access`.
- Normalized time handling by introducing `APP_TIMEZONE`/`TZ`; backup schedules, last/next run timestamps, and the admin UI now display in your configured zone instead of UTC-only.
- Hardened popup completion flows by removing inline scripts and finishing the `window.opener` handoff inside `login.js`, keeping the stricter `script-src 'self'` CSP while preserving the Plex/Emby/Jellyfin sign-in UX.
- CI/CD now runs an Aqua Trivy scan immediately after multi-arch image builds to block CRITICAL/HIGH vulnerabilities before publishing Docker tags or GitHub releases.
- Fixed OIDC continuation so unauthenticated `/oidc/authorize` requests are resumed after login and MFA instead of dropping users at `/home`.
- Corrected OIDC redirect error behavior to return standards-compliant callback redirects for valid absolute `redirect_uri` values.

### Upgrade Notes
- Define at least one bootstrap administrator with `ADMIN_BOOTSTRAP_USERS` (`username:email` pairs). Additional admins can be granted through the console later.
- Provide signing material via `OIDC_SIGNING_KEY_PATH` (preferred) or `OIDC_SIGNING_KEY`; set `OIDC_ISSUER` when the public issuer differs from `APP_BASE_URL`.
- Database migrations automatically add `config_store` entries and extend `oauth_auth_codes` with a `nonce` column-no manual steps required.
- The OAuth token endpoint now issues refresh tokens only when `offline_access` is requested; update downstream clients if they previously assumed implicit refresh support.
- Set `APP_TIMEZONE` (plus matching `TZ` in Docker) to keep scheduled backups and admin timestamps consistent with your locality; the compose/README samples now include these vars.
- Rebuild or pull the v2.0.3 image so you pick up the CSP-safe popup flow—older binaries with inline scripts will be blocked by modern browsers when `script-src 'self'` is enforced.
- For OIDC clients, ensure each `redirect_uri` exactly matches one of the registered client redirect URIs (including path/prefix and trailing slash).
- Optional: set `TRUSTED_REDIRECT_HOSTS` to an explicit allow-list if you want to restrict absolute OIDC callback hosts beyond per-client registration.

## v2.0.2

### Highlights
- Introduced TOTP-based multi-factor authentication with enrollment, verification, and challenge flows, plus recovery codes for break-glass access.
- Hardened session handling: pending-MFA cookies, configurable `SESSION_COOKIE_DOMAIN`, stricter SameSite/Secure defaults, and consistent JWT rotation once MFA succeeds.
- Added same-origin CSRF checks to sensitive POST routes and unified client IP detection for logging and security features.
- Implemented shared per-IP rate limiting middleware covering login, MFA, and logout endpoints.
- Updated UI assets and templates to expose MFA enrollment/challenge experiences in the portal.
- Upgraded build stack: Go 1.25.5 base image with patched OpenSSL 3.3.5 and BusyBox fixes.

### Upgrade Notes
- Rebuild images to pull `modomofn/auth-portal:v2.0.2` (Go 1.25.5 base with patched OpenSSL 3.3.5 and BusyBox).
- Database migrations run automatically at startup to create `user_mfa` and `user_mfa_recovery_codes` tables and related columns.
- Set `SESSION_COOKIE_DOMAIN` to the host scope you serve AuthPortal from so cookies survive redirects behind proxies.
- New environment toggles control MFA behaviour: `MFA_ENABLE`, `MFA_ENFORCE`, and `MFA_ISSUER` (defaults provided).
- Rate limiting currently uses built-in defaults (login: burst 5, ~10 req/min; MFA: burst 3, ~5 req/min); adjust the middleware if you need different policies.


## v2.0.1

### Highlights
- Security: upgraded Go to 1.23.12 (addresses CE-2025-47906).
- New normalized `/whoami` endpoint with session metadata (issuedAt, expiry).
- Multi-provider identities table with safe backfill; reads prefer identities with legacy fallback.
- Provider layer refactor: return-value API with structured outcomes, dependency injection, and minimal health checks.
- Shared HTTP helpers with one retry on transient errors; unit tests for success/retry/decode paths.
- UI polish: consistent sign-in buttons; fixed Jellyfin icon sizing and label.
- LDAP: ldap-sync prefers identities; LDAP description now includes `provider=<name>` and `media_uuid=<uuid>`.

### Upgrade Notes
- Rebuild images to pull `golang:1.23.12-alpine3.21`.
- No manual DB migration required; schema/backfill for `identities` runs automatically at startup.
- Verify: sign in, call `/whoami` (authenticated=true), and confirm `identities` has rows.
