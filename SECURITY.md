# Security Policy

I take security seriously and want AuthPortal operators to feel confident running the latest release. This page explains which versions receive fixes and how to notify me when you spot a weakness.

## Supported Versions

Security fixes are provided for actively maintained release lines. Anything outside the windows below no longer receives updates—even for critical issues.

| Version line | Status | Notes |
| ------------ | ------ | ----- |
| `v2.0.8` | ✅ Supported release target | Security maintenance release; image availability requires successful tagged publication. |
| `v2.0.7` | Supported | Previous stable patch. |
| `v2.0.6` | ✅ Supported | Previous patch release covered during the upgrade overlap window. |
| `v2.0.5` | ✅ Supported | Earlier patch release covered during the upgrade overlap window. |
| `main` branch | ✅ Supported | Stable integration branch; validated commits are eligible for the next tagged release. |
| `next` branch | ✅ Supported | Pre-release integration branch published through the `edge` container channel. |
| `< v2.0.5` | ❌ End-of-life | Please upgrade to a supported release. |

This source tree prepares v2.0.8, including Go 1.27.5 and refreshed hardened
images. The release workflow must finish successfully before operators can pull
the v2.0.8 image or receive it through `latest`. These changes do not retrofit
fixes into the existing v2.0.7 image. Image scan results are dated evidence; the
[database security guide](docs/postgresql-security.md) records remaining findings.
Weekly and PR scans report upstream PostgreSQL findings. The optional hardened build blocks fixable critical/high Trivy matches. See the [upgrade guide](docs/upgrade-2.0.8.md).

When a new minor series ships, the previous series remains supported for at least 90 days. I will post deprecation notices in the release notes and CHANGELOG when a branch approaches end-of-life.

## Reporting a Vulnerability

I would prefer that you disclose vulnerabilities responsibly through **GitHub Issues** so I can track them openly while protecting sensitive details.

1. Open a new issue at https://github.com/modom-ofn/auth-portal/issues/new/choose and pick the *Security report* template (or the closest option available).  
2. Include:
   - The exact AuthPortal version (`VERSION` file or Docker tag) and deployment mode.  
   - Steps to reproduce or proof-of-concept payloads. Mask or redact secrets before posting.  
   - Impact assessment (what could an attacker achieve, what preconditions are required).  
   - Any suggested mitigations or workarounds you discovered.
3. Tag the issue with `security` if possible; if not, I will add it after triage.

### What to Expect

- **Acknowledgement:** I review new security issues as soon as possible.  
- **Triage:** If I need clarification, I will comment in the issue; please monitor notifications until the item is resolved.  
- **Resolution:** Confirmed vulnerabilities are patched on `main` and merged
  forward to `next` when applicable, then rolled into the next tagged release.
  I aim to publish fixes for high-severity bugs within 14 days.
- **Advisories:** For issues that warrant an advisory or CVE, I will coordinate disclosure and provide upgrade guidance in the release notes and README.

If you believe the issue should remain private until a fix is available, mention that in the issue body. We can coordinate embargoed communication on a case-by-case basis.

Thank you for helping keep AuthPortal secure for everyone! Your reports make the project stronger.

## Additional Security Note

AuthPortal layers AES-GCM token sealing, HTTP-only JWT sessions, RBAC authorization controls, CSP/HSTS headers, MFA gating, per-IP rate limiting, CSRF origin checks, and encrypted config/backups to protect its authentication flows, but it is still “use at your own risk,” so you should treat these controls as best-effort hardening rather than formal assurance.

## Security scans and code analysis

Automated security checks run on this project:

- Syft SBOM + Grype: SBOM generated from the built image; Grype scans that SBOM.
- TruffleHog: secret scanning in main/next CI and tagged release workflows.
- git-secrets: local pre-commit and commit-message guardrail to catch credentials before they land in git history.
- govulncheck: reachable Go vulnerability checks in pull-request and main/next CI.
- GitHub CodeQL: repository-configured analysis of Go, JavaScript/TypeScript,
  and GitHub Actions; verified on the maintenance pull request.
- Trivy: container and dependency scans to catch OS and library CVEs in our images.
- Docker Scout: image-level vulnerability analysis during tagged releases, including base image and library findings.
- SonarQube Cloud: continuous code quality and security hotspot detection across the codebase.

If you spot an issue or have questions about these scans, please open an issue or reach out.

### Security Measures

- **Encrypted credentials:** media tokens are AES-256-GCM sealed before storage, OAuth client secrets are bcrypt-hashed, and config backups reuse the same DATA_KEY, reducing impact from DB or backup leaks.
- **Session hardening:** signed HTTP-only JWT cookies honor SESSION_COOKIE_DOMAIN, enforce SameSite defaults, optionally force Secure, and clear pending MFA cookies whenever sessions rotate.
- **Authorization hardening:** admin/API access is enforced with database-backed RBAC permissions, seeded system roles (`admin`, `viewer`, `user`), and custom permission support for downstream-app entitlements.
- **Rate limits plus MFA:** shared per-IP limiters guard login/start-forward flows, separate limiters protect Plex polling/MFA endpoints, and enforced MFA can hold users at a pending cookie until codes succeed.
- **CSRF-lite controls:** every state-changing route (start-web, forward, MFA APIs, logout) passes through an Origin/Referer validator that builds an allowlist from APP_BASE_URL and proxy headers.
- **Security headers:** all responses carry X-Frame-Options, X-Content-Type-Options, Referrer-Policy, a restrictive CSP, and conditional Strict-Transport-Security (or forceable via FORCE_HSTS).
- **Config governance:** provider/security/MFA/App Settings/LDAP Sync config lives in Postgres with optimistic versioning, in-browser history, scheduled backups, and download/restore flows for recovery.
- **Admin audit visibility:** the Logs tab aggregates persisted admin audit history across supported modules and exposes a buffered live log stream only to authenticated admins.
- **LDAP sync safety rails:** built-in LDAP Sync supports connection testing before save/run, optional LDAP group-to-role mapping, logs per-user failures, tracks scheduled/manual runs, and only deletes stale entries that were previously marked as AuthPortal-managed under the configured Base DN.
- **Token privacy for OIDC:** access/refresh tokens are stored as deterministic SHA-256 digests, limiting exposure if databases or logs leak.
- **OAuth governance:** OAuth client changes now produce persistent server-side audit history with operator-supplied change reasons, and custom OAuth scopes are validated against the RBAC permission catalog before they can be assigned or granted.
- **Operational logging caution:** because the admin Logs tab can surface recent application log lines in-browser, operators should avoid writing secrets to logs and should keep `admin.access` assignments tightly scoped.
- **Runtime hygiene:** containers are built with Docker Hardened Images for both build and runtime (`dhi.io/golang:1.27.5-alpine3.24-dev` -> `dhi.io/alpine-base:3.24-alpine3.24`), keep only CA certs/tzdata in the final layer, and run as non-root UID 65532 to shrink the attack surface.
