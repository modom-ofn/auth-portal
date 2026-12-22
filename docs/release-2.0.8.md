# AuthPortal v2.0.8

This patch updates the Go runtime and dependencies. Existing v2.0.7
installations can upgrade the application alone. Keep your current
database, credentials and keys. See the [upgrade and rollback guide](upgrade-2.0.8.md)
before changing your deployment. PostgreSQL hardening remains optional.

## Security fixes

The baseline govulncheck scan identified five Go 1.26.11 standard library
findings in called code. The Go 1.27.5 build clears all five. Reachability
alone does not establish exploitability in a particular deployment.

| Advisory | CVE | Area |
| --- | --- | --- |
| [GO-2026-7052](https://pkg.go.dev/vuln/GO-2026-7052) | CVE-2026-97047 | Reverse proxy trailer processing |
| [GO-2026-7051](https://pkg.go.dev/vuln/GO-2026-7051) | CVE-2026-97044 | IDNA processing |
| [GO-2026-7049](https://pkg.go.dev/vuln/GO-2026-7049) | CVE-2026-97053 | HTTPS proxy connection pooling |
| [GO-2026-7039](https://pkg.go.dev/vuln/GO-2026-7039) | CVE-2026-97049 | Multipart memory retention |
| [GO-2026-7037](https://pkg.go.dev/vuln/GO-2026-7037) | CVE-2026-97048 | Media type parsing allocations |

## Dependency changes

| Component | Previous | Candidate |
| --- | --- | --- |
| Minimum Go for source builds | 1.26.0 | 1.27.5 |
| JWT v5 | 5.3.1 | 5.4.0 |
| x/crypto | 0.59.0 | 0.62.0 |
| Hardened builder and runtime Alpine | 3.23 | 3.24 |
| Development PostgreSQL | 15.19 | 15.20 |
| CI Node LTS | 24 | 26 |
| setup-go / setup-node | 7.0.0 / 7.1.0 | 7.1.0 / 7.2.0 |
| govulncheck / TruffleHog | 1.9.0 / 3.99.9 | 1.11.0 / 3.100.2 |
| Syft / Grype / Trivy | 1.57.1 / 0.121.3 / 0.76.2 | 1.58.0 / 0.124.0 / 0.77.0 |
| action-gh-release | 3.0.4 | 3.1.0 |

No further declared Go module upgrades appeared in the proxy check.
HashiCorp go-uuid and testify occur through LDAP dependency tests.
sqlstruct is unused by this module. No extra overrides were added for these.

## Verification and open risk

The v2.0.7 upgrade rehearsal used disposable PostgreSQL data. A session
issued by the previous code remained valid with unchanged keys and was
rejected after revocation. The encrypted MFA enrollment, TOTP challenge
requirement and allowed and denied permissions survived the upgrade.
Live provider logins and operator databases were outside the rehearsal.

Docker Scout reported no vulnerabilities in local AMD64 and ARM64 app
builds. Trivy found no fixable high or critical matches in the Go binary.
Grype's upstream matches for CVE-2026-40200 and CVE-2026-6042 omit
the APK revision. Both patches are present in the reviewed musl 1.2.6-r3
builds. The [package evidence](grype-musl.md) explains the two scoped
OpenVEX decisions. Both raw and reviewed findings remain in the release
report. Other high and critical findings still block promotion.

**PostgreSQL hardening is optional.** Existing deployments can keep their
database. The standard template pulls official 15.20 (8 critical and 41 high
Scout matches). The optional override builds a restricted image without
gosu (2 critical and 4 high). See [scanner differences and remaining
risks](postgresql-security.md). Updating the application alone leaves the
database image unchanged.

## Upgrade and rollback

Follow the [v2.0.7 upgrade guide](upgrade-2.0.8.md) for app-only,
standard Compose and optional hardened paths, including rollback.

Compose now forwards all eight portal branding defaults and the session lifetime and SameSite settings. Merge the environment template into existing settings without replacing credentials. New installations must fill in the required values. See the [deployment commands](../README.md#quick-start) for local builds and published application images.

Back up PostgreSQL and encrypted configuration, and retain the current
image digest and keys. Deploy `modomofn/auth-portal:v2.0.8`
with existing settings. No schema or permission changes are introduced.
Check /healthz, provider login, MFA and admin access before routing traffic.
For rollback, restore the prior app digest and settings. This reintroduces
the previous Go findings. Keep database changes separate from app rollback.
