# PostgreSQL security and upgrades

## Before deploying

The standard stack pulls the official PostgreSQL 15.20 image on authnet.
The [optional override](../compose.postgres-hardened.yml) builds the
derivative from [postgres/Dockerfile](../postgres/Dockerfile). Only this
override requires the local database build and the UID/GID check.
See the [upgrade and rollback guide](upgrade-2.0.8.md) before switching.

## Optional controls and limitations

The runtime retains the official Debian file tree, entrypoint, PGDATA,
locale and SIGINT shutdown. Running as 999:999 removes the need for the
root-only gosu transition. A clean final stage excludes the helper even
from lower layers. Recheck these assumptions when changing the base pin.

The override drops capabilities and prevents privilege escalation. Only the
application shares the internal database network. No database port is
published. Check backup and monitoring access before switching networks.
Fresh clusters request SCRAM host passwords. Existing pg_hba.conf and
credentials are unchanged. The development example still uses the bootstrap
database superuser for migrations and the application. For production use
a separate, restricted database owner after testing migrations, protected
credentials and verified TLS for remote connections. The example's
sslmode=disable is for the local development network. Avoid diagnostic SQL
logging with sensitive data.

## Evidence on 2026-12-21

Docker Scout returned the same counts for linux/amd64 and linux/arm64.

| Image | Critical | High | Medium | Low |
| --- | ---: | ---: | ---: | ---: |
| Original 15.19 pin | 6 | 55 | 67 | 76 |
| Official 15.20 pin | 8 | 41 | 50 | 100 |
| 15.20 Alpine | 4 | 33 | 26 | 3 |
| Official 18 | 8 | 41 | 50 | 100 |
| Docker Hardened 15 | 0 | 16 | 26 | 12 |
| Local 15.20 derivative | 2 | 4 | 16 | 55 |

The [hardened alternative](https://hub.docker.com/hardened-images/catalog/dhi/postgres/guides)
uses UID 70 and /var/lib/postgresql/15/data. Alpine changes libc. A major
upgrade needs a data migration. None is a transparent volume replacement.

The [49 original package matches](postgresql-scout.csv) include 37 in
gosu 1.20 built with Go 1.24.6. Removing it resolves those 37. The other
12 represent six distinct Perl and Kerberos advisories, counted twice
in the upstream inventory. The local scan counts each once. No Perl or
Kerberos fix is claimed. Removing Perl via apt would remove PostgreSQL.
Review the [Debian tracker](https://security-tracker.debian.org/tracker/)
and rebuild when patched packages ship. Avoid untrusted extensions and
scripts, and restrict database clients. Network isolation does not fix CVEs.

On amd64 Trivy 0.77.0 reported 1 critical and 73 high package matches,
and Grype 0.124.0 reported 9 critical and 105 high. Both also flagged
libxml2 CVE-2026-6653. Neither listed a fixed version for a high or
critical match. Databases, severity and package grouping vary. Do not
sum the counts or infer exploitability from package presence.

## Reproduction and maintenance

Build with `docker build -t postgres-review postgres` and run
`docker scout cves local://postgres-review`, `trivy image postgres-review`
and `grype docker:postgres-review`. Review all severities. Dependabot
checks the base weekly. The PostgreSQL workflow scans both architectures
on PRs and weekly on the default branch, uploads Trivy JSON for both options and summarizes high and critical matches.
The standard image report is informational. The optional image gate fails
for any critical or high match with a fixed version.

Run `bash scripts/test-postgres.sh auth-portal:db-test` from the root after
building the app with `docker build -t auth-portal:db-test auth-portal`.
Use Docker Compose with !reset support and a clean shell without deployment
secrets. The test creates a random project, removes host port mappings,
checks an app-only upgrade on the original 15.19 container, stock 15.20,
optional hardening, SCRAM credentials, persisted fixtures,
logical backup/restore, rollback and fresh startup, then removes its own
containers and volume. It does not exercise live providers or user sessions.
