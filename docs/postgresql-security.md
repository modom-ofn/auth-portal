# PostgreSQL security and upgrades

## Before deploying

The development Compose file and README build a local PostgreSQL 15 image
from [postgres/Dockerfile](../postgres/Dockerfile). Keep this directory with
the Compose file. No separate database image is published. Standalone
AuthPortal deployments using an external database do not change.

1. Back up the database with pg_dump in custom format, save role definitions
   and configuration securely, and verify a restore to a disposable cluster.
   Keep the previous Compose file, image digest and existing keys.
2. Confirm PostgreSQL 15, Debian/glibc and an existing data directory owned
   by UID 999 with group 999. Check the current container before stopping it
   with `docker compose exec postgres sh -c 'cat "$PGDATA/PG_VERSION"; stat -c "%u:%g" "$PGDATA"'`.
   For custom mounts, incompatible owners, Alpine or a different major,
   keep the previous deployment until a separate migration is tested.
   The new container cannot repair ownership at startup.
3. Keep the same Compose project name, environment file and pgdata volume.
   From the checkout, use `docker compose up -d --build` with the same
   `-f` and `--env-file` options as before. Check the database and application
   health, login, permissions, configuration and OAuth clients. Never use
   `down -v` on a real installation.
4. For rollback stop both services, restore the previous Compose definition
   and image with the same volume, then check data and health. Never start
   two servers against one data directory. Restore the verified backup to
   a fresh volume if data recovery is required. Rollback restores gosu.

## Controls and limitations

The runtime retains the official Debian file tree, entrypoint, PGDATA,
locale and SIGINT shutdown. Running as 999:999 removes the need for the
root-only gosu transition. A clean final stage excludes the helper even
from lower layers. Recheck these assumptions when changing the base pin.

Compose drops capabilities and prevents privilege escalation. Only the
application shares the internal database network. No database port is
published. Check backup and monitoring access before switching networks.
Fresh clusters request SCRAM host passwords. Existing pg_hba.conf and
credentials are unchanged. The development example still uses the bootstrap
database superuser for migrations and the application. For production use
a separate, restricted database owner after testing migrations, protected
credentials and verified TLS for remote connections. The example's
sslmode=disable is for the isolated local network. Avoid diagnostic SQL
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
on PRs and weekly on the default branch, uploads full Trivy JSON, summarizes
high and critical matches and fails for any with a fixed version.

Run `bash scripts/test-postgres.sh auth-portal:db-test` from the root after
building the app with `docker build -t auth-portal:db-test auth-portal`.
Use Docker Compose with !reset support and a clean shell without deployment
secrets. The test creates a random project, removes host port mappings,
checks stock-to-derivative startup, SCRAM credentials, persisted fixtures,
logical backup/restore, rollback and fresh startup, then removes its own
containers and volume. It does not exercise live providers or user sessions.
