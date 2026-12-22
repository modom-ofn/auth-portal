# Upgrade AuthPortal v2.0.7 to v2.0.8

**Choose A for an existing installation.** Only the application needs to
change. There is no AuthPortal schema migration, new required variable,
PostgreSQL upgrade or key rotation for this patch. Wait for the v2.0.8
application image to be published before using these commands.

| Goal | Procedure | Database impact |
| --- | --- | --- |
| Upgrade only AuthPortal, including with external PostgreSQL | A | None |
| Adopt the updated stock Compose stack | B | Recreates PostgreSQL on official 15.20 |
| Use the optional local PostgreSQL build | B then C | Recreates PostgreSQL with restricted permissions and a private network |

## Before you start

Record the prior app image digest, Compose files, project name, volume name
and environment. Preserve DATA_KEY, SESSION_SECRET, signing material and
database credentials. Back up the database, roles and configuration to
protected storage and verify a restore separately. An AuthPortal settings
backup alone does not contain the full database.

Examples use Bash and the repository service names. Run in the existing
project directory. Keep your original project name, environment file and
any site-specific overrides. Adjust the file name below if yours differs.
Do not change the project name or remove the data volume. A different
project can silently create a new empty database.

```bash
base=auth-portal-full-stack-dev_docker-compose.yml
stack() { docker compose -f "$base" "$@"; }
stack ps
```

## A. Application only

Keep your current Compose file and database running. Set
`AUTH_PORTAL_IMAGE=modomofn/auth-portal:v2.0.8` in the existing environment
if the template uses that variable. Otherwise change only the application
image reference. Confirm the exact tag before recreating the service.

```bash
stack config --images
stack pull auth-portal
stack up -d --no-deps --no-build --pull never auth-portal
stack ps
```

For Portainer, change only the application image or its stack variable.
Recreate only that service where supported. Avoid stack-wide image updates
or builds if the database must remain untouched. For standalone binaries,
build the release source with Go 1.27.5 or later and retain the same
configuration and database URL.

Check the application before proceeding. **You can stop here.** Running
the new app does not patch an existing database image.

## B. Standard Compose upgrade

Schedule database downtime. This path assumes the original official
Debian PostgreSQL 15 layout and named pgdata volume. For custom databases,
other major versions or Alpine, use A and follow your database vendor's
migration procedure separately.

Use the [updated base template](../auth-portal-full-stack-dev_docker-compose.yml)
in the same project. Merge custom settings, volume mappings and overrides
before deploying. Keep the published application tag from A. Review any
previously unused PORTAL_* variables, SESSION_TTL and SESSION_SAMESITE,
which Compose now passes through. Saved App Settings take precedence.
Compare the volume and image names against your inventory.

```bash
stack config -q
stack config --volumes
stack config --images
stack pull postgres auth-portal
stack stop auth-portal
stack up -d --no-build --pull never --wait
```

The default pulls stock PostgreSQL 15.20 and retains authnet. It requires
no database Dockerfile, UID override or new database credentials. It also
retains upstream package findings. Review the [scan comparison](postgresql-security.md)
before deciding whether to enable C.

## C. Optional PostgreSQL hardening

Use Docker Compose 2.24.4+ with the [override](../compose.postgres-hardened.yml)
and [postgres directory](../postgres/) beside the base file. A pasted
stack alone cannot build the derivative. The override removes the stock
image reference and requires a local build. Check the live cluster first.

```bash
stack exec postgres sh -c 'cat "$PGDATA/PG_VERSION"; stat -c "%u:%g" "$PGDATA"'
```

Proceed only for a compatible Debian PostgreSQL 15 cluster with ownership
999:999. If ownership differs, keep B and investigate separately. Do not
recursively change ownership on a running database. Confirm backup and
monitoring clients can reach the new internal network. PostgreSQL leaves
authnet. Existing credentials and host authentication rules remain intact.

```bash
hardened() { docker compose -f "$base" -f compose.postgres-hardened.yml "$@"; }
hardened config -q
hardened build postgres
stack stop auth-portal
hardened up -d --no-build --pull never --wait
hardened exec postgres id
```

Use both files in that order for subsequent operations. Rebuild postgres
when the base pin changes. For a fresh stack, configure the environment
and pull the app first, then run the hardened commands without the stop step.

## Verify and roll back

Check service health, /healthz, provider login, MFA, admin access, existing
users, saved settings and downstream OAuth clients. Check database backups
and monitoring. If data appears missing, stop writes and confirm that the
original volume is attached before taking recovery actions.

- **Undo C** with the same project and volume. Run `stack pull postgres`,
  then `hardened stop auth-portal` and `stack up -d --no-build --pull never --wait`.
  This restores stock 15.20 and its upstream findings.
- **Undo A** by restoring the previous application reference and settings
  and repeating the app-only commands. This restores the older Go findings.
- **Undo B** by restoring the previous stack configuration and a verified
  pre-upgrade backup to a separate volume if reverting the database version.
  Never run two PostgreSQL instances on the same data directory. Account for
  writes since the backup before switching traffic.
