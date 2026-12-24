# Upgrade AuthPortal v2.0.8 to v2.0.9

Update the application only. No new environment settings, PostgreSQL version
change, key rotation or MFA re-enrollment is required. PostgreSQL hardening
remains optional. For earlier installations, review the
[v2.0.8 guide](upgrade-2.0.8.md) first.

## Authenticator enrollment

Older enrollment pages requested a QR image from a third party using the
setup URI, which includes the MFA secret. The new server generates the PNG
in memory. Existing enrollments continue working. If your policy requires
replacing previously shared secrets, rotate them after upgrading and save
the replacement recovery codes. Confirm account recovery access first.

Close old enrollment tabs, purge cached enrollment pages and scripts from
any reverse proxy, and reload before starting enrollment. Honor `no-store`
on MFA responses. Never save or log setup URIs, QR images or recovery codes.
Rolling back to v2.0.8 also restores the external QR behavior.

## Before deployment

1. Record the previous application digest. Back up PostgreSQL, roles,
   configuration and keys and check that you can restore them. A settings
   export alone does not contain the database.
2. Confirm the migration account can alter `user_mfa`. Startup adds a nullable
   BIGINT column named `last_used_counter` if missing. Existing enrollments
   start with no recorded counter. Previously used codes cannot be inferred
   from the last sign-in timestamp.
3. Schedule a short maintenance window. Drain all old app replicas before
   switching. Older versions do not enforce the counter. To avoid accepting
   codes used immediately before cutover, allow the previous validity window
   to expire before reopening sign-in (90 seconds with the default 30-second
   period and one step of drift on either side).

## Deploy and verify

After publication set `AUTH_PORTAL_IMAGE=modomofn/auth-portal:v2.0.9` in
your existing environment, or update the app image directly. Keep the
original Compose project, overrides, volumes and database running. Adjust
these commands for your installation.

```bash
base=auth-portal-full-stack-dev_docker-compose.yml
docker compose -f "$base" config --images
docker compose -f "$base" pull auth-portal
docker compose -f "$base" stop auth-portal
docker compose -f "$base" up -d --no-deps --no-build --pull never auth-portal
docker compose -f "$base" ps
```

For Portainer or external PostgreSQL, follow the same sequence using your
deployment tools. Start one app instance first and check startup logs,
`/healthz` and `/readyz` before scaling up. Test sign-in and admin access
with a dedicated test account. A second sign-in must wait for a fresh code.
If clocks differ, synchronize them before retrying. Verify recovery codes
with a test account only, as successful use consumes a code.

## Rollback

Drain the new instances and restore the prior app digest using the same
project and credentials. Leave the nullable column in place. Check readiness
and sign-in before restoring traffic. Rolling back removes replay protection.
Keep that interval short and review the cutover precautions when upgrading again.
