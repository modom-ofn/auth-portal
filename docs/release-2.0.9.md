# AuthPortal v2.0.9

This maintenance release addresses [issue #193](https://github.com/modom-ofn/auth-portal/issues/193).
AuthPortal now records each accepted authenticator time step in PostgreSQL.
Only one request can use it, even across concurrent sign-ins or multiple
application instances. Enrollment also consumes its verification code.

If you just enrolled or signed in, wait for a fresh authenticator code
before signing in again. Recovery codes remain single-use.

Existing installations need an application update and an automatic, additive
schema change. Keep your database, enrollment secrets, recovery codes and
configuration. Review the [upgrade and rollback guide](upgrade-2.0.9.md)
before deploying, especially if you run multiple replicas.
