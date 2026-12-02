# Identity Core architecture decision

Status: accepted for the unified-platform development branch.

## Canonical identity runtime

- PostgreSQL is the canonical identity datastore.
- Fastify is the canonical authentication and identity API runtime.
- Existing users, user_sessions, account-action-token and audit records remain authoritative.
- Session cookies remain opaque random bearer tokens; only SHA-256 token digests are stored.
- New schema changes are additive and must be reviewed before application to any shared database.

## Isolated Worker-native implementation

- The Cloudflare Worker-native + D1 implementation remains a separate Preview/lab runtime.
- It is not a replica, migration target, fallback writer, or source of user imports.
- Do not dual-write identity, share session cookies across the runtimes, or import D1 users into PostgreSQL.
- The Worker proxy may forward traffic to the Fastify service; it must not become a second identity authority.

## Security release gates before OAuth Federation

1. Production frontend and application origins must be exact HTTPS origins.
2. CSRF protection must validate signed double-submit tokens using constant-time comparisons.
3. Sensitive-route throttling must use PostgreSQL-backed atomic counters shared across Fastify instances.
4. Session tests must cover issuance, cookie attributes, authenticated lookup, logout revocation, and invalid/revoked sessions.
5. Health readiness must verify PostgreSQL connectivity.
6. Typecheck, unit tests, PostgreSQL integration tests, and production build must pass.

## OAuth sequencing

OAuth Federation (OCodeJS as a client to external identity providers) begins only after the security gates above pass. OAuth 2.0 Authorization Server / OpenID Connect Provider work is a later phase and requires a separate protocol and threat-model review. No OAuth tables or provider endpoints are introduced in this phase.
