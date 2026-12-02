# Fortify OIDC credential broker

This Worker exchanges a GitHub Actions OIDC identity token for Fortify on Demand (FoD) credentials held in Cloudflare Secrets Store. The workflow receives the values only at job runtime; no FoD credential is stored in GitHub.

## Trust policy

The broker verifies GitHub's RS256 OIDC signature against GitHub's published JWKS and pins:

- Repository: `WebSandBox/oauth` (repository ID `1480207262`)
- Owner ID: `330646471`
- Ref: `refs/heads/main`
- Workflow: `.github/workflows/fortify.yml` on `refs/heads/main`
- Events: `push`, `schedule`, `workflow_dispatch`
- Audience: `https://websandbox-oauth-ci-broker.velclaw.workers.dev`

Pull-request events and non-main refs are excluded. Never broaden this policy without a security review.

## Secret storage

Cloudflare account store: `websandbox-oauth-ci` (ID `d138c33bcbeb4e048361a7df8d963da5`).

| Secret | Purpose |
|---|---|
| `FOD_TENANT` | FoD tenant code |
| `FOD_USER` | Dedicated FoD service-account username |
| `FOD_PAT` | FoD Personal Access Token; workflow maps this to `FOD_PASSWORD` |

All three secrets are bound to this Worker with the `workers` scope. The current values are explicit placeholders, not usable credentials. The broker fails closed with HTTP 503 until all three values are replaced.

FoD user + PAT authentication is supported by the Fortify GitHub Action. Use a dedicated least-privilege service account and a PAT with the required `api-tenant` scope. Do not combine this credential set with FoD API client credentials.

## Health and credential delivery

- `GET /health`: checks that all three bound secrets can be read and are not placeholders. Returns only configuration state and missing secret names; never returns values.
- `POST /v1/fortify-credentials`: requires a valid, allowlisted GitHub OIDC token. Returns the three values only to the trusted workflow.
- All responses use `Cache-Control: no-store`; credentials are not logged.
- The workflow masks all three values and exports them only to the current job as `FOD_TENANT`, `FOD_USER`, and `FOD_PASSWORD`.

## Provisioning

1. In the Fortify on Demand tenant, create a dedicated service account and issue a PAT for it. The tenant code and username must match that account. Keep the PAT out of chat, GitHub variables, workflow inputs, and source control.
2. In Cloudflare Dashboard, select the account that owns this Worker, then open **Secrets Store** → **websandbox-oauth-ci**.
3. Edit each existing secret (`FOD_TENANT`, `FOD_USER`, `FOD_PAT`) and replace its placeholder value. Keep the existing names and `workers` scope.
4. Check `https://websandbox-oauth-ci-broker.velclaw.workers.dev/health`. A healthy configuration returns HTTP 200 with `credentials: "configured"`; HTTP 503 means one or more values or bindings are missing.
5. Run the Fortify workflow on trusted `main` using `workflow_dispatch`. Do not enable PR/fork access.

## Rotation and revocation

**Routine rotation (zero-downtime sequence):**

1. Issue a replacement PAT for the same dedicated service account in FoD; do not revoke the current PAT yet.
2. In Cloudflare Dashboard → Secrets Store → `websandbox-oauth-ci`, edit `FOD_PAT` and replace its value. The secret value is write-only; Cloudflare does not reveal it after saving.
3. Verify `GET /health` returns HTTP 200, then run a trusted Fortify workflow and confirm the FoD authentication step succeeds.
4. Revoke the previous PAT in FoD after the new token is confirmed.

**Emergency revocation:**

1. Revoke the PAT in FoD immediately (this invalidates the credential at its issuer).
2. Remove or replace `FOD_PAT` in Cloudflare Secrets Store to prevent the broker from issuing the revoked value. The broker then returns HTTP 503 until a valid replacement is stored.
3. Verify `GET /health` reports `not_configured` or that the new credential set is configured.

Deleting the Cloudflare secret alone blocks broker delivery but does not revoke the token at Fortify. Actual PAT revocation must happen in FoD. Cloudflare Secrets Store value management is performed by an account administrator; the Worker intentionally has no permission to modify its own secret store.

## Deploy

Deploy this directory with Wrangler using an account token with Workers Scripts Write and Account Secrets Store Edit permissions. The Secrets Store bindings must retain the `workers` scope. Do not put the Cloudflare management token in this repository or in GitHub.

## Security notes

- Never enable `pull_request` credential delivery.
- Never return secret values from health/status endpoints.
- Never log request headers, OIDC tokens, or FoD credentials.
- FoD region URL (`FOD_URL`) must match the tenant's data center; it is non-secret configuration.
