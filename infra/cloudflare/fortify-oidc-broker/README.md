# Fortify OIDC credential broker

This Worker exchanges a GitHub Actions OIDC identity token for Fortify on Demand credentials held in Cloudflare Secrets Store.

## Trust policy

The broker accepts only tokens signed by GitHub's OIDC issuer and verifies the signature against GitHub's published JWKS. It pins all of the following claims:

- Repository: `WebSandBox/oauth` (repository ID `1480207262`)
- Repository owner ID: `330646471`
- Ref: `refs/heads/main`
- Workflow: `.github/workflows/fortify.yml` on `refs/heads/main`
- Subject: `repo:WebSandBox/oauth:ref:refs/heads/main`
- Event: `push`, `schedule`, or `workflow_dispatch`
- Audience: `https://websandbox-oauth-ci-broker.velclaw.workers.dev`

Pull-request events are deliberately excluded. Forks and non-main branches cannot retrieve Fortify credentials.

## Cloudflare secrets

The account-level store is `websandbox-oauth-ci`. It contains three explicitly marked placeholders until an administrator replaces them with real Fortify on Demand values:

- `FOD_TENANT`
- `FOD_USER`
- `FOD_PAT`

The Worker returns HTTP 503 while any placeholder remains. It never returns secret values from `/health`, logs, or error messages.

## Deploy

Deploy from this directory with Wrangler using an account token that has Workers Scripts Write and Account Secrets Store Edit permissions. The binding scopes must include `workers`.

## Operational notes

- Endpoint: `POST /v1/fortify-credentials`
- Health: `GET /health`
- Responses containing credentials use `Cache-Control: no-store`.
- The workflow masks returned values and writes them only to the current job's environment.
- Do not enable pull-request access or broaden the claim allowlist without a security review.
