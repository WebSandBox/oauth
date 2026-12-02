const ISSUER = "https://token.actions.githubusercontent.com";
const AUDIENCE = "https://websandbox-oauth-ci-broker.velclaw.workers.dev";
const REPOSITORY = "WebSandBox/oauth";
const REPOSITORY_ID = "1480207262";
const OWNER_ID = "330646471";
const REF = "refs/heads/main";
const WORKFLOW_REF = "WebSandBox/oauth/.github/workflows/fortify.yml@refs/heads/main";
const PLACEHOLDER = "__CONFIGURE_REAL_FORTIFY_VALUE__";

let jwksCache;
let jwksCachedAt = 0;

class TrustPolicyError extends Error {}

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store, private",
      "pragma": "no-cache",
      "x-content-type-options": "nosniff",
      "referrer-policy": "no-referrer"
    }
  });
}

function decodePart(part) {
  const normalized = part.replace(/-/g, "+").replace(/_/g, "/");
  return JSON.parse(atob(normalized + "=".repeat((4 - normalized.length % 4) % 4)));
}

async function getJwks() {
  if (jwksCache && Date.now() - jwksCachedAt < 10 * 60 * 1000) return jwksCache;
  const response = await fetch(ISSUER + "/.well-known/jwks", {
    headers: { accept: "application/json" }
  });
  if (!response.ok) throw new Error("jwks_unavailable");
  const data = await response.json();
  if (!Array.isArray(data.keys)) throw new Error("jwks_invalid");
  jwksCache = data.keys;
  jwksCachedAt = Date.now();
  return jwksCache;
}

async function verifyGitHubToken(token) {
  if (typeof token !== "string" || token.length > 12000) throw new Error("token_invalid");
  const parts = token.split(".");
  if (parts.length !== 3) throw new Error("token_invalid");

  const header = decodePart(parts[0]);
  const claims = decodePart(parts[1]);
  if (header.alg !== "RS256" || typeof header.kid !== "string") throw new Error("algorithm_rejected");

  let keys = await getJwks();
  let jwk = keys.find((key) => key.kid === header.kid && key.kty === "RSA");
  if (!jwk) {
    jwksCache = undefined;
    keys = await getJwks();
    jwk = keys.find((key) => key.kid === header.kid && key.kty === "RSA");
  }
  if (!jwk) throw new Error("signing_key_unknown");

  const publicKey = await crypto.subtle.importKey(
    "jwk",
    jwk,
    { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
    false,
    ["verify"]
  );
  const encodedSignature = parts[2].replace(/-/g, "+").replace(/_/g, "/");
  const signature = Uint8Array.from(
    atob(encodedSignature + "=".repeat((4 - encodedSignature.length % 4) % 4)),
    (character) => character.charCodeAt(0)
  );
  const signedContent = new TextEncoder().encode(parts[0] + "." + parts[1]);
  const valid = await crypto.subtle.verify("RSASSA-PKCS1-v1_5", publicKey, signature, signedContent);
  if (!valid) throw new Error("signature_invalid");

  const now = Math.floor(Date.now() / 1000);
  if (claims.iss !== ISSUER) throw new Error("issuer_rejected");
  const audiences = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
  if (!audiences.includes(AUDIENCE)) throw new Error("audience_rejected");
  if (!Number.isFinite(claims.exp) || claims.exp <= now) throw new Error("token_expired");
  if (claims.nbf !== undefined && claims.nbf > now + 60) throw new Error("token_not_yet_valid");
  if (claims.iat !== undefined && claims.iat > now + 60) throw new Error("token_issued_in_future");
  if (claims.repository !== REPOSITORY || String(claims.repository_id) !== REPOSITORY_ID) {
    throw new TrustPolicyError("repository_rejected");
  }
  if (String(claims.repository_owner_id) !== OWNER_ID) throw new TrustPolicyError("owner_rejected");
  if (claims.ref !== REF || claims.workflow_ref !== WORKFLOW_REF) {
    throw new TrustPolicyError("workflow_ref_rejected");
  }
  if (!["push", "schedule", "workflow_dispatch"].includes(claims.event_name)) {
    throw new TrustPolicyError("event_rejected");
  }
  if (claims.actor_id === undefined || claims.run_id === undefined) throw new TrustPolicyError("run_claims_missing");
  return claims;
}

async function readCredentials(env) {
  const [tenant, user, pat] = await Promise.all([
    env.FOD_TENANT.get(),
    env.FOD_USER.get(),
    env.FOD_PAT.get()
  ]);
  const missing = [];
  if (!tenant || tenant === PLACEHOLDER) missing.push("FOD_TENANT");
  if (!user || user === PLACEHOLDER) missing.push("FOD_USER");
  if (!pat || pat === PLACEHOLDER) missing.push("FOD_PAT");
  return { tenant, user, pat, missing };
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (request.method === "GET" && url.pathname === "/health") {
      try {
        const { missing } = await readCredentials(env);
        const configured = missing.length === 0;
        return json({
          ok: configured,
          service: "websandbox-oauth-ci-broker",
          auth: "github-oidc",
          secrets_store: "available",
          credentials: configured ? "configured" : "not_configured",
          missing
        }, configured ? 200 : 503);
      } catch {
        return json({
          ok: false,
          service: "websandbox-oauth-ci-broker",
          auth: "github-oidc",
          secrets_store: "unavailable",
          credentials: "unknown"
        }, 503);
      }
    }

    if (url.pathname !== "/v1/fortify-credentials") return json({ error: "not_found" }, 404);
    if (request.method !== "POST") return json({ error: "method_not_allowed" }, 405);
    if (!request.headers.get("content-type")?.toLowerCase().startsWith("application/json")) {
      return json({ error: "content_type_required" }, 415);
    }

    const authorization = request.headers.get("authorization") || "";
    const match = authorization.match(/^Bearer ([A-Za-z0-9._-]+)$/);
    if (!match) return json({ error: "unauthorized" }, 401);

    try {
      await verifyGitHubToken(match[1]);
    } catch (error) {
      if (error instanceof TrustPolicyError) {
        return json({ error: "untrusted_workflow" }, 403);
      }
      return json({ error: "unauthorized" }, 401);
    }

    try {
      const { tenant, user, pat, missing } = await readCredentials(env);
      if (missing.length) return json({ error: "fortify_credentials_not_configured", missing }, 503);
      return json({ FOD_TENANT: tenant, FOD_USER: user, FOD_PAT: pat });
    } catch {
      return json({ error: "credential_binding_unavailable" }, 503);
    }
  }
};
