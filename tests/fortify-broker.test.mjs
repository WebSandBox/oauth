import test from "node:test";
import assert from "node:assert/strict";
import worker from "../infra/cloudflare/fortify-oidc-broker/src/index.js";

const placeholder = "__CONFIGURE_REAL_FORTIFY_VALUE__";
const bindings = (values = {}) => Object.fromEntries(
  ["FOD_TENANT", "FOD_USER", "FOD_PAT"].map((name) => [
    name,
    { get: async () => values[name] ?? placeholder }
  ])
);
const request = (path, init = {}) => new Request("https://broker.example" + path, init);

test("health reports missing credential names without disclosing values", async () => {
  const response = await worker.fetch(request("/health"), bindings());
  assert.equal(response.status, 503);
  const body = await response.json();
  assert.equal(body.ok, false);
  assert.equal(body.credentials, "not_configured");
  assert.deepEqual(body.missing.sort(), ["FOD_PAT", "FOD_TENANT", "FOD_USER"]);
  assert.equal(JSON.stringify(body).includes(placeholder), false);
});

test("health reports configured state without disclosing credential values", async () => {
  const values = { FOD_TENANT: "tenant-example", FOD_USER: "svc-fortify", FOD_PAT: "sensitive-test-token" };
  const response = await worker.fetch(request("/health"), bindings(values));
  assert.equal(response.status, 200);
  const body = await response.json();
  assert.equal(body.ok, true);
  assert.equal(body.credentials, "configured");
  assert.deepEqual(body.missing, []);
  for (const value of Object.values(values)) assert.equal(JSON.stringify(body).includes(value), false);
});

test("health fails closed when a Secrets Store binding cannot be read", async () => {
  const env = bindings();
  env.FOD_PAT.get = async () => { throw new Error("binding unavailable"); };
  const response = await worker.fetch(request("/health"), env);
  assert.equal(response.status, 503);
  assert.equal((await response.json()).secrets_store, "unavailable");
});

test("credential endpoint rejects missing and malformed OIDC tokens", async () => {
  const env = bindings({ FOD_TENANT: "tenant", FOD_USER: "service-user", FOD_PAT: "test-token" });
  const missing = await worker.fetch(request("/v1/fortify-credentials", {
    method: "POST", headers: { "content-type": "application/json" }, body: "{}"
  }), env);
  assert.equal(missing.status, 401);
  const malformed = await worker.fetch(request("/v1/fortify-credentials", {
    method: "POST", headers: { "content-type": "application/json", authorization: "Bearer not-a-jwt" }, body: "{}"
  }), env);
  assert.equal(malformed.status, 401);
});

test("credential endpoint requires JSON and rejects unsupported routes", async () => {
  const wrongContentType = await worker.fetch(request("/v1/fortify-credentials", {
    method: "POST", headers: { authorization: "Bearer x", "content-type": "text/plain" }, body: "x"
  }), bindings());
  assert.equal(wrongContentType.status, 415);
  assert.equal((await worker.fetch(request("/v1/unknown"), bindings())).status, 404);
});
