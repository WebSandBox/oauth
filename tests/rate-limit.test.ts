import test from "node:test";
import assert from "node:assert/strict";
import { consumeRateLimit, rateLimitPolicyFor } from "../server/rate-limit.js";

test("sensitive authentication routes have explicit distributed limits", () => {
  assert.deepEqual(rateLimitPolicyFor("POST", "/api/v1/auth/login"), { max: 10, windowSeconds: 900 });
  assert.deepEqual(rateLimitPolicyFor("POST", "/api/v1/auth/register"), { max: 5, windowSeconds: 900 });
  assert.equal(rateLimitPolicyFor("GET", "/api/v1/me"), null);
});

test("PostgreSQL limiter permits requests up to the threshold and blocks the next", async () => {
  let hits = 0;
  const db = { async query(_sql: string, values: unknown[]) {
    assert.equal(typeof values[0], "string");
    assert.equal(values[1], 4);
    assert.equal(values[2], 60);
    hits += 1;
    return { rows: [{ hits }] };
  }};
  assert.equal(await consumeRateLimit(db as never, "test-bucket", 4, 60), true);
  assert.equal(await consumeRateLimit(db as never, "test-bucket", 4, 60), true);
  assert.equal(await consumeRateLimit(db as never, "test-bucket", 4, 60), true);
  assert.equal(await consumeRateLimit(db as never, "test-bucket", 4, 60), true);
  assert.equal(await consumeRateLimit(db as never, "test-bucket", 4, 60), false);
});
