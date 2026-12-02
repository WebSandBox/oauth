import test from "node:test";
import assert from "node:assert/strict";
import { app } from "../server/app.js";
import { pool } from "../server/db.js";
import { issueAccountToken, consumeAccountToken } from "../server/account-tokens.js";

test("registration requires verification before a password session can be created", async () => {
  const email = `integration-${Date.now()}@example.com`;
  const csrfResponse = await app.inject({ method: "GET", url: "/api/v1/auth/csrf" });
  assert.equal(csrfResponse.statusCode, 200);
  const csrfToken = csrfResponse.json<{csrfToken:string}>().csrfToken;
  const setCookie = csrfResponse.headers["set-cookie"];
  const cookieHeader = (Array.isArray(setCookie) ? setCookie[0] : setCookie)?.split(";")[0];
  assert.ok(cookieHeader);

  try {
    const missingCsrf = await app.inject({
      method: "POST", url: "/api/v1/auth/register",
      payload: { email, password: "integration-password-123" }
    });
    assert.equal(missingCsrf.statusCode, 403);

    const tamperedCsrf = await app.inject({
      method: "POST", url: "/api/v1/auth/register",
      headers: { cookie: cookieHeader, "x-csrf-token": csrfToken + "x" },
      payload: { email, password: "integration-password-123" }
    });
    assert.equal(tamperedCsrf.statusCode, 403);

    const register = await app.inject({
      method: "POST", url: "/api/v1/auth/register",
      headers: { cookie: cookieHeader, "x-csrf-token": csrfToken },
      payload: { email, password: "integration-password-123" }
    });
    assert.equal(register.statusCode, 201);
    assert.equal(register.json().verification_required, true);

    const login = await app.inject({
      method: "POST", url: "/api/v1/auth/login",
      headers: { cookie: cookieHeader, "x-csrf-token": csrfToken },
      payload: { email, password: "integration-password-123" }
    });
    assert.equal(login.statusCode, 403);
    assert.equal(login.json().error, "email_not_verified");

    const me = await app.inject({ method: "GET", url: "/api/v1/me" });
    assert.equal(me.statusCode, 401);

    const user = await pool.query<{id:string}>("SELECT id FROM users WHERE email_normalized=$1", [email]);
    const resetToken = await issueAccountToken(user.rows[0]!.id, "password_reset");
    assert.equal(await consumeAccountToken(resetToken, "password_reset"), user.rows[0]!.id);
    assert.equal(await consumeAccountToken(resetToken, "password_reset"), null);

    await pool.query("UPDATE users SET email_verified_at=now() WHERE email_normalized=$1", [email]);
    const authenticatedLogin = await app.inject({
      method: "POST", url: "/api/v1/auth/login",
      headers: { cookie: cookieHeader, "x-csrf-token": csrfToken },
      payload: { email, password: "integration-password-123" }
    });
    assert.equal(authenticatedLogin.statusCode, 200);
    const sessionSetCookie = authenticatedLogin.headers["set-cookie"];
    const sessionCookie = (Array.isArray(sessionSetCookie) ? sessionSetCookie[0] : sessionSetCookie)?.split(";")[0];
    assert.ok(sessionCookie);
    const sessionCookieText = Array.isArray(sessionSetCookie) ? sessionSetCookie.join(";") : String(sessionSetCookie);
    assert.match(sessionCookieText, /HttpOnly/i);
    assert.match(sessionCookieText, /SameSite=Lax/i);

    const authenticatedMe = await app.inject({ method: "GET", url: "/api/v1/me", headers: { cookie: sessionCookie } });
    assert.equal(authenticatedMe.statusCode, 200);
    assert.equal(authenticatedMe.json().user.email, email);

    const logout = await app.inject({
      method: "POST", url: "/api/v1/auth/logout",
      headers: { cookie: `${cookieHeader}; ${sessionCookie}`, "x-csrf-token": csrfToken }
    });
    assert.equal(logout.statusCode, 200);
    const revokedMe = await app.inject({ method: "GET", url: "/api/v1/me", headers: { cookie: sessionCookie } });
    assert.equal(revokedMe.statusCode, 401);

    for (let attempt = 0; attempt < 10; attempt++) {
      const response = await app.inject({ method: "POST", url: "/api/v1/auth/verify-email", payload: { token: "not-a-real-token-value" } });
      assert.equal(response.statusCode, 403);
    }
    const throttled = await app.inject({ method: "POST", url: "/api/v1/auth/verify-email", payload: { token: "not-a-real-token-value" } });
    assert.equal(throttled.statusCode, 429);
    assert.equal(throttled.headers["retry-after"], "900");
  } finally {
    await pool.query("DELETE FROM users WHERE email_normalized=$1", [email]);
    await app.close();
    await pool.end();
  }
});
