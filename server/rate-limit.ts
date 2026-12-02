import type { Pool } from "pg";
import { hashToken } from "./security.js";

export type RateLimitPolicy = { max: number; windowSeconds: number };

const policies: Record<string, RateLimitPolicy> = {
  "POST /api/v1/auth/register": { max: 5, windowSeconds: 900 },
  "POST /api/v1/auth/verify-email": { max: 10, windowSeconds: 900 },
  "POST /api/v1/auth/resend-verification": { max: 3, windowSeconds: 900 },
  "POST /api/v1/auth/request-password-reset": { max: 3, windowSeconds: 900 },
  "POST /api/v1/auth/reset-password": { max: 5, windowSeconds: 900 },
  "POST /api/v1/auth/login": { max: 10, windowSeconds: 900 },
  "POST /api/v1/auth/logout": { max: 30, windowSeconds: 60 },
  "GET /api/v1/auth/csrf": { max: 30, windowSeconds: 60 }
};

export function rateLimitPolicyFor(method: string, route: string | undefined): RateLimitPolicy | null {
  if (!route) return null;
  return policies[`${method.toUpperCase()} ${route}`] ?? null;
}

type Queryable = Pick<Pool, "query">;

export async function consumeRateLimit(db: Queryable, bucket: string, max: number, windowSeconds: number): Promise<boolean> {
  const bucketHash = hashToken(bucket);
  const result = await db.query<{ hits: number }>(
    `INSERT INTO auth_rate_limits (bucket_key, window_started_at, hits)
     VALUES ($1, now(), 1)
     ON CONFLICT (bucket_key) DO UPDATE SET
       window_started_at = CASE
         WHEN auth_rate_limits.window_started_at <= now() - make_interval(secs => $3)
         THEN now() ELSE auth_rate_limits.window_started_at END,
       hits = CASE
         WHEN auth_rate_limits.window_started_at <= now() - make_interval(secs => $3)
         THEN 1 ELSE auth_rate_limits.hits + 1 END
     RETURNING hits`,
    [bucketHash, max, windowSeconds]
  );
  return Number(result.rows[0]?.hits ?? max + 1) <= max;
}
