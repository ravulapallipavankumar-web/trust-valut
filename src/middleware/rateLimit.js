/**
 * Lightweight sliding-window in-memory rate limiter for auth endpoints.
 */
export function createRateLimiter({
  windowMs = 15 * 60 * 1000,
  max = 25,
  keyFn = (req) => req.ip || 'unknown',
} = {}) {
  const hits = new Map();

  const cleanupTimer = setInterval(() => {
    const cutoff = Date.now() - windowMs;
    for (const [key, timestamps] of hits.entries()) {
      const fresh = timestamps.filter((t) => t > cutoff);
      if (fresh.length === 0) {
        hits.delete(key);
      } else {
        hits.set(key, fresh);
      }
    }
  }, Math.min(windowMs, 60 * 1000));
  cleanupTimer.unref?.();

  return (req, res, next) => {
    if (process.env.DISABLE_RATE_LIMIT === 'true') {
      return next();
    }

    const now = Date.now();
    const cutoff = now - windowMs;
    const key = String(keyFn(req));
    const existing = (hits.get(key) || []).filter((t) => t > cutoff);

    if (existing.length >= max) {
      const oldest = existing[0];
      const retryAfterSec = Math.max(1, Math.ceil((oldest + windowMs - now) / 1000));
      res.setHeader('Retry-After', String(retryAfterSec));
      return res.status(429).json({
        error: `Too many attempts. Please wait ${retryAfterSec}s before trying again.`,
      });
    }

    existing.push(now);
    hits.set(key, existing);
    return next();
  };
}
