const STATE_CHANGING_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);

/**
 * Verifies same-origin for browser state-changing requests (defense-in-depth alongside SameSite=Lax).
 * Non-browser CLI clients that omit Origin/Referer/Sec-Fetch-Site are permitted since they still require valid session cookies.
 */
export function enforceSameOrigin(req, res, next) {
  if (!STATE_CHANGING_METHODS.has(req.method)) {
    return next();
  }

  const fetchSite = req.get('sec-fetch-site');
  if (fetchSite && fetchSite.toLowerCase() === 'cross-site') {
    return res.status(403).json({ error: 'Cross-site state-changing request rejected' });
  }

  const host = req.get('host');
  if (!host) {
    return next();
  }

  const origin = req.get('origin');
  if (origin) {
    try {
      const parsed = new URL(origin);
      if (parsed.host !== host) {
        return res.status(403).json({ error: 'Cross-origin request rejected' });
      }
    } catch {
      return res.status(403).json({ error: 'Invalid Origin header' });
    }
    return next();
  }

  const referer = req.get('referer');
  if (referer) {
    try {
      const parsed = new URL(referer);
      if (parsed.host !== host) {
        return res.status(403).json({ error: 'Cross-origin Referer rejected' });
      }
    } catch {
      return res.status(403).json({ error: 'Invalid Referer header' });
    }
  }

  return next();
}
