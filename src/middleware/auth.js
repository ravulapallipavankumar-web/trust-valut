import crypto from 'node:crypto';
import { generateSessionToken, hashSessionToken } from '../lib/crypto.js';

export const SESSION_COOKIE_NAME = 'tv_session';
const SESSION_TTL_MS = 1000 * 60 * 60 * 24 * 7; // 7 days

export async function createSession(db, userId) {
  const token = generateSessionToken();
  const tokenHash = hashSessionToken(token);
  const now = new Date();
  const expiresAt = new Date(now.getTime() + SESSION_TTL_MS).toISOString();
  const id = crypto.randomUUID();

  await db.query(
    `INSERT INTO sessions (id, token_hash, user_id, expires_at, created_at)
     VALUES ($1, $2, $3, $4, $5)`,
    [id, tokenHash, userId, expiresAt, now.toISOString()]
  );

  return { sessionId: id, token, expiresAt };
}

export function setSessionCookie(res, token, expiresAt) {
  const isProd = process.env.NODE_ENV === 'production';
  res.cookie(SESSION_COOKIE_NAME, token, {
    httpOnly: true,
    sameSite: 'lax',
    secure: isProd,
    path: '/',
    expires: new Date(expiresAt),
  });
}

export function clearSessionCookie(res) {
  const isProd = process.env.NODE_ENV === 'production';
  res.clearCookie(SESSION_COOKIE_NAME, {
    httpOnly: true,
    sameSite: 'lax',
    secure: isProd,
    path: '/',
  });
}

export function requireAuth(db) {
  return async (req, res, next) => {
    try {
      const token = req.cookies?.[SESSION_COOKIE_NAME];
      if (!token || typeof token !== 'string') {
        return res.status(401).json({ error: 'Authentication required' });
      }

      const tokenHash = hashSessionToken(token);
      const row = await db.queryOne(
        `SELECT s.id AS session_id, s.expires_at, s.revoked_at,
                u.id AS user_id, u.email, u.name, u.role
         FROM sessions s
         JOIN users u ON u.id = s.user_id
         WHERE s.token_hash = $1`,
        [tokenHash]
      );

      if (!row || row.revoked_at !== null) {
        return res.status(401).json({ error: 'Invalid or revoked session' });
      }

      if (new Date(row.expires_at).getTime() <= Date.now()) {
        return res.status(401).json({ error: 'Session expired' });
      }

      req.user = {
        id: row.user_id,
        email: row.email,
        name: row.name,
        role: row.role,
      };
      req.sessionId = row.session_id;
      return next();
    } catch (err) {
      return next(err);
    }
  };
}
