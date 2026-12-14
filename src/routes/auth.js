import crypto from 'node:crypto';
import express from 'express';
import { hashPassword, verifyPassword } from '../lib/crypto.js';
import {
  clearSessionCookie,
  createSession,
  requireAuth,
  setSessionCookie,
} from '../middleware/auth.js';
import { createRateLimiter } from '../middleware/rateLimit.js';
import { appendAuditEntryInTx, recordAudit } from '../services/auditService.js';

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
// Precomputed scrypt hash for constant-time rejection when email does not exist
const DUMMY_PASSWORD_HASH = await hashPassword('dummy-constant-time-pad-2026!');

export function createAuthRouter(db, options = {}) {
  const router = express.Router();

  const loginLimiter = createRateLimiter({
    windowMs: options.rateLimitWindowMs ?? 15 * 60 * 1000,
    max: options.loginRateLimitMax ?? 25,
    keyFn: (req) => `${req.ip}:${String(req.body?.email || '').trim().toLowerCase()}`,
  });

  const registerLimiter = createRateLimiter({
    windowMs: options.rateLimitWindowMs ?? 15 * 60 * 1000,
    max: options.registerRateLimitMax ?? 20,
    keyFn: (req) => req.ip,
  });

  router.post('/register', registerLimiter, async (req, res, next) => {
    try {
      const name = typeof req.body?.name === 'string' ? req.body.name.trim() : '';
      const email =
        typeof req.body?.email === 'string' ? req.body.email.trim().toLowerCase() : '';
      const password = typeof req.body?.password === 'string' ? req.body.password : '';

      if (!name || name.length < 2 || name.length > 100) {
        return res.status(400).json({ error: 'Name must be between 2 and 100 characters' });
      }
      if (!EMAIL_RE.test(email) || email.length > 254) {
        return res.status(400).json({ error: 'Valid email address is required' });
      }
      if (password.length < 8 || password.length > 128) {
        return res
          .status(400)
          .json({ error: 'Password must be between 8 and 128 characters' });
      }

      const existing = await db.queryOne('SELECT id FROM users WHERE email = $1', [email]);
      if (existing) {
        return res.status(409).json({ error: 'An account with this email already exists' });
      }

      const userId = crypto.randomUUID();
      const passwordHash = await hashPassword(password);
      const createdAt = new Date().toISOString();

      // Always force role='user' on public registration (ignore any client-supplied role)
      await db.transaction(
        async (tx) => {
          await tx.query(
            `INSERT INTO users (id, email, name, password_hash, role, created_at)
             VALUES ($1, $2, $3, $4, 'user', $5)`,
            [userId, email, name, passwordHash, createdAt]
          );
          await appendAuditEntryInTx(tx, {
            actorId: userId,
            actorEmail: email,
            action: 'register',
            metadata: { ip: req.ip },
            createdAt,
          });
        },
        { lockAudit: true }
      );

      const session = await createSession(db, userId);
      setSessionCookie(res, session.token, session.expiresAt);

      return res.status(201).json({
        user: { id: userId, email, name, role: 'user' },
      });
    } catch (err) {
      return next(err);
    }
  });

  router.post('/login', loginLimiter, async (req, res, next) => {
    try {
      const email =
        typeof req.body?.email === 'string' ? req.body.email.trim().toLowerCase() : '';
      const password = typeof req.body?.password === 'string' ? req.body.password : '';

      if (!email || !password) {
        return res.status(400).json({ error: 'Email and password are required' });
      }

      const user = await db.queryOne(
        'SELECT id, email, name, password_hash, role FROM users WHERE email = $1',
        [email]
      );

      const valid = user
        ? await verifyPassword(password, user.password_hash)
        : await verifyPassword(password, DUMMY_PASSWORD_HASH).then(() => false);

      if (!user || !valid) {
        return res.status(401).json({ error: 'Invalid email or password' });
      }

      const session = await createSession(db, user.id);
      setSessionCookie(res, session.token, session.expiresAt);

      await recordAudit(db, {
        actorId: user.id,
        actorEmail: user.email,
        action: 'login',
        metadata: { ip: req.ip },
      });

      return res.json({
        user: {
          id: user.id,
          email: user.email,
          name: user.name,
          role: user.role,
        },
      });
    } catch (err) {
      return next(err);
    }
  });

  router.post('/logout', requireAuth(db), async (req, res, next) => {
    try {
      const now = new Date().toISOString();
      await db.transaction(
        async (tx) => {
          await tx.query('UPDATE sessions SET revoked_at = $1 WHERE id = $2', [
            now,
            req.sessionId,
          ]);
          await appendAuditEntryInTx(tx, {
            actorId: req.user.id,
            actorEmail: req.user.email,
            action: 'logout',
            metadata: { ip: req.ip },
            createdAt: now,
          });
        },
        { lockAudit: true }
      );
      clearSessionCookie(res);
      return res.json({ ok: true });
    } catch (err) {
      return next(err);
    }
  });

  router.get('/me', requireAuth(db), (req, res) => {
    return res.json({ user: req.user });
  });

  router.get('/sessions', requireAuth(db), async (req, res, next) => {
    try {
      const now = new Date().toISOString();
      const { rows } = await db.query(
        `SELECT id, created_at, expires_at
         FROM sessions
         WHERE user_id = $1 AND revoked_at IS NULL AND expires_at > $2
         ORDER BY created_at DESC`,
        [req.user.id, now]
      );

      return res.json({
        sessions: rows.map((s) => ({
          id: s.id,
          createdAt: s.created_at,
          expiresAt: s.expires_at,
          isCurrent: s.id === req.sessionId,
        })),
      });
    } catch (err) {
      return next(err);
    }
  });

  router.delete('/sessions/:sessionId', requireAuth(db), async (req, res, next) => {
    try {
      const targetId = req.params.sessionId;
      const now = new Date().toISOString();
      const result = await db.query(
        `UPDATE sessions
         SET revoked_at = $1
         WHERE id = $2 AND user_id = $3 AND revoked_at IS NULL`,
        [now, targetId, req.user.id]
      );
      if (result.rowCount === 0) {
        return res.status(404).json({ error: 'Active session not found' });
      }
      if (targetId === req.sessionId) {
        clearSessionCookie(res);
      }
      return res.json({ ok: true });
    } catch (err) {
      return next(err);
    }
  });

  router.post('/change-password', requireAuth(db), async (req, res, next) => {
    try {
      const currentPassword =
        typeof req.body?.currentPassword === 'string' ? req.body.currentPassword : '';
      const newPassword =
        typeof req.body?.newPassword === 'string' ? req.body.newPassword : '';

      if (!currentPassword || newPassword.length < 8 || newPassword.length > 128) {
        return res.status(400).json({
          error: 'Current password is required and new password must be 8-128 characters',
        });
      }

      const row = await db.queryOne('SELECT password_hash FROM users WHERE id = $1', [
        req.user.id,
      ]);
      const valid = row && (await verifyPassword(currentPassword, row.password_hash));
      if (!valid) {
        return res.status(401).json({ error: 'Current password is incorrect' });
      }

      const nextHash = await hashPassword(newPassword);
      const now = new Date().toISOString();
      await db.transaction(async (tx) => {
        await tx.query('UPDATE users SET password_hash = $1 WHERE id = $2', [
          nextHash,
          req.user.id,
        ]);
        // Revoke all other sessions on password change
        await tx.query(
          'UPDATE sessions SET revoked_at = $1 WHERE user_id = $2 AND id <> $3 AND revoked_at IS NULL',
          [now, req.user.id, req.sessionId]
        );
      });

      return res.json({ ok: true });
    } catch (err) {
      return next(err);
    }
  });

  return router;
}
