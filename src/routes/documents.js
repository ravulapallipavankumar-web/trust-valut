import crypto from 'node:crypto';
import path from 'node:path';
import express from 'express';
import multer from 'multer';
import { sha256Buffer } from '../lib/crypto.js';
import { requireAuth } from '../middleware/auth.js';
import {
  requireAdmin,
  requireDocumentAccess,
  requireDocumentOwnerOrAdmin,
} from '../middleware/authorize.js';
import {
  appendAuditEntryInTx,
  listAuditLogs,
  verifyAuditChain,
} from '../services/auditService.js';
import { sendDocumentDownload, sendDocumentView } from '../services/documentService.js';

const MAX_FILE_BYTES = 10 * 1024 * 1024; // 10 MB

const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: MAX_FILE_BYTES },
});

function sanitizeFilename(rawName) {
  const base = path.basename(String(rawName || 'document'));
  const cleaned = base.replace(/[^\w.\- ()]/g, '_').trim();
  return cleaned.length > 0 ? cleaned.slice(0, 180) : 'document';
}

export function createDocumentsRouter(db) {
  const router = express.Router();

  // All document routes require an authenticated server-verified session
  router.use(requireAuth(db));

  // Admin-only metadata overview across vault documents (G4 management without exposing unshared content)
  router.get('/admin/all', requireAdmin, async (req, res, next) => {
    try {
      const { rows } = await db.query(
        `SELECT d.id, d.title, d.original_filename, d.mime_type, d.size_bytes,
                d.created_at, d.deleted_at, u.email AS owner_email, u.name AS owner_name,
                (SELECT COUNT(*) FROM document_shares s
                 WHERE s.document_id = d.id AND s.revoked_at IS NULL) AS active_share_count
         FROM documents d
         JOIN users u ON u.id = d.owner_id
         ORDER BY d.created_at DESC
         LIMIT 200`
      );
      return res.json({
        documents: rows.map((r) => ({
          id: r.id,
          title: r.title,
          originalFilename: r.original_filename,
          mimeType: r.mime_type,
          sizeBytes: Number(r.size_bytes),
          createdAt: r.created_at,
          deletedAt: r.deleted_at,
          ownerEmail: r.owner_email,
          ownerName: r.owner_name,
          activeShareCount: Number(r.active_share_count ?? 0),
        })),
      });
    } catch (err) {
      return next(err);
    }
  });

  // List owned and shared documents for the logged-in user
  router.get('/', async (req, res, next) => {
    try {
      const ownedRes = await db.query(
        `SELECT d.id, d.title, d.original_filename, d.mime_type, d.size_bytes,
                d.sha256_checksum, d.created_at,
                (SELECT COUNT(*) FROM document_shares s
                 WHERE s.document_id = d.id AND s.revoked_at IS NULL) AS active_share_count
         FROM documents d
         WHERE d.owner_id = $1 AND d.deleted_at IS NULL
         ORDER BY d.created_at DESC`,
        [req.user.id]
      );

      const sharedRes = await db.query(
        `SELECT d.id, d.title, d.original_filename, d.mime_type, d.size_bytes,
                d.sha256_checksum, d.created_at,
                u.email AS owner_email, u.name AS owner_name,
                s.permission, s.share_token, s.updated_at AS shared_at
         FROM document_shares s
         JOIN documents d ON d.id = s.document_id
         JOIN users u ON u.id = d.owner_id
         WHERE s.shared_with_user_id = $1
           AND s.revoked_at IS NULL
           AND d.deleted_at IS NULL
         ORDER BY s.updated_at DESC`,
        [req.user.id]
      );

      return res.json({
        owned: ownedRes.rows.map((r) => ({
          id: r.id,
          title: r.title,
          originalFilename: r.original_filename,
          mimeType: r.mime_type,
          sizeBytes: Number(r.size_bytes),
          sha256Checksum: r.sha256_checksum,
          createdAt: r.created_at,
          activeShareCount: Number(r.active_share_count ?? 0),
          permission: 'owner',
        })),
        sharedWithMe: sharedRes.rows.map((r) => ({
          id: r.id,
          title: r.title,
          originalFilename: r.original_filename,
          mimeType: r.mime_type,
          sizeBytes: Number(r.size_bytes),
          sha256Checksum: r.sha256_checksum,
          createdAt: r.created_at,
          ownerEmail: r.owner_email,
          ownerName: r.owner_name,
          permission: r.permission,
          shareToken: r.share_token,
          sharedAt: r.shared_at,
        })),
      });
    } catch (err) {
      return next(err);
    }
  });

  // Upload a new private document
  router.post('/', upload.single('file'), async (req, res, next) => {
    try {
      if (!req.file || !req.file.buffer || req.file.buffer.length === 0) {
        return res.status(400).json({ error: 'A non-empty file is required' });
      }

      const safeName = sanitizeFilename(req.file.originalname);
      const rawTitle = typeof req.body?.title === 'string' ? req.body.title.trim() : '';
      const title = (rawTitle || safeName).slice(0, 180);
      const mimeType = String(req.file.mimetype || 'application/octet-stream').slice(0, 120);
      const sizeBytes = req.file.buffer.length;
      const checksum = sha256Buffer(req.file.buffer);
      const docId = crypto.randomUUID();
      const createdAt = new Date().toISOString();

      await db.transaction(
        async (tx) => {
          await tx.query(
            `INSERT INTO documents (
              id, owner_id, title, original_filename, mime_type,
              size_bytes, sha256_checksum, created_at
            ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
            [docId, req.user.id, title, safeName, mimeType, sizeBytes, checksum, createdAt]
          );

          await tx.query(
            'INSERT INTO document_blobs (document_id, content) VALUES ($1, $2)',
            [docId, req.file.buffer]
          );

          await appendAuditEntryInTx(tx, {
            actorId: req.user.id,
            actorEmail: req.user.email,
            action: 'upload',
            documentId: docId,
            documentTitle: title,
            metadata: { originalFilename: safeName, mimeType, sizeBytes, checksum },
            createdAt,
          });
        },
        { lockAudit: true }
      );

      return res.status(201).json({
        document: {
          id: docId,
          title,
          originalFilename: safeName,
          mimeType,
          sizeBytes,
          sha256Checksum: checksum,
          createdAt,
          permission: 'owner',
        },
      });
    } catch (err) {
      return next(err);
    }
  });

  // Get document metadata & shares (if owner)
  router.get('/:id', requireDocumentAccess(db, 'view'), async (req, res, next) => {
    try {
      const { doc, isOwner, permission } = req.docContext;
      let shares = [];
      if (isOwner) {
        const sharesRes = await db.query(
          `SELECT s.id, s.shared_with_user_id AS user_id, u.email, u.name,
                  s.permission, s.share_token, s.created_at, s.updated_at
           FROM document_shares s
           JOIN users u ON u.id = s.shared_with_user_id
           WHERE s.document_id = $1 AND s.revoked_at IS NULL
           ORDER BY s.updated_at DESC`,
          [doc.id]
        );
        shares = sharesRes.rows.map((s) => ({
          id: s.id,
          userId: s.user_id,
          email: s.email,
          name: s.name,
          permission: s.permission,
          shareToken: s.share_token,
          createdAt: s.created_at,
          updatedAt: s.updated_at,
        }));
      }

      return res.json({
        document: {
          id: doc.id,
          title: doc.title,
          originalFilename: doc.original_filename,
          mimeType: doc.mime_type,
          sizeBytes: Number(doc.size_bytes),
          sha256Checksum: doc.sha256_checksum,
          createdAt: doc.created_at,
          ownerEmail: doc.owner_email,
          ownerName: doc.owner_name,
          permission,
          shares,
        },
      });
    } catch (err) {
      return next(err);
    }
  });

  // View a document inline (allowed for owner, view, or download permission)
  router.get('/:id/view', requireDocumentAccess(db, 'view'), async (req, res, next) => {
    try {
      return await sendDocumentView(db, req, res);
    } catch (err) {
      return next(err);
    }
  });

  // Download a document as attachment (explicitly blocked with 403 for view-only users)
  router.get(
    '/:id/download',
    requireDocumentAccess(db, 'download'),
    async (req, res, next) => {
      try {
        return await sendDocumentDownload(db, req, res);
      } catch (err) {
        return next(err);
      }
    }
  );

  // Grant or update share permission (owner or admin only - G4)
  async function upsertShare(req, res, next, targetUserQuery) {
    try {
      const { doc } = req.docContext;
      const permission = req.body?.permission;

      if (permission !== 'view' && permission !== 'download') {
        return res
          .status(400)
          .json({ error: "Permission must be 'view' or 'download'" });
      }

      const targetUser = await targetUserQuery();
      if (!targetUser) {
        return res.status(404).json({ error: 'No registered user found' });
      }
      if (targetUser.id === doc.owner_id) {
        return res
          .status(400)
          .json({ error: 'Cannot share a document with its own owner' });
      }

      const now = new Date().toISOString();
      let shareId;
      let shareToken;

      await db.transaction(
        async (tx) => {
          const existing = await tx.queryOne(
            `SELECT id, share_token FROM document_shares
             WHERE document_id = $1 AND shared_with_user_id = $2 AND revoked_at IS NULL`,
            [doc.id, targetUser.id]
          );

          if (existing) {
            shareId = existing.id;
            shareToken =
              existing.share_token || crypto.randomBytes(24).toString('base64url');
            await tx.query(
              `UPDATE document_shares
               SET permission = $1, granted_by_user_id = $2, share_token = $3, updated_at = $4
               WHERE id = $5`,
              [permission, req.user.id, shareToken, now, shareId]
            );
          } else {
            shareId = crypto.randomUUID();
            shareToken = crypto.randomBytes(24).toString('base64url');
            await tx.query(
              `INSERT INTO document_shares (
                id, document_id, shared_with_user_id, granted_by_user_id,
                permission, share_token, created_at, updated_at
              ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
              [shareId, doc.id, targetUser.id, req.user.id, permission, shareToken, now, now]
            );
          }

          await appendAuditEntryInTx(tx, {
            actorId: req.user.id,
            actorEmail: req.user.email,
            action: 'share',
            documentId: doc.id,
            documentTitle: doc.title,
            targetUserId: targetUser.id,
            targetEmail: targetUser.email,
            permission,
            createdAt: now,
          });
        },
        { lockAudit: true }
      );

      return res.status(200).json({
        share: {
          id: shareId,
          documentId: doc.id,
          userId: targetUser.id,
          email: targetUser.email,
          name: targetUser.name,
          permission,
          shareToken,
          updatedAt: now,
        },
      });
    } catch (err) {
      return next(err);
    }
  }

  router.post(
    '/:id/shares',
    requireDocumentOwnerOrAdmin(db),
    async (req, res, next) => {
      const targetEmail =
        typeof req.body?.email === 'string'
          ? req.body.email.trim().toLowerCase()
          : '';
      if (!targetEmail) {
        return res.status(400).json({ error: 'Target user email is required' });
      }
      return upsertShare(req, res, next, () =>
        db.queryOne('SELECT id, email, name FROM users WHERE email = $1', [targetEmail])
      );
    }
  );

  router.patch(
    '/:id/shares/:userId',
    requireDocumentOwnerOrAdmin(db),
    async (req, res, next) => {
      const userId = req.params.userId;
      return upsertShare(req, res, next, () =>
        db.queryOne('SELECT id, email, name FROM users WHERE id = $1', [userId])
      );
    }
  );

  // Revoke a user's access immediately (owner or admin only - G2, G4)
  async function handleRevoke(req, res, next) {
    try {
      const { doc } = req.docContext;
      const targetUserId = req.params.userId ?? req.body?.userId;
      if (!targetUserId) {
        return res.status(400).json({ error: 'Target userId is required' });
      }

      const activeShare = await db.queryOne(
        `SELECT s.id, s.permission, u.email AS target_email
         FROM document_shares s
         JOIN users u ON u.id = s.shared_with_user_id
         WHERE s.document_id = $1 AND s.shared_with_user_id = $2 AND s.revoked_at IS NULL`,
        [doc.id, targetUserId]
      );

      if (!activeShare) {
        return res.status(404).json({ error: 'Active share not found for this user' });
      }

      const now = new Date().toISOString();
      await db.transaction(
        async (tx) => {
          await tx.query(
            `UPDATE document_shares
             SET revoked_at = $1, updated_at = $1
             WHERE id = $2 AND revoked_at IS NULL`,
            [now, activeShare.id]
          );

          await appendAuditEntryInTx(tx, {
            actorId: req.user.id,
            actorEmail: req.user.email,
            action: 'revoke',
            documentId: doc.id,
            documentTitle: doc.title,
            targetUserId,
            targetEmail: activeShare.target_email,
            permission: activeShare.permission,
            createdAt: now,
          });
        },
        { lockAudit: true }
      );

      return res.json({ ok: true, revokedUserId: targetUserId });
    } catch (err) {
      return next(err);
    }
  }

  router.delete(
    '/:id/shares/:userId',
    requireDocumentOwnerOrAdmin(db),
    handleRevoke
  );

  // Soft-delete document & wipe binary blob while keeping immutable audit trail (G4, G5)
  router.delete('/:id', requireDocumentOwnerOrAdmin(db), async (req, res, next) => {
    try {
      const { doc } = req.docContext;
      const now = new Date().toISOString();

      await db.transaction(
        async (tx) => {
          await tx.query(
            'UPDATE documents SET deleted_at = $1 WHERE id = $2 AND deleted_at IS NULL',
            [now, doc.id]
          );
          await tx.query(
            'UPDATE document_shares SET revoked_at = $1, updated_at = $1 WHERE document_id = $2 AND revoked_at IS NULL',
            [now, doc.id]
          );
          await tx.query('DELETE FROM document_blobs WHERE document_id = $1', [doc.id]);
          await appendAuditEntryInTx(tx, {
            actorId: req.user.id,
            actorEmail: req.user.email,
            action: 'delete',
            documentId: doc.id,
            documentTitle: doc.title,
            createdAt: now,
          });
        },
        { lockAudit: true }
      );

      return res.json({ ok: true });
    } catch (err) {
      return next(err);
    }
  });

  // Read append-only audit trail for a specific document (owner or admin only)
  router.get(
    '/:id/audit',
    requireDocumentOwnerOrAdmin(db, { allowDeleted: true }),
    async (req, res, next) => {
      try {
        const { doc } = req.docContext;
        const entries = await listAuditLogs(db, req.user, { documentId: doc.id });
        const integrity = await verifyAuditChain(db);
        return res.json({ entries, integrity });
      } catch (err) {
        return next(err);
      }
    }
  );

  router.all('/:id/audit', (req, res) => {
    return res
      .status(405)
      .json({ error: 'Audit trail is append-only and cannot be modified or deleted' });
  });

  return router;
}
