import express from 'express';
import { requireAuth } from '../middleware/auth.js';
import { listAuditLogs, verifyAuditChain } from '../services/auditService.js';

export function createAuditRouter(db) {
  const router = express.Router();

  router.use(requireAuth(db));

  router.get('/', async (req, res, next) => {
    try {
      const documentId =
        typeof req.query?.documentId === 'string' && req.query.documentId.trim()
          ? req.query.documentId.trim()
          : null;
      const action =
        typeof req.query?.action === 'string' && req.query.action.trim()
          ? req.query.action.trim()
          : null;

      if (documentId && req.user.role !== 'admin') {
        const doc = await db.queryOne('SELECT owner_id FROM documents WHERE id = $1', [
          documentId,
        ]);
        if (!doc) {
          return res.status(404).json({ error: 'Document not found' });
        }
        if (doc.owner_id !== req.user.id) {
          return res.status(403).json({
            error: 'Forbidden: only the document owner or an admin can inspect its audit log',
          });
        }
      }

      const entries = await listAuditLogs(db, req.user, { documentId, action });
      const integrity = await verifyAuditChain(db);
      return res.json({ entries, integrity });
    } catch (err) {
      return next(err);
    }
  });

  router.get('/verify', async (req, res, next) => {
    try {
      const integrity = await verifyAuditChain(db);
      return res.json(integrity);
    } catch (err) {
      return next(err);
    }
  });

  // Explicitly refuse any attempts to edit or delete audit entries (G5)
  router.all('/', (req, res) => {
    return res
      .status(405)
      .json({ error: 'Audit trail is append-only and cannot be modified or deleted' });
  });

  router.all('/:entryId', (req, res) => {
    return res
      .status(405)
      .json({ error: 'Audit trail is append-only and cannot be modified or deleted' });
  });

  return router;
}
