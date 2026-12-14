import express from 'express';
import { requireAuth } from '../middleware/auth.js';
import { requireShareTokenAccess } from '../middleware/authorize.js';
import { sendDocumentDownload, sendDocumentView } from '../services/documentService.js';

export function createSharesRouter(db) {
  const router = express.Router();

  router.use(requireAuth(db));

  router.get('/:token', requireShareTokenAccess(db, 'view'), (req, res) => {
    const { doc, permission } = req.docContext;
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
      },
    });
  });

  router.get('/:token/view', requireShareTokenAccess(db, 'view'), async (req, res, next) => {
    try {
      return await sendDocumentView(db, req, res);
    } catch (err) {
      return next(err);
    }
  });

  router.get(
    '/:token/download',
    requireShareTokenAccess(db, 'download'),
    async (req, res, next) => {
      try {
        return await sendDocumentDownload(db, req, res);
      } catch (err) {
        return next(err);
      }
    }
  );

  return router;
}
