const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const TOKEN_RE = /^[A-Za-z0-9_-]{16,128}$/;

/**
 * Loads document metadata and resolves the authenticated user's real-time access.
 * Always checks the live database state so revoked shares fail immediately (G1, G2).
 */
async function resolveDocumentAccess(db, documentId, user, { allowDeleted = false } = {}) {
  if (!UUID_RE.test(String(documentId))) {
    return { errorStatus: 404, errorMessage: 'Document not found' };
  }

  const doc = await db.queryOne(
    `SELECT d.id, d.owner_id, d.title, d.original_filename, d.mime_type,
            d.size_bytes, d.sha256_checksum, d.created_at, d.deleted_at,
            u.email AS owner_email, u.name AS owner_name
     FROM documents d
     JOIN users u ON u.id = d.owner_id
     WHERE d.id = $1`,
    [documentId]
  );

  if (!doc || (!allowDeleted && doc.deleted_at !== null)) {
    return { errorStatus: 404, errorMessage: 'Document not found' };
  }

  const isOwner = doc.owner_id === user.id;
  const isAdmin = user.role === 'admin';

  const activeShare = isOwner
    ? null
    : await db.queryOne(
        `SELECT id, permission, share_token, created_at, updated_at
         FROM document_shares
         WHERE document_id = $1
           AND shared_with_user_id = $2
           AND revoked_at IS NULL`,
        [documentId, user.id]
      );

  return {
    doc,
    isOwner,
    isAdmin,
    activeShare,
  };
}

/**
 * Enforces G1, G2, G3 for reading/viewing/downloading a document.
 * @param {'view' | 'download'} requiredLevel
 */
export function requireDocumentAccess(db, requiredLevel = 'view') {
  return async (req, res, next) => {
    try {
      const result = await resolveDocumentAccess(db, req.params.id, req.user);
      if (result.errorStatus) {
        return res.status(result.errorStatus).json({ error: result.errorMessage });
      }

      const { doc, isOwner, activeShare } = result;

      if (isOwner) {
        req.docContext = { doc, isOwner: true, permission: 'owner' };
        return next();
      }

      if (!activeShare) {
        return res.status(403).json({
          error: 'Access denied: you do not have an active share for this document',
        });
      }

      if (requiredLevel === 'download' && activeShare.permission !== 'download') {
        return res.status(403).json({
          error: 'Forbidden: your share permission is view-only and does not allow downloading',
        });
      }

      req.docContext = {
        doc,
        isOwner: false,
        permission: activeShare.permission,
        shareId: activeShare.id,
      };
      return next();
    } catch (err) {
      return next(err);
    }
  };
}

/**
 * Enforces G1, G2, G3 for user-bound share-token URLs (/api/shares/:token/...).
 * Share tokens are NOT anonymous bearer links: the caller must be authenticated as
 * the exact recipient (or owner) and the share must not be revoked.
 */
export function requireShareTokenAccess(db, requiredLevel = 'view') {
  return async (req, res, next) => {
    try {
      const token = String(req.params.token || '');
      if (!TOKEN_RE.test(token)) {
        return res.status(404).json({ error: 'Share link not found' });
      }

      const row = await db.queryOne(
        `SELECT s.id AS share_id, s.shared_with_user_id, s.permission, s.revoked_at,
                d.id, d.owner_id, d.title, d.original_filename, d.mime_type,
                d.size_bytes, d.sha256_checksum, d.created_at, d.deleted_at,
                u.email AS owner_email, u.name AS owner_name
         FROM document_shares s
         JOIN documents d ON d.id = s.document_id
         JOIN users u ON u.id = d.owner_id
         WHERE s.share_token = $1`,
        [token]
      );

      if (!row || row.deleted_at !== null) {
        return res.status(404).json({ error: 'Share link not found' });
      }

      const isOwner = row.owner_id === req.user.id;
      const isRecipient = row.shared_with_user_id === req.user.id;

      if (!isOwner && !isRecipient) {
        return res.status(403).json({
          error: 'Access denied: this share link belongs to another user',
        });
      }

      if (!isOwner && row.revoked_at !== null) {
        return res.status(403).json({
          error: 'Access denied: this share link has been revoked',
        });
      }

      if (!isOwner && requiredLevel === 'download' && row.permission !== 'download') {
        return res.status(403).json({
          error: 'Forbidden: your share permission is view-only and does not allow downloading',
        });
      }

      req.docContext = {
        doc: {
          id: row.id,
          owner_id: row.owner_id,
          title: row.title,
          original_filename: row.original_filename,
          mime_type: row.mime_type,
          size_bytes: row.size_bytes,
          sha256_checksum: row.sha256_checksum,
          created_at: row.created_at,
          owner_email: row.owner_email,
          owner_name: row.owner_name,
        },
        isOwner,
        permission: isOwner ? 'owner' : row.permission,
        shareId: row.share_id,
      };
      return next();
    } catch (err) {
      return next(err);
    }
  };
}

/**
 * Enforces G4 (Owners only): Only the document's owner or an admin can
 * share, revoke, delete, or read the document's audit trail.
 */
export function requireDocumentOwnerOrAdmin(db, { allowDeleted = false } = {}) {
  return async (req, res, next) => {
    try {
      const result = await resolveDocumentAccess(db, req.params.id, req.user, { allowDeleted });
      if (result.errorStatus) {
        return res.status(result.errorStatus).json({ error: result.errorMessage });
      }

      const { doc, isOwner, isAdmin } = result;
      if (!isOwner && !isAdmin) {
        return res.status(403).json({
          error: 'Forbidden: only the document owner or an admin can perform this action',
        });
      }

      req.docContext = {
        doc,
        isOwner,
        isAdmin,
        permission: isOwner ? 'owner' : 'admin',
      };
      return next();
    } catch (err) {
      return next(err);
    }
  };
}

export function requireAdmin(req, res, next) {
  if (req.user?.role !== 'admin') {
    return res.status(403).json({ error: 'Forbidden: admin access required' });
  }
  return next();
}
