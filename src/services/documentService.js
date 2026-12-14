import { recordAudit } from './auditService.js';

const SAFE_TEXT_MIMES = new Set([
  'text/plain',
  'text/csv',
  'text/markdown',
  'application/json',
  'text/html',
  'image/svg+xml',
  'application/xml',
  'text/xml',
  'application/javascript',
  'text/javascript',
]);

const SAFE_RASTER_MIMES = new Set([
  'image/png',
  'image/jpeg',
  'image/gif',
  'image/webp',
]);

export function resolveViewMimeType(storedMime) {
  const mime = String(storedMime || 'application/octet-stream')
    .toLowerCase()
    .split(';')[0]
    .trim();
  if (mime === 'application/pdf') return 'application/pdf';
  if (SAFE_RASTER_MIMES.has(mime)) return mime;
  // Render HTML, SVG, XML, JS, Markdown, CSV, JSON safely as plain text to prevent stored XSS
  if (SAFE_TEXT_MIMES.has(mime) || mime.startsWith('text/')) {
    return 'text/plain; charset=utf-8';
  }
  return 'application/octet-stream';
}

export function setNoCacheHeaders(res) {
  res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, private');
  res.setHeader('Pragma', 'no-cache');
  res.setHeader('Expires', '0');
  res.setHeader('X-Content-Type-Options', 'nosniff');
}

export async function sendDocumentView(db, req, res) {
  const { doc, permission } = req.docContext;
  const blob = await db.queryOne(
    'SELECT content FROM document_blobs WHERE document_id = $1',
    [doc.id]
  );
  if (!blob) {
    return res.status(404).json({ error: 'Document content not found' });
  }

  await recordAudit(db, {
    actorId: req.user.id,
    actorEmail: req.user.email,
    action: 'view',
    documentId: doc.id,
    documentTitle: doc.title,
    permission,
  });

  const viewMime = resolveViewMimeType(doc.mime_type);
  setNoCacheHeaders(res);
  res.setHeader('Content-Type', viewMime);
  res.setHeader('Content-Disposition', `inline; filename="${doc.original_filename}"`);
  if (viewMime === 'application/pdf') {
    res.setHeader('Content-Security-Policy', "sandbox; default-src 'none'");
  }
  return res.send(Buffer.from(blob.content));
}

export async function sendDocumentDownload(db, req, res) {
  const { doc, permission } = req.docContext;
  const blob = await db.queryOne(
    'SELECT content FROM document_blobs WHERE document_id = $1',
    [doc.id]
  );
  if (!blob) {
    return res.status(404).json({ error: 'Document content not found' });
  }

  await recordAudit(db, {
    actorId: req.user.id,
    actorEmail: req.user.email,
    action: 'download',
    documentId: doc.id,
    documentTitle: doc.title,
    permission,
  });

  setNoCacheHeaders(res);
  res.setHeader('Content-Type', doc.mime_type || 'application/octet-stream');
  res.setHeader('Content-Disposition', `attachment; filename="${doc.original_filename}"`);
  return res.send(Buffer.from(blob.content));
}
