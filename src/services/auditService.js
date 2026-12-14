import crypto from 'node:crypto';
import { computeAuditEntryHash } from '../lib/crypto.js';

/**
 * Append one tamper-evident hash-chained audit entry inside an active serialized transaction.
 */
export async function appendAuditEntryInTx(tx, entry) {
  const lastRow = await tx.queryOne(
    'SELECT entry_hash FROM audit_logs ORDER BY seq DESC LIMIT 1'
  );
  const prevHash = lastRow ? lastRow.entry_hash : 'GENESIS';
  const id = crypto.randomUUID();
  const createdAt = entry.createdAt ?? new Date().toISOString();
  const metadataStr =
    typeof entry.metadata === 'string'
      ? entry.metadata
      : JSON.stringify(entry.metadata ?? {});

  const record = {
    prevHash,
    id,
    actorId: entry.actorId ?? null,
    actorEmail: entry.actorEmail,
    action: entry.action,
    documentId: entry.documentId ?? null,
    documentTitle: entry.documentTitle ?? null,
    targetUserId: entry.targetUserId ?? null,
    targetEmail: entry.targetEmail ?? null,
    permission: entry.permission ?? null,
    metadata: metadataStr,
    createdAt,
  };

  const entryHash = computeAuditEntryHash(record);

  await tx.query(
    `INSERT INTO audit_logs (
      id, actor_id, actor_email, action, document_id, document_title,
      target_user_id, target_email, permission, metadata,
      prev_hash, entry_hash, created_at
    ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)`,
    [
      record.id,
      record.actorId,
      record.actorEmail,
      record.action,
      record.documentId,
      record.documentTitle,
      record.targetUserId,
      record.targetEmail,
      record.permission,
      record.metadata,
      record.prevHash,
      entryHash,
      record.createdAt,
    ]
  );

  return { id: record.id, prevHash: record.prevHash, entryHash, createdAt };
}

/**
 * Convenience wrapper when the caller is not already inside a transaction.
 */
export async function recordAudit(db, entry) {
  return db.transaction((tx) => appendAuditEntryInTx(tx, entry), { lockAudit: true });
}

/**
 * Recompute and verify the entire hash chain from GENESIS to the latest entry.
 * Detects any silent modification, deletion, gap, or reordering.
 */
export async function verifyAuditChain(db) {
  const { rows } = await db.query(
    `SELECT seq, id, actor_id, actor_email, action, document_id, document_title,
            target_user_id, target_email, permission, metadata,
            prev_hash, entry_hash, created_at
     FROM audit_logs
     ORDER BY seq ASC`
  );

  let expectedPrevHash = 'GENESIS';
  for (const row of rows) {
    if (row.prev_hash !== expectedPrevHash) {
      return {
        valid: false,
        totalEntries: rows.length,
        brokenAtSeq: Number(row.seq),
        reason: 'prev_hash mismatch (possible deleted or reordered audit entry)',
      };
    }

    const recomputed = computeAuditEntryHash({
      prevHash: row.prev_hash,
      id: row.id,
      actorId: row.actor_id,
      actorEmail: row.actor_email,
      action: row.action,
      documentId: row.document_id,
      documentTitle: row.document_title,
      targetUserId: row.target_user_id,
      targetEmail: row.target_email,
      permission: row.permission,
      metadata: row.metadata,
      createdAt: row.created_at,
    });

    if (recomputed !== row.entry_hash) {
      return {
        valid: false,
        totalEntries: rows.length,
        brokenAtSeq: Number(row.seq),
        reason: 'entry_hash mismatch (audit entry payload was modified)',
      };
    }

    expectedPrevHash = row.entry_hash;
  }

  return {
    valid: true,
    totalEntries: rows.length,
    headHash: expectedPrevHash,
  };
}

/**
 * Fetch audit logs visible to the requesting user.
 * - Admins see all logs (optionally filtered by documentId/action).
 * - Regular users see logs only for documents they own, plus their own account events.
 */
export async function listAuditLogs(db, user, { documentId = null, action = null } = {}) {
  const params = [];
  const conditions = [];

  if (user.role !== 'admin') {
    params.push(user.id);
    const userIdx = params.length;
    conditions.push(
      `(d.owner_id = $${userIdx} OR (a.document_id IS NULL AND a.actor_id = $${userIdx}))`
    );
  }

  if (documentId) {
    params.push(documentId);
    conditions.push(`a.document_id = $${params.length}`);
  }

  if (action) {
    params.push(action);
    conditions.push(`a.action = $${params.length}`);
  }

  const whereClause = conditions.length > 0 ? `WHERE ${conditions.join(' AND ')}` : '';

  const { rows } = await db.query(
    `SELECT a.seq, a.id, a.actor_id, a.actor_email, a.action,
            a.document_id, a.document_title,
            a.target_user_id, a.target_email, a.permission,
            a.metadata, a.prev_hash, a.entry_hash, a.created_at
     FROM audit_logs a
     LEFT JOIN documents d ON d.id = a.document_id
     ${whereClause}
     ORDER BY a.seq DESC
     LIMIT 500`,
    params
  );

  return rows.map((r) => ({
    seq: Number(r.seq),
    id: r.id,
    actorId: r.actor_id,
    actorEmail: r.actor_email,
    action: r.action,
    documentId: r.document_id,
    documentTitle: r.document_title,
    targetUserId: r.target_user_id,
    targetEmail: r.target_email,
    permission: r.permission,
    metadata: safeParseJson(r.metadata),
    prevHash: r.prev_hash,
    entryHash: r.entry_hash,
    createdAt: r.created_at,
  }));
}

function safeParseJson(value) {
  if (typeof value !== 'string') return value ?? {};
  try {
    return JSON.parse(value);
  } catch {
    return {};
  }
}
