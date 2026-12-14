import crypto from 'node:crypto';
import { promisify } from 'node:util';

const scryptAsync = promisify(crypto.scrypt);
const SCRYPT_KEYLEN = 64;
const SCRYPT_OPTS = { N: 16384, r: 8, p: 1 };

export async function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = await scryptAsync(password, salt, SCRYPT_KEYLEN, SCRYPT_OPTS);
  return `scrypt$${salt}$${Buffer.from(derived).toString('hex')}`;
}

export async function verifyPassword(password, storedHash) {
  if (typeof storedHash !== 'string') return false;
  const parts = storedHash.split('$');
  if (parts.length !== 3 || parts[0] !== 'scrypt') return false;
  const [, salt, expectedHex] = parts;
  const derived = await scryptAsync(password, salt, SCRYPT_KEYLEN, SCRYPT_OPTS);
  const expectedBuf = Buffer.from(expectedHex, 'hex');
  const derivedBuf = Buffer.from(derived);
  if (expectedBuf.length !== derivedBuf.length) return false;
  return crypto.timingSafeEqual(expectedBuf, derivedBuf);
}

export function generateSessionToken() {
  return crypto.randomBytes(32).toString('hex');
}

export function hashSessionToken(token) {
  return crypto.createHash('sha256').update(String(token)).digest('hex');
}

export function sha256Buffer(buffer) {
  return crypto.createHash('sha256').update(buffer).digest('hex');
}

export function computeAuditEntryHash({
  prevHash,
  id,
  actorId,
  actorEmail,
  action,
  documentId,
  documentTitle,
  targetUserId,
  targetEmail,
  permission,
  metadata,
  createdAt,
}) {
  const canonicalPayload = JSON.stringify([
    prevHash,
    id,
    actorId ?? '',
    actorEmail,
    action,
    documentId ?? '',
    documentTitle ?? '',
    targetUserId ?? '',
    targetEmail ?? '',
    permission ?? '',
    metadata ?? '{}',
    createdAt,
  ]);
  return crypto.createHash('sha256').update(canonicalPayload).digest('hex');
}
