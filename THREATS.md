# TrustVault Threat Model (`THREATS.md`)

This document enumerates the concrete attack vectors considered when building TrustVault, the exact server-side controls that defeat each vector, and the automated tests in [`tests/trustvault.test.js`](./tests/trustvault.test.js) that verify each defense.

---

## 1. Direct Object Reference / ID Guessing (G1)
- **Threat:** An authenticated user (`Bob`) guesses or obtains another user's (`Alice`) document UUID and calls `GET /api/documents/:id`, `GET /api/documents/:id/view`, `GET /api/documents/:id/download`, or `GET /api/documents/:id/audit` directly via `curl` or browser DevTools.
- **Mitigation:**
  - Every document is private by default (`owner_id` only).
  - [`requireDocumentAccess`](./src/middleware/authorize.js) and [`requireDocumentOwnerOrAdmin`](./src/middleware/authorize.js) enforce authorization on the server on every request by querying `documents` and `document_shares (WHERE revoked_at IS NULL)` for `req.user.id`.
  - Document IDs are UUIDv4 (`crypto.randomUUID()`), preventing sequential enumeration, and malformed/traversal IDs are rejected by `UUID_RE` before database lookup.
- **Verified By Test:** `G1: Documents are private by default and unreachable by any unauthorized user or path trick` in [`tests/trustvault.test.js`](./tests/trustvault.test.js).

## 2. Static File / Upload Directory Bypass (G1)
- **Threat:** If uploaded files are saved to a local `uploads/` folder or served via `express.static`, an attacker can bypass API authorization by requesting `/uploads/<filename>` directly or using path traversal (`../../`).
- **Mitigation:**
  - Uploaded file bytes are **never written to disk or any static directory**. They are stored inside the `document_blobs` database table and streamed exclusively through authenticated, authorized Express endpoints (`/view` and `/download`).
  - `express.static` only serves the frontend application assets in `public/`.
- **Verified By Test:** `G1: Documents are private by default and unreachable by any unauthorized user or path trick` (including `%2F` path traversal probe).

## 3. Stale Access After Revocation / Browser & Proxy Caching (G2)
- **Threat:** After `Alice` revokes `Bob`'s share, `Bob` replays a previously working URL (`/view`, `/download`), uses a cached browser copy, or relies on a long-lived share token.
- **Mitigation:**
  - TrustVault does not issue stateless unrevocable share tokens or public presigned URLs.
  - Revocation (`DELETE /api/documents/:id/shares/:userId` in [`src/routes/documents.js`](./src/routes/documents.js)) sets `revoked_at` inside a transaction immediately. Every subsequent access check in [`resolveDocumentAccess`](./src/middleware/authorize.js) filters `WHERE revoked_at IS NULL`, refusing `Bob` on the very next request (`403 Forbidden`).
  - Both `/view` and `/download` set `Cache-Control: no-store, no-cache, must-revalidate, private`, `Pragma: no-cache`, and `Expires: 0` so browsers and intermediate proxies do not cache protected document responses.
- **Verified By Test:** `G2: Revoking access immediately blocks every route and listing for that user` and `Cache-Control: no-store` assertions in `G3`.

## 4. Permission Bypass: `view`-Only User Attempting Download (G3)
- **Threat:** `Bob` is granted `view` access only. The UI hides the Download button, so `Bob` bypasses the UI and requests `GET /api/documents/:id/download` directly.
- **Mitigation:**
  - Viewing and downloading are separated into distinct server endpoints (`/view` vs `/download`).
  - `GET /api/documents/:id/download` is protected by `requireDocumentAccess(db, 'download')`, which explicitly checks `activeShare.permission === 'download'` and returns `403 Forbidden` for `view`-only shares.
  - Downgrading a share from `download` to `view` updates `document_shares.permission` immediately, blocking subsequent `/download` calls.
- **Verified By Test:** `G3: Permission levels (view vs download) are strictly enforced server-side`.

## 5. Non-Owner Sharing, Revoking, or Deleting Documents (G4)
- **Threat:** A colleague (`Bob`) who has `download` access attempts to share `Alice`'s document with `Charlie`, revoke other users, delete the document, or read `Alice`'s audit trail by supplying `Alice`'s document ID.
- **Mitigation:**
  - `POST /api/documents/:id/shares`, `DELETE /api/documents/:id/shares/:userId`, `DELETE /api/documents/:id`, and `GET /api/documents/:id/audit` all require [`requireDocumentOwnerOrAdmin`](./src/middleware/authorize.js), which checks `doc.owner_id === req.user.id || req.user.role === 'admin'` and returns `403 Forbidden` to anyone else.
- **Verified By Test:** `G4: Only the document owner (or admin) can share, revoke, delete, or read its audit log`.

## 6. Privilege Escalation & Session Hijacking / Replay
- **Threat:**
  - A user submits `{ "role": "admin" }` in `POST /api/auth/register` to gain admin privileges.
  - An attacker steals raw session tokens from a database dump or replays a session cookie after logout.
  - An attacker steals cookies via XSS.
- **Mitigation:**
  - `POST /api/auth/register` in [`src/routes/auth.js`](./src/routes/auth.js) ignores any client-supplied `role` and hardcodes `'user'`.
  - Passwords are hashed with `crypto.scrypt` + per-user 16-byte random salt and verified with `crypto.timingSafeEqual` ([`src/lib/crypto.js`](./src/lib/crypto.js)).
  - Session tokens are 256-bit random values; only their `SHA-256` digest is stored in `sessions`, sent in `HttpOnly`, `SameSite=Lax` cookies (`Secure` in production), and revoked in the database on `POST /api/auth/logout`.
- **Verified By Test:** `Accounts: registers users server-side, ignores client role escalation, and enforces login/logout`.

## 7. Stored XSS via Uploaded HTML / SVG Files
- **Threat:** `Alice` uploads a malicious `.html` or `.svg` file containing `<script>alert(1)</script>` and shares it as `view` with `Bob`. When `Bob` opens `/view`, the script executes in TrustVault's origin and exfiltrates documents.
- **Mitigation:**
  - `resolveViewMimeType` in [`src/routes/documents.js`](./src/routes/documents.js) serves `.html`, `.svg`, `.xml`, and script MIME types as `text/plain; charset=utf-8` with `X-Content-Type-Options: nosniff`.
  - PDFs are served with `Content-Security-Policy: sandbox; default-src 'none'`.
  - The frontend app itself enforces a strict Helmet CSP (`script-src 'self'`, `object-src 'none'`) and renders text previews via `textContent`.
- **Verified By Test:** `Security: Active HTML/SVG uploads are neutralized as text/plain on /view to prevent Stored XSS`.

## 8. Audit Trail Gaps, Cascade Deletion, or Silent Tampering (G5)
- **Threat:**
  - Deleting a document cascades to `audit_logs`, erasing history.
  - A user calls `PUT`/`PATCH`/`DELETE` on audit endpoints to hide unauthorized views.
  - Concurrent requests race on `prev_hash` when appending to the hash chain.
  - Someone with direct SQL access alters or deletes an audit row.
- **Mitigation:**
  - Deleting a document (`DELETE /api/documents/:id`) sets `documents.deleted_at` and deletes `document_blobs`, **preserving** the `documents` row and all `audit_logs` rows (and recording a `delete` audit entry).
  - HTTP `PUT`/`PATCH`/`DELETE` on `/api/audit*` and `/api/documents/:id/audit` explicitly return `405 Method Not Allowed`.
  - Every `audit_logs` row stores a canonical `SHA-256` hash (`entry_hash`) chaining `prev_hash` from the prior entry ([`src/services/auditService.js`](./src/services/auditService.js)). Writes run inside serialized transactions (`BEGIN IMMEDIATE` in SQLite, `pg_advisory_xact_lock` in PostgreSQL).
  - Database triggers (`audit_logs_no_update`, `audit_logs_no_delete`) abort any SQL `UPDATE` or `DELETE` at the storage engine level.
  - `verifyAuditChain()` recomputes the full chain from `GENESIS` to detect any out-of-band tampering.
- **Verified By Test:** `G5: Audit trail records every action 1:1, survives doc deletion, rejects edits/deletes, and detects DB tampering`.

## 9. Share-Token Forwarding / Stale Share Links (G1, G2, G3)
- **Threat:** A user forwards a `/s/:token` share link to an unauthorized third party (`Charlie`), or tries to reuse the share link after `Alice` revokes access or downgrades permission.
- **Mitigation:**
  - Share tokens in [`src/routes/shares.js`](./src/routes/shares.js) are **not anonymous bearer tokens**. [`requireShareTokenAccess`](./src/middleware/authorize.js) requires an authenticated session and verifies `req.user.id === share.shared_with_user_id` (or owner), returning `403` to any other user.
  - Every request through `/api/shares/:token` checks `revoked_at IS NULL` and `permission` live in the database, so revocation and downgrades take effect immediately.
- **Verified By Test:** `G1/G2/G3 (Share Tokens): tokens are bound to recipient, enforce view/download, and fail immediately on revoke`.

## 10. Brute-Force Login, User Enumeration, CSRF & Stale Sessions
- **Threat:**
  - An attacker brute-forces passwords on `/api/auth/login` or infers valid emails from response timing.
  - A malicious third-party site triggers state-changing `POST`/`DELETE` requests using the victim's cookies.
  - A compromised device keeps an active session after the user changes their password.
- **Mitigation:**
  - [`createRateLimiter`](./src/middleware/rateLimit.js) throttles repeated login and signup attempts with HTTP `429` and `Retry-After`.
  - `POST /api/auth/login` runs `verifyPassword` against a precomputed `DUMMY_PASSWORD_HASH` when an email is unknown so timing does not leak account existence.
  - [`enforceSameOrigin`](./src/middleware/csrf.js) rejects cross-site `Origin`, `Referer`, and `Sec-Fetch-Site: cross-site` state-changing requests (`403`), paired with `HttpOnly`, `SameSite=Lax` cookies.
  - `POST /api/auth/change-password` revokes all other active sessions, and users can inspect/revoke individual sessions via `GET/DELETE /api/auth/sessions`.
- **Verified By Test:** `Security: CSRF origin protection, admin vault gating, session management, password change, and rate limiting`.

