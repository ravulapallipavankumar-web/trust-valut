# AI Engineering Log (`PROMPTS.md`)

> Note: Commit incrementally as you push to your private GitHub repository and replace each `<!-- ADD_COMMIT_URL -->` placeholder with the actual GitHub commit link.

---

### Entry 1 — 2026-12-08 — File Storage Architecture & Ephemeral Hosting (Authorization / G1)
- **What I asked the AI:** Design the file upload and storage pipeline for TrustVault so it works cleanly on free cloud hosts like Render without exposing uploaded files.
- **What the tool produced:** An initial Express + `multer.diskStorage` setup saving files into `./uploads/` and serving them back via `res.sendFile()` (and suggesting `express.static('/uploads')` for previewing).
- **What was wrong with it:**
  1. Exposing `./uploads/` via `express.static` creates a classic **G1 authorization bypass** — anyone who guesses or discovers the filename can fetch `/uploads/<file>` directly without going through server-side share checks.
  2. Free PaaS containers (like Render free tier) have **ephemeral local filesystems** that reset on sleep/redeploy, causing uploaded files to disappear while database rows remain.
- **What I did instead:** Replaced disk storage with `multer.memoryStorage()` and stored file bytes directly in a dedicated `document_blobs` database table (`BLOB` in SQLite, `BYTEA` in PostgreSQL). Every preview and download streams strictly through authenticated, authorized endpoints (`/api/documents/:id/view` and `/api/documents/:id/download`) with zero static upload paths.
- **Commit:** `<!-- ADD_COMMIT_URL -->`

---

### Entry 2 — 2026-12-08 — Document Deletion Erasing the Audit Trail (Audit Trail / G5)
- **What I asked the AI:** Implement `DELETE /api/documents/:id` for document owners and ensure the database schema stays clean with foreign keys.
- **What the tool produced:** `audit_logs.document_id REFERENCES documents(id) ON DELETE CASCADE` and a hard `DELETE FROM documents WHERE id = $1` handler.
- **What was wrong with it:** `ON DELETE CASCADE` on `audit_logs` silently **deletes every historical `upload`, `share`, `view`, `download`, and `revoke` entry** whenever an owner deletes a document — directly violating **G5** ("entries cannot be altered or removed through the app. No gaps, no edits").
- **What I did instead:** Removed `ON DELETE CASCADE` from `audit_logs.document_id`, switched `DELETE /api/documents/:id` to **soft-delete** (`documents.deleted_at = NOW()`), deleted only the binary `document_blobs` row, revoked active shares, and logged a `delete` audit entry. Also updated `requireDocumentOwnerOrAdmin(db, { allowDeleted: true })` on `/api/documents/:id/audit` so owners and admins can still inspect the full audit history of deleted documents.
- **Commit:** `<!-- ADD_COMMIT_URL -->`

---

### Entry 3 — 2026-12-08 — Audit Trail Hash-Chain Race Condition & DB-Level Immutability (Audit Trail / G5)
- **What I asked the AI:** Make the `audit_logs` table tamper-evident so silent edits or deletions are detectable.
- **What the tool produced:** An `appendAuditEntry` helper that queried `SELECT entry_hash FROM audit_logs ORDER BY seq DESC LIMIT 1`, computed the next SHA-256 hash in JS, and inserted the row using separate non-transactional queries.
- **What was wrong with it:**
  1. Under concurrent requests (e.g. two users viewing documents at the same time), both requests read the **same** `prev_hash`, producing a forked/broken hash chain.
  2. Pipe-delimited string concatenation (`${prevHash}|${title}|...`) could collide if a document title contained `|`.
  3. Without database triggers, a raw SQL `UPDATE` or `DELETE` wouldn't be blocked at the DB layer.
- **What I did instead:** Serialized audit writes using `BEGIN IMMEDIATE` in SQLite and `pg_advisory_xact_lock(98421001)` in PostgreSQL inside `db.transaction(..., { lockAudit: true })`, serialized the hash input with canonical `JSON.stringify([...])`, and added `BEFORE UPDATE` and `BEFORE DELETE` triggers in both SQLite and PostgreSQL migrations (`migrations/sqlite/001_init.sql` and `migrations/postgres/001_init.sql`).
- **Commit:** `<!-- ADD_COMMIT_URL -->`

---

### Entry 4 — 2026-12-08 — Stored XSS on View-Only Document Preview (Security / G1 & G3)
- **What I asked the AI:** Implement `GET /api/documents/:id/view` so shared users with `view` permission can preview uploaded files in the browser.
- **What the tool produced:** Serving every uploaded file with its original `req.file.mimetype` and `Content-Disposition: inline`.
- **What was wrong with it:** If an attacker uploads an `.html` or `.svg` file containing `<script>...</script>` and shares it with a colleague, serving `text/html` or `image/svg+xml` inline on the same origin executes arbitrary JavaScript in the victim's authenticated session (Stored XSS), letting the script call `/api/documents` and steal other confidential files.
- **What I did instead:** Added `resolveViewMimeType()` in `src/routes/documents.js` to force `.html`, `.svg`, `.xml`, and script MIME types to `text/plain; charset=utf-8` with `X-Content-Type-Options: nosniff`, sandboxed PDFs with `Content-Security-Policy: sandbox; default-src 'none'`, and enforced strict `script-src 'self'` Helmet CSP across the app.
- **Commit:** `<!-- ADD_COMMIT_URL -->`

---

### Entry 5 — 2026-12-08 — Duplicate `view` Audit Entries & Browser Caching After Revoke (Access Control / G2 & G5)
- **What I asked the AI:** Build the frontend Document Viewer modal and connect it to `/api/documents/:id` and `/api/documents/:id/view`.
- **What the tool produced:** Recording a `view` audit entry on `GET /api/documents/:id` (metadata) as well as `GET /api/documents/:id/view`, and omitting `Cache-Control` headers on `/view` and `/download`.
- **What was wrong with it:**
  1. Opening a document in the UI triggered **two** `view` audit entries (or wrote `view` entries just by inspecting metadata), breaking the exact 1-to-1 requirement in **G5**.
  2. Without `Cache-Control: no-store`, browsers could serve a cached `/view` or `/download` response even after the owner revoked access (**G2**).
- **What I did instead:** Separated metadata (`GET /api/documents/:id`) from content viewing (`GET /api/documents/:id/view` -> writes 1 `view` audit entry) and downloading (`GET /api/documents/:id/download` -> writes 1 `download` audit entry), and added `Cache-Control: no-store, no-cache, must-revalidate, private` headers on both content routes.
- **Commit:** `<!-- ADD_COMMIT_URL -->`

---

### Entry 6 — 2026-12-08 — Vulnerable `multer@1.x` Dependency Caught During Install (Engineering)
- **What I asked the AI:** Create `package.json` with Express, Postgres, Helmet, and Multer dependencies.
- **What the tool produced:** Pinned `multer` to `^1.4.5-lts.2`.
- **What was wrong with it:** Running `npm install` flagged `multer@1.4.5-lts.2` as deprecated with known CVEs patched in `2.x`.
- **What I did instead:** Upgraded to `multer@^2.0.0` (`npm install multer@^2.0.0`) and verified `npm audit` reported 0 vulnerabilities.
- **Commit:** `<!-- ADD_COMMIT_URL -->`

---

### Entry 7 — 2026-12-10 — Share Links Acting as Anonymous Bearer Tokens (Access Control / G1 & G2)
- **What I asked the AI:** Add shareable direct links (`/s/:token`) so owners can copy a URL for colleagues and revoke it immediately.
- **What the tool produced:** A token-lookup route `GET /api/shares/:token/view` that checked only `WHERE share_token = $1 AND revoked_at IS NULL` without verifying who was logged in.
- **What was wrong with it:** Treating `share_token` as an anonymous bearer capability violates **G1** — if Bob accidentally forwards or leaks that URL to Charlie (or someone inspects browser history), Charlie can open a confidential document that was never shared with Charlie!
- **What I did instead:** Added migration `002_share_tokens.sql` and implemented `requireShareTokenAccess()` in `src/middleware/authorize.js`, which requires an authenticated session and enforces `req.user.id === share.shared_with_user_id` (or owner) in addition to checking `revoked_at IS NULL` and `permission`, backed by automated cross-user rejection tests.
- **Commit:** `<!-- ADD_COMMIT_URL -->`

---

### Entry 8 — 2026-12-10 — Missing Brute-Force Rate Limiting, CSRF Origin Checks, and Constant-Time Login (Security)
- **What I asked the AI:** Review the auth endpoints for production security gaps before deployment.
- **What the tool produced:** Standard `POST /api/auth/login` returning early when `!user`, no rate limit on login attempts, and relying solely on `SameSite=Lax` cookies for CSRF.
- **What was wrong with it:**
  1. Skipping `scrypt` verification when an email doesn't exist creates a measurable timing side-channel for email enumeration.
  2. Unlimited login attempts allow credential stuffing.
  3. Changing a password left other logged-in sessions alive.
- **What I did instead:** Added `DUMMY_PASSWORD_HASH` constant-time padding on unknown emails, added `src/middleware/rateLimit.js` (`429` throttling), added `src/middleware/csrf.js` (`Origin`/`Referer`/`Sec-Fetch-Site` enforcement), and added session management (`/api/auth/sessions`) + automatic revocation of other sessions on password change.
- **Commit:** `<!-- ADD_COMMIT_URL -->`

