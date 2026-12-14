# TrustVault

**TrustVault** is a confidential document-sharing web application built around strict server-side authorization, immediate access revocation, and a tamper-evident append-only audit trail.

## Core Security Guarantees
- **G1 — No Unauthorized Access:** Every document is private by default. File bytes are stored in the database (`document_blobs`) rather than any public directory, and every API endpoint (including user-bound `/api/shares/:token/*` links) verifies session + ownership/share on the server.
- **G2 — Immediate Revocation:** Revoking a user's share immediately sets `revoked_at` in the database and sets `Cache-Control: no-store` on document responses. Every subsequent view, download, share link, or metadata check is refused (`403`) on the spot.
- **G3 — Permission Levels Enforced Server-Side:** `view` and `download` are separated into distinct server endpoints (`/view` vs `/download`). A `view`-only user calling `/download` directly receives `403 Forbidden`. Active `.html`/`.svg` uploads are neutralized as `text/plain` on `/view`.
- **G4 — Owners Only:** Only a document's owner (or an admin) can share, update permissions, revoke, delete, or read its audit trail.
- **G5 — Complete & Tamper-Evident Audit Trail:** Every security-relevant action (`register`, `login`, `logout`, `upload`, `share`, `revoke`, `view`, `download`, `delete`) writes exactly one SHA-256 hash-chained entry inside a serialized transaction, protected by HTTP `405` guards and database `BEFORE UPDATE` / `BEFORE DELETE` triggers.

---

## Tech Stack & Hardening
- **Backend:** Node.js (v22+), Express, Multer 2.x, Helmet (strict CSP), Cookie-Parser
- **Auth & Session Security:** Server-side `scrypt` password hashing (with constant-time rejection for unknown emails), `SHA-256` hashed 256-bit `HttpOnly` `SameSite=Lax` sessions, sliding-window login/register rate limiting (`429`), same-origin CSRF checks, and active session inspection/revocation
- **Database:** PostgreSQL (`pg`) in production via `DATABASE_URL`; built-in `node:sqlite` for local development and automated tests
- **Frontend:** Vanilla ES module web app (`public/`) with drag-and-drop upload, search, share-link deep routing (`/s/:token`, `/documents/:id`), inline permission switcher, Account & Sessions modal, Admin Vault tab, and Audit Trail JSON export
- **Tests:** 9 automated security & integration tests using `node:test` + `node:assert/strict` (`tests/trustvault.test.js`)

---

## Project Structure
```text
├── migrations/
│   ├── postgres/
│   │   ├── 001_init.sql          # PostgreSQL schema + append-only triggers
│   │   └── 002_share_tokens.sql  # User-bound revocable share tokens
│   └── sqlite/
│       ├── 001_init.sql          # SQLite schema + append-only triggers
│       └── 002_share_tokens.sql  # User-bound revocable share tokens
├── public/
│   ├── index.html
│   ├── styles.css
│   └── app.js
├── src/
│   ├── db/
│   │   ├── index.js              # Unified PostgreSQL / SQLite adapter
│   │   └── migrate.js            # Migration runner CLI
│   ├── lib/crypto.js             # scrypt, session token hashing, audit hash chain
│   ├── middleware/
│   │   ├── auth.js               # Server-side session verification
│   │   ├── authorize.js          # G1-G4 policy enforcement (ID & share-token)
│   │   ├── csrf.js               # Same-origin protection on mutations
│   │   └── rateLimit.js          # Auth brute-force throttling
│   ├── routes/
│   │   ├── auth.js
│   │   ├── documents.js
│   │   ├── shares.js
│   │   └── audit.js
│   ├── services/
│   │   ├── auditService.js
│   │   └── documentService.js
│   ├── app.js
│   └── server.js
├── tests/trustvault.test.js      # Automated G1-G5 security & integration suite
├── Dockerfile
├── render.yaml                   # Render Blueprint (Web Service + PostgreSQL)
├── THREATS.md
└── PROMPTS.md
```

---

## Running Locally

1. **Install dependencies** (Node.js 22+ required):
   ```bash
   npm install
   ```

2. **Run database migrations** (uses `./trustvault.sqlite` if `DATABASE_URL` is unset):
   ```bash
   npm run migrate
   ```

3. **Start the server**:
   ```bash
   npm start
   ```
   Open [http://localhost:3000](http://localhost:3000).

4. **Run automated security & integration tests**:
   ```bash
   npm test
   ```

---

## Deploying to Render (Free Tier + PostgreSQL)

1. Push this repository to a **private** GitHub repository (commit incrementally as you work; make it public only at/after the deadline per hackathon rules).
2. On [Render](https://render.com), choose **New → Blueprint** and connect your private GitHub repository (`render.yaml` is already configured), **or** create:
   - A **PostgreSQL** database (free plan)
   - A **Web Service** (`Build Command: npm install`, `Start Command: npm run migrate && npm start`)
3. Set environment variables on the Web Service:
   - `NODE_ENV=production`
   - `DATABASE_URL` (from your Render PostgreSQL / Neon / Supabase connection string)
   - `SESSION_SECRET` (random secret string)
4. Verify your live URL in a Private/Incognito window: register two accounts, upload a file, test `view` vs `download`, copy & open `/s/<token>`, revoke access, and verify the Audit Trail hash-chain banner.
