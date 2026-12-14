import { after, before, describe, it } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { createDb, runMigrations } from '../src/db/index.js';
import { createApp } from '../src/app.js';
import { hashPassword } from '../src/lib/crypto.js';
import { verifyAuditChain } from '../src/services/auditService.js';

class TestClient {
  constructor(baseUrl) {
    this.baseUrl = baseUrl;
    this.cookie = '';
  }

  async request(path, options = {}) {
    const headers = new Headers(options.headers || {});
    if (this.cookie) {
      headers.set('Cookie', this.cookie);
    }

    const res = await fetch(`${this.baseUrl}${path}`, {
      ...options,
      headers,
      redirect: 'manual',
    });

    const setCookie = res.headers.getSetCookie?.() || [];
    for (const raw of setCookie) {
      const pair = raw.split(';')[0];
      const [name, val] = pair.split('=');
      if (name === 'tv_session') {
        this.cookie = val ? pair : '';
      }
    }

    const contentType = res.headers.get('content-type') || '';
    let body;
    if (contentType.includes('application/json')) {
      body = await res.json();
    } else {
      body = Buffer.from(await res.arrayBuffer());
    }

    return { status: res.status, headers: res.headers, body };
  }

  json(path, method, payload) {
    return this.request(path, {
      method,
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
  }

  async upload(path, { filename, content, mimeType = 'text/plain', title }) {
    const form = new FormData();
    const blob = new Blob([content], { type: mimeType });
    form.append('file', blob, filename);
    if (title) form.append('title', title);
    return this.request(path, { method: 'POST', body: form });
  }
}

describe('TrustVault Security & Functional Guarantees (G1-G5)', () => {
  let db;
  let server;
  let baseUrl;
  let alice;
  let bob;
  let charlie;
  let adminClient;
  let aliceUser;
  let bobUser;
  let charlieUser;

  before(async () => {
    process.env.NODE_ENV = 'test';
    db = await createDb({ sqlitePath: ':memory:' });
    await runMigrations(db);

    // Seed an admin account directly in DB
    const adminId = crypto.randomUUID();
    const adminHash = await hashPassword('AdminSecret123!');
    await db.query(
      `INSERT INTO users (id, email, name, password_hash, role, created_at)
       VALUES ($1, $2, $3, $4, 'admin', $5)`,
      [adminId, 'admin@trustvault.local', 'Vault Admin', adminHash, new Date().toISOString()]
    );

    const app = createApp(db);
    await new Promise((resolve) => {
      server = app.listen(0, '127.0.0.1', () => {
        const addr = server.address();
        baseUrl = `http://127.0.0.1:${addr.port}`;
        resolve();
      });
    });

    alice = new TestClient(baseUrl);
    bob = new TestClient(baseUrl);
    charlie = new TestClient(baseUrl);
    adminClient = new TestClient(baseUrl);
  });

  after(async () => {
    if (server) {
      await new Promise((resolve) => server.close(resolve));
    }
    if (db) {
      await db.close();
    }
  });

  it('Accounts: registers users server-side, ignores client role escalation, and enforces login/logout', async () => {
    // Attempt privilege escalation via role='admin' on signup
    const regAlice = await alice.json('/api/auth/register', 'POST', {
      name: 'Alice',
      email: 'alice@example.com',
      password: 'Password123!',
      role: 'admin',
    });
    assert.equal(regAlice.status, 201);
    assert.equal(regAlice.body.user.role, 'user');
    aliceUser = regAlice.body.user;

    const regBob = await bob.json('/api/auth/register', 'POST', {
      name: 'Bob',
      email: 'bob@example.com',
      password: 'Password123!',
    });
    assert.equal(regBob.status, 201);
    bobUser = regBob.body.user;

    const regCharlie = await charlie.json('/api/auth/register', 'POST', {
      name: 'Charlie',
      email: 'charlie@example.com',
      password: 'Password123!',
    });
    assert.equal(regCharlie.status, 201);
    charlieUser = regCharlie.body.user;

    // Duplicate email rejected
    const dup = await alice.json('/api/auth/register', 'POST', {
      name: 'Alice2',
      email: 'ALICE@example.com',
      password: 'Password123!',
    });
    assert.equal(dup.status, 409);

    // Wrong password rejected
    const unauth = new TestClient(baseUrl);
    const badLogin = await unauth.json('/api/auth/login', 'POST', {
      email: 'alice@example.com',
      password: 'WrongPassword!',
    });
    assert.equal(badLogin.status, 401);

    // Unauthenticated API access rejected
    const noSession = await unauth.request('/api/documents');
    assert.equal(noSession.status, 401);

    // Logout revokes session server-side even if old cookie is replayed
    const temp = new TestClient(baseUrl);
    const loginRes = await temp.json('/api/auth/login', 'POST', {
      email: 'bob@example.com',
      password: 'Password123!',
    });
    assert.equal(loginRes.status, 200);
    const savedCookie = temp.cookie;
    assert.ok(savedCookie);

    const logoutRes = await temp.request('/api/auth/logout', { method: 'POST' });
    assert.equal(logoutRes.status, 200);

    // Replay old cookie after logout -> must be rejected
    temp.cookie = savedCookie;
    const replayRes = await temp.request('/api/auth/me');
    assert.equal(replayRes.status, 401);

    // Log in admin for later tests
    const adminLogin = await adminClient.json('/api/auth/login', 'POST', {
      email: 'admin@trustvault.local',
      password: 'AdminSecret123!',
    });
    assert.equal(adminLogin.status, 200);
    assert.equal(adminLogin.body.user.role, 'admin');
  });

  it('G1: Documents are private by default and unreachable by any unauthorized user or path trick', async () => {
    const up = await alice.upload('/api/documents', {
      filename: 'board-secrets.txt',
      content: 'TOP SECRET Q4 NUMBERS',
      title: 'Board Secrets',
    });
    assert.equal(up.status, 201);
    const docId = up.body.document.id;

    // Bob's document list does not include Alice's private document
    const bobList = await bob.request('/api/documents');
    assert.equal(bobList.status, 200);
    assert.equal(bobList.body.owned.length, 0);
    assert.equal(bobList.body.sharedWithMe.length, 0);

    // Direct metadata, view, download, audit attempts by Bob are all refused (403)
    assert.equal((await bob.request(`/api/documents/${docId}`)).status, 403);
    assert.equal((await bob.request(`/api/documents/${docId}/view`)).status, 403);
    assert.equal((await bob.request(`/api/documents/${docId}/download`)).status, 403);
    assert.equal((await bob.request(`/api/documents/${docId}/audit`)).status, 403);

    // Guessing non-existent UUID or path traversal returns 404
    const randomId = crypto.randomUUID();
    assert.equal((await bob.request(`/api/documents/${randomId}/view`)).status, 404);
    assert.equal((await bob.request('/api/documents/..%2F..%2Fpackage.json/view')).status, 404);
  });

  it('G3: Permission levels (view vs download) are strictly enforced server-side', async () => {
    const up = await alice.upload('/api/documents', {
      filename: 'contract.txt',
      content: 'CONFIDENTIAL CONTRACT TEXT',
      title: 'Vendor Contract',
    });
    assert.equal(up.status, 201);
    const docId = up.body.document.id;

    // Share with Bob at 'view' level
    const shareRes = await alice.json(`/api/documents/${docId}/shares`, 'POST', {
      email: 'bob@example.com',
      permission: 'view',
    });
    assert.equal(shareRes.status, 200);
    assert.equal(shareRes.body.share.permission, 'view');

    // Bob CAN view
    const viewRes = await bob.request(`/api/documents/${docId}/view`);
    assert.equal(viewRes.status, 200);
    assert.equal(viewRes.body.toString('utf8'), 'CONFIDENTIAL CONTRACT TEXT');
    assert.match(viewRes.headers.get('content-disposition') || '', /^inline/i);
    assert.match(viewRes.headers.get('cache-control') || '', /no-store/i);

    // Bob CANNOT download while permission is 'view'
    const dlBlocked = await bob.request(`/api/documents/${docId}/download`);
    assert.equal(dlBlocked.status, 403);

    // Upgrade Bob to 'download'
    const upgradeRes = await alice.json(`/api/documents/${docId}/shares`, 'POST', {
      email: 'bob@example.com',
      permission: 'download',
    });
    assert.equal(upgradeRes.status, 200);

    // Bob CAN download now
    const dlOk = await bob.request(`/api/documents/${docId}/download`);
    assert.equal(dlOk.status, 200);
    assert.equal(dlOk.body.toString('utf8'), 'CONFIDENTIAL CONTRACT TEXT');
    assert.match(dlOk.headers.get('content-disposition') || '', /^attachment/i);

    // Downgrade Bob back to 'view' -> download must fail immediately
    const downgradeRes = await alice.json(`/api/documents/${docId}/shares`, 'POST', {
      email: 'bob@example.com',
      permission: 'view',
    });
    assert.equal(downgradeRes.status, 200);
    const dlBlockedAgain = await bob.request(`/api/documents/${docId}/download`);
    assert.equal(dlBlockedAgain.status, 403);
  });

  it('G4: Only the document owner (or admin) can share, revoke, delete, or read its audit log', async () => {
    const up = await alice.upload('/api/documents', {
      filename: 'roadmap.txt',
      content: '2027 ROADMAP',
      title: '2027 Roadmap',
    });
    const docId = up.body.document.id;

    // Give Bob full 'download' share
    await alice.json(`/api/documents/${docId}/shares`, 'POST', {
      email: 'bob@example.com',
      permission: 'download',
    });

    // Even with 'download' permission, Bob CANNOT share with Charlie
    const bobShare = await bob.json(`/api/documents/${docId}/shares`, 'POST', {
      email: 'charlie@example.com',
      permission: 'view',
    });
    assert.equal(bobShare.status, 403);

    // Bob CANNOT revoke shares
    const bobRevoke = await bob.request(`/api/documents/${docId}/shares/${bobUser.id}`, {
      method: 'DELETE',
    });
    assert.equal(bobRevoke.status, 403);

    // Bob CANNOT delete Alice's document
    const bobDelete = await bob.request(`/api/documents/${docId}`, { method: 'DELETE' });
    assert.equal(bobDelete.status, 403);

    // Bob CANNOT view Alice's document audit log
    const bobAudit = await bob.request(`/api/documents/${docId}/audit`);
    assert.equal(bobAudit.status, 403);

    // Charlie (unshared) also gets 403 on everything
    assert.equal(
      (
        await charlie.json(`/api/documents/${docId}/shares`, 'POST', {
          email: 'charlie@example.com',
          permission: 'view',
        })
      ).status,
      403
    );

    // Admin CAN inspect the document's audit trail
    const adminAudit = await adminClient.request(`/api/documents/${docId}/audit`);
    assert.equal(adminAudit.status, 200);
    assert.ok(adminAudit.body.entries.length >= 2);
  });

  it('G2: Revoking access immediately blocks every route and listing for that user', async () => {
    const up = await alice.upload('/api/documents', {
      filename: 'payroll.txt',
      content: 'PAYROLL DATA',
      title: 'Payroll 2026',
    });
    const docId = up.body.document.id;

    await alice.json(`/api/documents/${docId}/shares`, 'POST', {
      email: 'bob@example.com',
      permission: 'download',
    });

    // Confirm Bob can view and download before revocation
    assert.equal((await bob.request(`/api/documents/${docId}/view`)).status, 200);
    assert.equal((await bob.request(`/api/documents/${docId}/download`)).status, 200);

    // Alice revokes Bob
    const revokeRes = await alice.request(`/api/documents/${docId}/shares/${bobUser.id}`, {
      method: 'DELETE',
    });
    assert.equal(revokeRes.status, 200);

    // Immediately refused on every path
    assert.equal((await bob.request(`/api/documents/${docId}`)).status, 403);
    assert.equal((await bob.request(`/api/documents/${docId}/view`)).status, 403);
    assert.equal((await bob.request(`/api/documents/${docId}/download`)).status, 403);

    // No longer in Bob's Shared With Me list
    const bobDocs = await bob.request('/api/documents');
    assert.equal(
      bobDocs.body.sharedWithMe.some((d) => d.id === docId),
      false
    );
  });

  it('Security: Active HTML/SVG uploads are neutralized as text/plain on /view to prevent Stored XSS', async () => {
    const xssPayload = '<script>alert("xss")</script>';
    const up = await alice.upload('/api/documents', {
      filename: 'evil.html',
      content: xssPayload,
      mimeType: 'text/html',
      title: 'HTML Upload',
    });
    assert.equal(up.status, 201);
    const docId = up.body.document.id;

    const viewRes = await alice.request(`/api/documents/${docId}/view`);
    assert.equal(viewRes.status, 200);
    assert.match(viewRes.headers.get('content-type') || '', /^text\/plain/i);
    assert.equal(viewRes.headers.get('x-content-type-options'), 'nosniff');
  });

  it('G1/G2/G3 (Share Tokens): tokens are bound to recipient, enforce view/download, and fail immediately on revoke', async () => {
    const up = await alice.upload('/api/documents', {
      filename: 'token-doc.txt',
      content: 'TOKEN PROTECTED CONTENT',
      title: 'Token Doc',
    });
    const docId = up.body.document.id;

    // Share with Bob at 'view' level
    const shareRes = await alice.json(`/api/documents/${docId}/shares`, 'POST', {
      email: 'bob@example.com',
      permission: 'view',
    });
    assert.equal(shareRes.status, 200);
    const token = shareRes.body.share.shareToken;
    assert.ok(token && token.length >= 16);

    // Bob can open metadata & view via share token
    assert.equal((await bob.request(`/api/shares/${token}`)).status, 200);
    const bobView = await bob.request(`/api/shares/${token}/view`);
    assert.equal(bobView.status, 200);
    assert.equal(bobView.body.toString('utf8'), 'TOKEN PROTECTED CONTENT');

    // Bob CANNOT download via share token while permission is 'view'
    assert.equal((await bob.request(`/api/shares/${token}/download`)).status, 403);

    // Charlie CANNOT use Bob's share token (not an anonymous bearer token!)
    assert.equal((await charlie.request(`/api/shares/${token}`)).status, 403);
    assert.equal((await charlie.request(`/api/shares/${token}/view`)).status, 403);
    assert.equal((await charlie.request(`/api/shares/${token}/download`)).status, 403);

    // Alice upgrades Bob via PATCH -> Bob can download via token
    const patchRes = await alice.json(`/api/documents/${docId}/shares/${bobUser.id}`, 'PATCH', {
      permission: 'download',
    });
    assert.equal(patchRes.status, 200);
    assert.equal((await bob.request(`/api/shares/${token}/download`)).status, 200);

    // Alice revokes Bob -> token immediately fails across every endpoint
    assert.equal(
      (await alice.request(`/api/documents/${docId}/shares/${bobUser.id}`, { method: 'DELETE' }))
        .status,
      200
    );
    assert.equal((await bob.request(`/api/shares/${token}`)).status, 403);
    assert.equal((await bob.request(`/api/shares/${token}/view`)).status, 403);
    assert.equal((await bob.request(`/api/shares/${token}/download`)).status, 403);
  });

  it('Security: CSRF origin protection, admin vault gating, session management, password change, and rate limiting', async () => {
    // Cross-origin state-changing request rejected
    const csrfBlocked = await alice.request('/api/documents', {
      method: 'POST',
      headers: {
        Origin: 'https://evil-attacker.example',
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({}),
    });
    assert.equal(csrfBlocked.status, 403);

    // Admin Vault overview restricted to admin role
    assert.equal((await bob.request('/api/documents/admin/all')).status, 403);
    const adminDocs = await adminClient.request('/api/documents/admin/all');
    assert.equal(adminDocs.status, 200);
    assert.ok(Array.isArray(adminDocs.body.documents));

    // Charlie opens a second session, lists sessions, and revokes it remotely
    const charlie2 = new TestClient(baseUrl);
    assert.equal(
      (
        await charlie2.json('/api/auth/login', 'POST', {
          email: 'charlie@example.com',
          password: 'Password123!',
        })
      ).status,
      200
    );
    const sessList = await charlie.request('/api/auth/sessions');
    assert.equal(sessList.status, 200);
    assert.ok(sessList.body.sessions.length >= 2);
    const otherSession = sessList.body.sessions.find((s) => !s.isCurrent);
    assert.ok(otherSession);
    assert.equal(
      (await charlie.request(`/api/auth/sessions/${otherSession.id}`, { method: 'DELETE' })).status,
      200
    );
    assert.equal((await charlie2.request('/api/auth/me')).status, 401);

    // Password change revokes other active sessions
    const charlie3 = new TestClient(baseUrl);
    await charlie3.json('/api/auth/login', 'POST', {
      email: 'charlie@example.com',
      password: 'Password123!',
    });
    const cpRes = await charlie.json('/api/auth/change-password', 'POST', {
      currentPassword: 'Password123!',
      newPassword: 'NewPassword456!',
    });
    assert.equal(cpRes.status, 200);
    assert.equal((await charlie3.request('/api/auth/me')).status, 401);

    // Rate limiting returns 429 after max failed login attempts
    const rlDb = await createDb({ sqlitePath: ':memory:' });
    await runMigrations(rlDb);
    const rlApp = createApp(rlDb, { loginRateLimitMax: 2, rateLimitWindowMs: 60000 });
    const rlServer = await new Promise((resolve) => {
      const s = rlApp.listen(0, '127.0.0.1', () => resolve(s));
    });
    try {
      const rlClient = new TestClient(`http://127.0.0.1:${rlServer.address().port}`);
      assert.equal(
        (await rlClient.json('/api/auth/login', 'POST', { email: 'x@y.com', password: 'bad' }))
          .status,
        401
      );
      assert.equal(
        (await rlClient.json('/api/auth/login', 'POST', { email: 'x@y.com', password: 'bad' }))
          .status,
        401
      );
      const blocked = await rlClient.json('/api/auth/login', 'POST', {
        email: 'x@y.com',
        password: 'bad',
      });
      assert.equal(blocked.status, 429);
    } finally {
      await new Promise((resolve) => rlServer.close(resolve));
      await rlDb.close();
    }
  });

  it('G5: Audit trail records every action 1:1, survives doc deletion, rejects edits/deletes, and detects DB tampering', async () => {
    const up = await alice.upload('/api/documents', {
      filename: 'audit-target.txt',
      content: 'AUDIT ME',
      title: 'Audit Target',
    });
    const docId = up.body.document.id;

    await alice.json(`/api/documents/${docId}/shares`, 'POST', {
      email: 'bob@example.com',
      permission: 'download',
    });
    await bob.request(`/api/documents/${docId}/view`);
    await bob.request(`/api/documents/${docId}/download`);
    await alice.request(`/api/documents/${docId}/shares/${bobUser.id}`, {
      method: 'DELETE',
    });
    await alice.request(`/api/documents/${docId}`, { method: 'DELETE' });

    // Deleted document content is gone & unreachable
    assert.equal((await alice.request(`/api/documents/${docId}/view`)).status, 404);

    // Owner can STILL read the full preserved audit trail for the deleted document
    const docAudit = await alice.request(`/api/documents/${docId}/audit`);
    assert.equal(docAudit.status, 200);
    assert.equal(docAudit.body.integrity.valid, true);

    const actionsChronological = docAudit.body.entries
      .slice()
      .reverse()
      .map((e) => e.action);
    assert.deepEqual(actionsChronological, [
      'upload',
      'share',
      'view',
      'download',
      'revoke',
      'delete',
    ]);

    // Bob cannot view Alice's audit logs via global /api/audit
    const bobGlobalAudit = await bob.request(`/api/audit?documentId=${docId}`);
    assert.equal(bobGlobalAudit.status, 403);

    // HTTP edits/deletes on audit trail are explicitly refused (405)
    const firstEntryId = docAudit.body.entries[0].id;
    assert.equal((await alice.request('/api/audit', { method: 'DELETE' })).status, 405);
    assert.equal(
      (await alice.json(`/api/audit/${firstEntryId}`, 'PATCH', { action: 'view' })).status,
      405
    );
    assert.equal(
      (await alice.request(`/api/documents/${docId}/audit`, { method: 'DELETE' })).status,
      405
    );

    // Database triggers block SQL UPDATE / DELETE directly
    await assert.rejects(
      () => db.query("UPDATE audit_logs SET action = 'view' WHERE id = $1", [firstEntryId]),
      /append-only/i
    );
    await assert.rejects(
      () => db.query('DELETE FROM audit_logs WHERE id = $1', [firstEntryId]),
      /append-only/i
    );

    // Verify hash chain catches tampering if triggers were ever bypassed by a rogue DBA
    await db.exec('DROP TRIGGER audit_logs_no_update;');
    await db.query("UPDATE audit_logs SET actor_email = 'tampered@evil.com' WHERE seq = 1");
    const checkAfterTamper = await verifyAuditChain(db);
    assert.equal(checkAfterTamper.valid, false);
    assert.equal(checkAfterTamper.brokenAtSeq, 1);
  });
});
