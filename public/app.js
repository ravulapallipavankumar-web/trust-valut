const state = {
  user: null,
  owned: [],
  sharedWithMe: [],
  auditData: null,
  activeShareDocId: null,
  activeViewerUrl: null,
  pendingDeepLink: parseDeepLink(window.location.pathname),
};

const $ = (id) => document.getElementById(id);

function parseDeepLink(pathname) {
  const shareMatch = /^\/s\/([A-Za-z0-9_-]{16,128})$/.exec(pathname);
  if (shareMatch) return { type: 'share', token: shareMatch[1] };

  const docMatch = /^\/documents\/([0-9a-f-]{36})$/i.exec(pathname);
  if (docMatch) return { type: 'doc', id: docMatch[1] };

  return null;
}

function showToast(message, type = 'info') {
  const el = document.createElement('div');
  el.className = `toast toast-${type}`;
  el.textContent = message;
  $('toast-container').appendChild(el);
  setTimeout(() => el.remove(), 3800);
}

async function api(url, options = {}) {
  const res = await fetch(url, {
    credentials: 'same-origin',
    ...options,
  });
  const contentType = res.headers.get('content-type') || '';
  if (contentType.includes('application/json')) {
    const data = await res.json();
    if (!res.ok) {
      const err = new Error(data.error || `Request failed (${res.status})`);
      err.status = res.status;
      throw err;
    }
    return data;
  }
  if (!res.ok) {
    const err = new Error(`Request failed (${res.status})`);
    err.status = res.status;
    throw err;
  }
  return res;
}

function formatBytes(bytes) {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function formatDate(iso) {
  try {
    return new Date(iso).toLocaleString();
  } catch {
    return iso;
  }
}

function setAuthTab(tab) {
  const isLogin = tab === 'login';
  $('tab-login').classList.toggle('active', isLogin);
  $('tab-register').classList.toggle('active', !isLogin);
  $('login-form').classList.toggle('hidden', !isLogin);
  $('register-form').classList.toggle('hidden', isLogin);
  $('login-error').classList.add('hidden');
  $('register-error').classList.add('hidden');
}

function setActiveNav(section) {
  document.querySelectorAll('.nav-btn').forEach((btn) => {
    btn.classList.toggle('active', btn.dataset.nav === section);
  });
  $('panel-owned').classList.toggle('hidden', section !== 'owned');
  $('panel-shared').classList.toggle('hidden', section !== 'shared');
  $('panel-audit').classList.toggle('hidden', section !== 'audit');
  $('panel-admin').classList.toggle('hidden', section !== 'admin');

  if (section === 'audit') {
    loadGlobalAudit();
  } else if (section === 'admin') {
    loadAdminDocuments();
  } else {
    loadDocuments();
  }
}

async function renderAppForUser(user) {
  state.user = user;
  if (!user) {
    $('auth-view').classList.remove('hidden');
    $('app-view').classList.add('hidden');
    if (state.pendingDeepLink) {
      $('deep-link-notice').textContent =
        'Sign in with your authorized account to open the requested confidential document.';
      $('deep-link-notice').classList.remove('hidden');
    } else {
      $('deep-link-notice').classList.add('hidden');
    }
    return;
  }

  $('auth-view').classList.add('hidden');
  $('app-view').classList.remove('hidden');
  $('user-name').textContent = user.name;
  $('user-email').textContent = `(${user.email})`;
  $('user-role').textContent = user.role;
  $('nav-admin-btn').classList.toggle('hidden', user.role !== 'admin');

  await Promise.all([loadDocuments(), refreshChainStatus()]);

  if (state.pendingDeepLink) {
    const link = state.pendingDeepLink;
    state.pendingDeepLink = null;
    await openDeepLink(link);
  } else {
    setActiveNav('owned');
  }
}

async function openDeepLink(link) {
  try {
    if (link.type === 'share') {
      const data = await api(`/api/shares/${link.token}`);
      await openViewer(data.document, { shareToken: link.token });
    } else if (link.type === 'doc') {
      const data = await api(`/api/documents/${link.id}`);
      await openViewer(data.document);
    }
  } catch (err) {
    showToast(err.message, 'error');
    $('viewer-modal-title').textContent = 'Access Refused';
    $('viewer-subtitle').textContent = 'Server authorization check failed';
    $('viewer-download-btn').classList.add('hidden');
    const body = $('viewer-body');
    body.innerHTML = '';
    const errP = document.createElement('p');
    errP.className = 'form-error';
    errP.textContent = err.message;
    body.appendChild(errP);
    $('viewer-modal').classList.remove('hidden');
  }
}

async function refreshChainStatus() {
  try {
    const integrity = await api('/api/audit/verify');
    $('stat-chain').textContent = integrity.valid
      ? `Verified (${integrity.totalEntries})`
      : 'Tamper Alert!';
    $('stat-chain').style.color = integrity.valid ? '#6ee7b7' : '#fca5a5';
  } catch {
    $('stat-chain').textContent = 'Unavailable';
  }
}

async function checkSession() {
  try {
    const data = await api('/api/auth/me');
    await renderAppForUser(data.user);
  } catch {
    await renderAppForUser(null);
  }
}

async function loadDocuments() {
  try {
    const data = await api('/api/documents');
    state.owned = data.owned;
    state.sharedWithMe = data.sharedWithMe;
    $('stat-owned').textContent = String(state.owned.length);
    const totalShares = state.owned.reduce((acc, d) => acc + d.activeShareCount, 0);
    $('stat-shares').textContent = String(totalShares);
    $('stat-shared').textContent = String(state.sharedWithMe.length);
    renderOwnedDocuments();
    renderSharedDocuments();
  } catch (err) {
    if (err.status === 401) {
      await renderAppForUser(null);
      return;
    }
    showToast(err.message, 'error');
  }
}

function renderOwnedDocuments() {
  const container = $('owned-list');
  const query = $('owned-search').value.trim().toLowerCase();
  const filtered = state.owned.filter(
    (d) =>
      !query ||
      d.title.toLowerCase().includes(query) ||
      d.originalFilename.toLowerCase().includes(query)
  );
  container.innerHTML = '';

  if (filtered.length === 0) {
    const empty = document.createElement('div');
    empty.className = 'empty-state';
    empty.textContent = query
      ? 'No owned documents match your search.'
      : 'No documents uploaded yet. Upload a confidential file above.';
    container.appendChild(empty);
    return;
  }

  for (const doc of filtered) {
    const card = document.createElement('div');
    card.className = 'doc-card';

    const meta = document.createElement('div');
    meta.className = 'doc-meta';

    const title = document.createElement('h3');
    title.textContent = doc.title;

    const sub = document.createElement('div');
    sub.className = 'doc-sub';
    const sharesText =
      doc.activeShareCount > 0
        ? `Shared with ${doc.activeShareCount} user${doc.activeShareCount === 1 ? '' : 's'}`
        : 'Private (not shared)';
    [
      doc.originalFilename,
      formatBytes(doc.sizeBytes),
      sharesText,
      `SHA256: ${doc.sha256Checksum.slice(0, 12)}…`,
      formatDate(doc.createdAt),
    ].forEach((part) => {
      const span = document.createElement('span');
      span.textContent = part;
      sub.appendChild(span);
    });

    meta.append(title, sub);

    const actions = document.createElement('div');
    actions.className = 'doc-actions';

    actions.append(
      makeBtn('View', 'btn btn-ghost btn-sm', () => openViewer(doc)),
      makeBtn('Download', 'btn btn-ghost btn-sm', () => downloadDoc(doc)),
      makeBtn('Share', 'btn btn-primary btn-sm', () => openShareModal(doc)),
      makeBtn('Audit', 'btn btn-ghost btn-sm', () => openDocAuditModal(doc)),
      makeBtn('Delete', 'btn btn-danger btn-sm', () => deleteDoc(doc))
    );
    card.append(meta, actions);
    container.appendChild(card);
  }
}

function renderSharedDocuments() {
  const container = $('shared-list');
  const query = $('shared-search').value.trim().toLowerCase();
  const filtered = state.sharedWithMe.filter(
    (d) =>
      !query ||
      d.title.toLowerCase().includes(query) ||
      d.originalFilename.toLowerCase().includes(query) ||
      d.ownerEmail.toLowerCase().includes(query)
  );
  container.innerHTML = '';

  if (filtered.length === 0) {
    const empty = document.createElement('div');
    empty.className = 'empty-state';
    empty.textContent = query
      ? 'No shared documents match your search.'
      : 'No documents are currently shared with you.';
    container.appendChild(empty);
    return;
  }

  for (const doc of filtered) {
    const card = document.createElement('div');
    card.className = 'doc-card';

    const meta = document.createElement('div');
    meta.className = 'doc-meta';

    const title = document.createElement('h3');
    title.textContent = `${doc.title} `;
    const permBadge = document.createElement('span');
    permBadge.className =
      doc.permission === 'download' ? 'badge badge-download' : 'badge badge-view';
    permBadge.textContent = doc.permission === 'download' ? 'Can Download' : 'View Only';
    title.appendChild(permBadge);

    const sub = document.createElement('div');
    sub.className = 'doc-sub';
    [
      `Owner: ${doc.ownerName} (${doc.ownerEmail})`,
      doc.originalFilename,
      formatBytes(doc.sizeBytes),
      `Shared: ${formatDate(doc.sharedAt)}`,
    ].forEach((part) => {
      const span = document.createElement('span');
      span.textContent = part;
      sub.appendChild(span);
    });

    meta.append(title, sub);

    const actions = document.createElement('div');
    actions.className = 'doc-actions';

    actions.appendChild(makeBtn('View', 'btn btn-primary btn-sm', () => openViewer(doc)));
    if (doc.permission === 'download') {
      actions.appendChild(makeBtn('Download', 'btn btn-ghost btn-sm', () => downloadDoc(doc)));
    }

    card.append(meta, actions);
    container.appendChild(card);
  }
}

async function loadAdminDocuments() {
  const container = $('admin-list');
  container.innerHTML = '<p class="muted">Loading vault documents...</p>';
  try {
    const data = await api('/api/documents/admin/all');
    container.innerHTML = '';
    if (data.documents.length === 0) {
      container.innerHTML = '<div class="empty-state">No documents in the vault yet.</div>';
      return;
    }
    for (const doc of data.documents) {
      const card = document.createElement('div');
      card.className = 'doc-card';

      const meta = document.createElement('div');
      meta.className = 'doc-meta';
      const title = document.createElement('h3');
      title.textContent = `${doc.title} `;
      if (doc.deletedAt) {
        const b = document.createElement('span');
        b.className = 'badge badge-danger';
        b.textContent = 'Deleted';
        title.appendChild(b);
      }

      const sub = document.createElement('div');
      sub.className = 'doc-sub';
      [
        `Owner: ${doc.ownerName} (${doc.ownerEmail})`,
        doc.originalFilename,
        formatBytes(doc.sizeBytes),
        `Active shares: ${doc.activeShareCount}`,
      ].forEach((part) => {
        const s = document.createElement('span');
        s.textContent = part;
        sub.appendChild(s);
      });
      meta.append(title, sub);

      const actions = document.createElement('div');
      actions.className = 'doc-actions';
      actions.appendChild(makeBtn('Audit', 'btn btn-ghost btn-sm', () => openDocAuditModal(doc)));
      if (!doc.deletedAt) {
        actions.appendChild(
          makeBtn('Delete', 'btn btn-danger btn-sm', async () => {
            await deleteDoc(doc);
            await loadAdminDocuments();
          })
        );
      }
      card.append(meta, actions);
      container.appendChild(card);
    }
  } catch (err) {
    container.innerHTML = '';
    showToast(err.message, 'error');
  }
}

function makeBtn(label, className, onClick) {
  const btn = document.createElement('button');
  btn.type = 'button';
  btn.className = className;
  btn.textContent = label;
  btn.addEventListener('click', onClick);
  return btn;
}

async function openShareModal(doc) {
  state.activeShareDocId = doc.id;
  $('share-modal-title').textContent = `Manage Access — ${doc.title}`;
  $('share-doc-subtitle').textContent = `Document ID: ${doc.id}`;
  $('share-email').value = '';
  $('share-permission').value = 'view';
  $('share-modal').classList.remove('hidden');
  await refreshShareList(doc.id);
}

async function refreshShareList(docId) {
  const listEl = $('share-list');
  listEl.innerHTML = '<p class="muted small">Loading shares...</p>';
  try {
    const data = await api(`/api/documents/${docId}`);
    const shares = data.document.shares || [];
    listEl.innerHTML = '';
    if (shares.length === 0) {
      listEl.innerHTML = '<p class="muted small">Not shared with anyone yet (strictly private).</p>';
      return;
    }
    for (const s of shares) {
      const row = document.createElement('div');
      row.className = 'share-row';

      const info = document.createElement('div');
      const strong = document.createElement('strong');
      strong.textContent = `${s.name} `;
      const emailSpan = document.createElement('span');
      emailSpan.className = 'muted small';
      emailSpan.textContent = `(${s.email})`;
      info.append(strong, emailSpan);

      const controls = document.createElement('div');
      controls.className = 'share-row-controls';

      const permSelect = document.createElement('select');
      permSelect.className = 'share-perm-select';
      permSelect.ariaLabel = `Permission for ${s.email}`;
      permSelect.innerHTML =
        '<option value="view">view</option><option value="download">download</option>';
      permSelect.value = s.permission;
      permSelect.addEventListener('change', async () => {
        try {
          await api(`/api/documents/${docId}/shares/${s.userId}`, {
            method: 'PATCH',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ permission: permSelect.value }),
          });
          showToast(`Updated ${s.email} to ${permSelect.value}`, 'success');
          await refreshChainStatus();
        } catch (err) {
          showToast(err.message, 'error');
          await refreshShareList(docId);
        }
      });
      controls.appendChild(permSelect);

      if (s.shareToken) {
        controls.appendChild(
          makeBtn('Copy Link', 'btn btn-ghost btn-sm', async () => {
            const url = `${window.location.origin}/s/${s.shareToken}`;
            try {
              await navigator.clipboard.writeText(url);
              showToast('Share link copied (only works for recipient until revoked)', 'success');
            } catch {
              showToast(url, 'info');
            }
          })
        );
      }

      controls.appendChild(
        makeBtn('Revoke', 'btn btn-danger btn-sm', async () => {
          try {
            await api(`/api/documents/${docId}/shares/${s.userId}`, { method: 'DELETE' });
            showToast(`Revoked access for ${s.email}`, 'success');
            await refreshShareList(docId);
            await loadDocuments();
            await refreshChainStatus();
          } catch (err) {
            showToast(err.message, 'error');
          }
        })
      );

      row.append(info, controls);
      listEl.appendChild(row);
    }
  } catch (err) {
    listEl.innerHTML = '';
    showToast(err.message, 'error');
  }
}

async function openViewer(doc, { shareToken = null } = {}) {
  closeViewerObjectUrl();
  $('viewer-modal-title').textContent = doc.title;
  $('viewer-subtitle').textContent = `${doc.originalFilename} · Permission: ${doc.permission.toUpperCase()}`;
  const dlBtn = $('viewer-download-btn');
  if (doc.permission === 'owner' || doc.permission === 'download') {
    dlBtn.classList.remove('hidden');
    dlBtn.onclick = () => downloadDoc(doc, { shareToken });
  } else {
    dlBtn.classList.add('hidden');
    dlBtn.onclick = null;
  }

  const body = $('viewer-body');
  body.innerHTML = '<p class="muted">Loading document securely from server...</p>';
  $('viewer-modal').classList.remove('hidden');

  const viewUrl = shareToken
    ? `/api/shares/${shareToken}/view`
    : `/api/documents/${doc.id}/view`;

  try {
    const res = await fetch(viewUrl, {
      credentials: 'same-origin',
      cache: 'no-store',
    });
    if (!res.ok) {
      let msg = `Access refused (${res.status})`;
      try {
        const j = await res.json();
        if (j.error) msg = j.error;
      } catch {
        // ignore
      }
      body.innerHTML = '';
      const errP = document.createElement('p');
      errP.className = 'form-error';
      errP.textContent = msg;
      body.appendChild(errP);
      loadDocuments();
      return;
    }

    const contentType = (res.headers.get('content-type') || '').toLowerCase();
    const blob = await res.blob();
    body.innerHTML = '';

    if (contentType.startsWith('text/')) {
      const text = await blob.text();
      const pre = document.createElement('pre');
      pre.className = 'viewer-pre';
      pre.textContent = text;
      body.appendChild(pre);
    } else if (contentType.startsWith('image/')) {
      const url = URL.createObjectURL(blob);
      state.activeViewerUrl = url;
      const img = document.createElement('img');
      img.className = 'viewer-img';
      img.src = url;
      img.alt = doc.title;
      body.appendChild(img);
    } else if (contentType.includes('application/pdf')) {
      const url = URL.createObjectURL(blob);
      state.activeViewerUrl = url;
      const frame = document.createElement('iframe');
      frame.className = 'viewer-frame';
      frame.src = doc.permission === 'view' ? `${url}#toolbar=0` : url;
      frame.title = doc.title;
      body.appendChild(frame);
    } else {
      const info = document.createElement('p');
      info.className = 'muted';
      info.textContent = `Binary file (${doc.mimeType}, ${formatBytes(doc.sizeBytes)}) verified and opened in view mode. ${
        doc.permission === 'view'
          ? 'Downloading is disabled for view-only access.'
          : 'Use Download to save this file.'
      }`;
      body.appendChild(info);
    }
    refreshChainStatus();
  } catch (err) {
    body.innerHTML = '';
    const errP = document.createElement('p');
    errP.className = 'form-error';
    errP.textContent = err.message;
    body.appendChild(errP);
  }
}

function closeViewerObjectUrl() {
  if (state.activeViewerUrl) {
    URL.revokeObjectURL(state.activeViewerUrl);
    state.activeViewerUrl = null;
  }
}

async function downloadDoc(doc, { shareToken = null } = {}) {
  const url = shareToken
    ? `/api/shares/${shareToken}/download`
    : `/api/documents/${doc.id}/download`;
  try {
    const res = await fetch(url, {
      credentials: 'same-origin',
      cache: 'no-store',
    });
    if (!res.ok) {
      const data = await res.json().catch(() => ({}));
      throw new Error(data.error || `Download refused (${res.status})`);
    }
    const blob = await res.blob();
    const objUrl = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = objUrl;
    a.download = doc.originalFilename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(objUrl);
    showToast(`Downloaded ${doc.originalFilename}`, 'success');
    refreshChainStatus();
  } catch (err) {
    showToast(err.message, 'error');
  }
}

async function deleteDoc(doc) {
  if (
    !confirm(
      `Delete "${doc.title}"? File bytes will be permanently removed while its audit log remains preserved.`
    )
  ) {
    return;
  }
  try {
    await api(`/api/documents/${doc.id}`, { method: 'DELETE' });
    showToast(`Deleted "${doc.title}"`, 'success');
    await Promise.all([loadDocuments(), refreshChainStatus()]);
  } catch (err) {
    showToast(err.message, 'error');
  }
}

function renderIntegrityBanner(el, integrity) {
  if (!integrity) return;
  if (integrity.valid) {
    el.className = 'integrity-banner integrity-ok';
    el.textContent = `Hash-Chain Verified: ${integrity.totalEntries} immutable audit entries · Head: ${integrity.headHash.slice(0, 16)}…`;
  } else {
    el.className = 'integrity-banner integrity-fail';
    el.textContent = `TAMPER ALERT at seq #${integrity.brokenAtSeq}: ${integrity.reason}`;
  }
}

function actionBadgeClass(action) {
  if (action === 'revoke' || action === 'delete') return 'badge badge-danger';
  if (action === 'share' || action === 'view') return 'badge badge-view';
  if (action === 'upload' || action === 'download') return 'badge badge-download';
  return 'badge badge-neutral';
}

function renderAuditRows(tbody, entries, includeDocumentCol) {
  tbody.innerHTML = '';
  if (entries.length === 0) {
    const tr = document.createElement('tr');
    const td = document.createElement('td');
    td.colSpan = includeDocumentCol ? 7 : 6;
    td.className = 'muted';
    td.textContent = 'No audit entries recorded yet.';
    tr.appendChild(td);
    tbody.appendChild(tr);
    return;
  }

  for (const e of entries) {
    const tr = document.createElement('tr');

    const tdSeq = document.createElement('td');
    tdSeq.className = 'mono';
    tdSeq.textContent = String(e.seq);

    const tdWhen = document.createElement('td');
    tdWhen.className = 'mono';
    tdWhen.textContent = e.createdAt;

    const tdActor = document.createElement('td');
    tdActor.textContent = e.actorEmail;

    const tdAction = document.createElement('td');
    const badge = document.createElement('span');
    badge.className = actionBadgeClass(e.action);
    badge.textContent = e.action;
    tdAction.appendChild(badge);

    tr.append(tdSeq, tdWhen, tdActor, tdAction);

    if (includeDocumentCol) {
      const tdDoc = document.createElement('td');
      tdDoc.textContent = e.documentTitle || (e.documentId ? e.documentId : '—');
      tr.appendChild(tdDoc);
    }

    const tdTarget = document.createElement('td');
    const targetParts = [];
    if (e.targetEmail) targetParts.push(e.targetEmail);
    if (e.permission) targetParts.push(`[${e.permission}]`);
    tdTarget.textContent = targetParts.length > 0 ? targetParts.join(' ') : '—';

    const tdHash = document.createElement('td');
    tdHash.className = 'mono';
    tdHash.title = `prev: ${e.prevHash}\nentry: ${e.entryHash}`;
    tdHash.textContent = `${e.entryHash.slice(0, 14)}…`;

    tr.append(tdTarget, tdHash);
    tbody.appendChild(tr);
  }
}

async function loadGlobalAudit() {
  try {
    const action = $('audit-action-filter').value;
    const qs = action ? `?action=${encodeURIComponent(action)}` : '';
    const data = await api(`/api/audit${qs}`);
    state.auditData = data;
    renderIntegrityBanner($('integrity-banner'), data.integrity);
    renderAuditRows($('audit-tbody'), data.entries, true);
  } catch (err) {
    showToast(err.message, 'error');
  }
}

async function openDocAuditModal(doc) {
  $('doc-audit-title').textContent = `Audit Trail — ${doc.title}`;
  $('doc-audit-subtitle').textContent = `Document ID: ${doc.id}`;
  $('doc-audit-modal').classList.remove('hidden');
  try {
    const data = await api(`/api/documents/${doc.id}/audit`);
    renderIntegrityBanner($('doc-audit-integrity'), data.integrity);
    renderAuditRows($('doc-audit-tbody'), data.entries, false);
  } catch (err) {
    showToast(err.message, 'error');
  }
}

async function openSecurityModal() {
  $('security-modal').classList.remove('hidden');
  const listEl = $('sessions-list');
  listEl.innerHTML = '<p class="muted small">Loading active sessions...</p>';
  try {
    const data = await api('/api/auth/sessions');
    listEl.innerHTML = '';
    for (const s of data.sessions) {
      const row = document.createElement('div');
      row.className = 'share-row';

      const info = document.createElement('div');
      info.innerHTML = '';
      const strong = document.createElement('strong');
      strong.textContent = s.isCurrent ? 'Current Session ' : 'Active Session ';
      const span = document.createElement('span');
      span.className = 'muted small';
      span.textContent = `Created ${formatDate(s.createdAt)} · Expires ${formatDate(s.expiresAt)}`;
      info.append(strong, span);

      row.appendChild(info);
      if (!s.isCurrent) {
        row.appendChild(
          makeBtn('Revoke', 'btn btn-danger btn-sm', async () => {
            await api(`/api/auth/sessions/${s.id}`, { method: 'DELETE' });
            showToast('Session revoked', 'success');
            await openSecurityModal();
          })
        );
      } else {
        const badge = document.createElement('span');
        badge.className = 'badge badge-download';
        badge.textContent = 'This Device';
        row.appendChild(badge);
      }
      listEl.appendChild(row);
    }
  } catch (err) {
    listEl.innerHTML = '';
    showToast(err.message, 'error');
  }
}

function updateSelectedFileUI() {
  const file = $('upload-file').files?.[0];
  $('drop-file-info').textContent = file
    ? `Selected: ${file.name} (${formatBytes(file.size)})`
    : 'Max 10 MB · Stored encrypted-in-transit inside database';
}

// Drag & Drop Upload Zone
const dropZone = $('drop-zone');
['dragenter', 'dragover'].forEach((ev) => {
  dropZone.addEventListener(ev, (e) => {
    e.preventDefault();
    dropZone.classList.add('drag-over');
  });
});
['dragleave', 'drop'].forEach((ev) => {
  dropZone.addEventListener(ev, (e) => {
    e.preventDefault();
    dropZone.classList.remove('drag-over');
  });
});
dropZone.addEventListener('drop', (e) => {
  if (e.dataTransfer?.files?.length) {
    $('upload-file').files = e.dataTransfer.files;
    updateSelectedFileUI();
  }
});
$('upload-file').addEventListener('change', updateSelectedFileUI);

// Event Wiring
$('tab-login').addEventListener('click', () => setAuthTab('login'));
$('tab-register').addEventListener('click', () => setAuthTab('register'));

$('login-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  $('login-error').classList.add('hidden');
  try {
    const data = await api('/api/auth/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        email: $('login-email').value,
        password: $('login-password').value,
      }),
    });
    await renderAppForUser(data.user);
    showToast(`Welcome back, ${data.user.name}`, 'success');
  } catch (err) {
    $('login-error').textContent = err.message;
    $('login-error').classList.remove('hidden');
  }
});

$('register-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  $('register-error').classList.add('hidden');
  try {
    const data = await api('/api/auth/register', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        name: $('reg-name').value,
        email: $('reg-email').value,
        password: $('reg-password').value,
      }),
    });
    await renderAppForUser(data.user);
    showToast('Account created securely', 'success');
  } catch (err) {
    $('register-error').textContent = err.message;
    $('register-error').classList.remove('hidden');
  }
});

$('logout-btn').addEventListener('click', async () => {
  try {
    await api('/api/auth/logout', { method: 'POST' });
  } catch {
    // ignore
  }
  await renderAppForUser(null);
});

$('security-btn').addEventListener('click', openSecurityModal);

$('change-password-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  try {
    await api('/api/auth/change-password', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        currentPassword: $('cp-current').value,
        newPassword: $('cp-new').value,
      }),
    });
    $('change-password-form').reset();
    showToast('Password updated and other sessions revoked', 'success');
    await openSecurityModal();
  } catch (err) {
    showToast(err.message, 'error');
  }
});

document.querySelectorAll('.nav-btn').forEach((btn) => {
  btn.addEventListener('click', () => setActiveNav(btn.dataset.nav));
});

$('owned-search').addEventListener('input', renderOwnedDocuments);
$('shared-search').addEventListener('input', renderSharedDocuments);

$('upload-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const fileInput = $('upload-file');
  if (!fileInput.files || fileInput.files.length === 0) return;

  const formData = new FormData();
  formData.append('file', fileInput.files[0]);
  if ($('upload-title').value.trim()) {
    formData.append('title', $('upload-title').value.trim());
  }

  $('upload-submit').disabled = true;
  try {
    await api('/api/documents', { method: 'POST', body: formData });
    $('upload-form').reset();
    updateSelectedFileUI();
    showToast('Document uploaded privately', 'success');
    await Promise.all([loadDocuments(), refreshChainStatus()]);
  } catch (err) {
    showToast(err.message, 'error');
  } finally {
    $('upload-submit').disabled = false;
  }
});

$('share-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const docId = state.activeShareDocId;
  if (!docId) return;
  try {
    await api(`/api/documents/${docId}/shares`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        email: $('share-email').value,
        permission: $('share-permission').value,
      }),
    });
    $('share-email').value = '';
    showToast('Access granted', 'success');
    await Promise.all([refreshShareList(docId), loadDocuments(), refreshChainStatus()]);
  } catch (err) {
    showToast(err.message, 'error');
  }
});

$('refresh-shared-btn').addEventListener('click', loadDocuments);
$('refresh-audit-btn').addEventListener('click', loadGlobalAudit);
$('refresh-admin-btn').addEventListener('click', loadAdminDocuments);
$('audit-action-filter').addEventListener('change', loadGlobalAudit);

$('export-audit-btn').addEventListener('click', () => {
  if (!state.auditData) {
    showToast('Load the audit trail first', 'error');
    return;
  }
  const blob = new Blob([JSON.stringify(state.auditData, null, 2)], {
    type: 'application/json',
  });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `trustvault-audit-${new Date().toISOString().slice(0, 10)}.json`;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
});

document.querySelectorAll('.modal-close').forEach((btn) => {
  btn.addEventListener('click', () => {
    const targetId = btn.dataset.close;
    $(targetId).classList.add('hidden');
    if (targetId === 'viewer-modal') {
      closeViewerObjectUrl();
      $('viewer-body').innerHTML = '';
    }
  });
});

checkSession();
