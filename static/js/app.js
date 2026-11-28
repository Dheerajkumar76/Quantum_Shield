/**
 * QuantumShield Client-Side Application Logic
 * Orchestrates API interactions, cryptographic visualization, actor switching,
 * live attack simulation, benchmarking, and encrypted messaging.
 */

const AppState = {
  activeUser: null,
  users: {},
  corpusFiles: [],
  selectedProfile: 'post-quantum',
  activeTab: 'transfer',
  latestBenchmarks: null,
  pollInterval: null,
  transfers: {},
  // Passwords are kept only in this tab's memory, never in localStorage.
  passwords: {},
};

// ==============================================================================
// Password handling (keys are sealed server-side with the user's password)
// ==============================================================================

let _passwordResolver = null;

function resolvePasswordModal(value) {
  const modal = document.getElementById('password-modal');
  if (modal) modal.classList.remove('active');
  const r = _passwordResolver;
  _passwordResolver = null;
  if (r) r(value);
}

function askPassword(userId, reason) {
  return new Promise(resolve => {
    _passwordResolver = resolve;
    const modal = document.getElementById('password-modal');
    const text = document.getElementById('password-modal-text');
    const input = document.getElementById('password-modal-input');
    text.textContent = `Enter the password for "${userId}" to ${reason}.`;
    input.value = '';
    modal.classList.add('active');
    setTimeout(() => input.focus(), 50);
  });
}

async function getPassword(userId, reason) {
  if (AppState.passwords[userId]) return AppState.passwords[userId];
  const pw = await askPassword(userId, reason);
  if (!pw) return null;
  if (document.getElementById('password-modal-remember')?.checked) {
    AppState.passwords[userId] = pw;
  }
  return pw;
}

function forgetPassword(userId) {
  delete AppState.passwords[userId];
}

// POST a FormData that needs userId's password; re-prompts once on 401.
async function postWithPassword(url, formData, userId, reason) {
  for (let attempt = 0; attempt < 2; attempt++) {
    const pw = await getPassword(userId, reason);
    if (!pw) throw new Error('Cancelled: password required');
    formData.set('password', pw);
    const res = await fetch(url, { method: 'POST', body: formData });
    if (res.status === 401) {
      forgetPassword(userId);
      if (attempt === 0) continue;
    }
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.detail || `Request failed (${res.status})`);
    return data;
  }
  throw new Error('Wrong password');
}

function profileTagClass(profile) {
  return profile === 'classical' ? 'classical' : profile === 'hybrid' ? 'hybrid' : 'pq';
}

// ==============================================================================
// Initialization & Startup
// ==============================================================================

document.addEventListener('DOMContentLoaded', async () => {
  setupTabNavigation();
  setupActorSwitcher();
  setupProfileSelector();
  setupForms();
  setupIdentityForm();
  
  await loadSystemStatus();
  await refreshUsers();
  await loadCorpusFiles();
  await refreshTransfers();
  await loadLatestBenchmarks();
  await loadSecurityAuditLogs();

  // Poll for inbox & messages every 4 seconds
  AppState.pollInterval = setInterval(async () => {
    if (AppState.activeTab === 'transfer') await refreshTransfers();
    if (AppState.activeTab === 'messaging') await refreshMessages();
  }, 4000);
});

// ==============================================================================
// Tab Navigation & Actor Switcher
// ==============================================================================

function setupTabNavigation() {
  const tabs = document.querySelectorAll('.tab-btn');
  tabs.forEach(tab => {
    tab.addEventListener('click', () => {
      const target = tab.dataset.tab;
      switchTab(target);
    });
  });
}

function switchTab(targetTab) {
  AppState.activeTab = targetTab;
  document.querySelectorAll('.tab-btn').forEach(btn => {
    btn.classList.toggle('active', btn.dataset.tab === targetTab);
  });
  document.querySelectorAll('.tab-content').forEach(content => {
    content.classList.toggle('active', content.id === `tab-${targetTab}`);
  });

  if (targetTab === 'benchmark' && AppState.latestBenchmarks) {
    renderBenchmarkCharts(AppState.latestBenchmarks);
  }
  if (targetTab === 'messaging') {
    refreshMessages();
  }
}

function setupActorSwitcher() {
  const select = document.getElementById('active-user-select');
  if (select) select.addEventListener('change', () => {
    AppState.activeUser = select.value || null;
    onActorChanged();
  });
}

function onActorChanged() {
  const u = AppState.users[AppState.activeUser];
  const userDisplayEl = document.getElementById('current-actor-display');
  if (userDisplayEl && u) {
    userDisplayEl.textContent = `${u.display_name} (${u.profile.toUpperCase()})`;
  }
  // Keys are bound to one suite, so the active identity decides the profile.
  if (u) selectProfileCard(u.profile);
  
  // Update recipient dropdown in transfer form
  updateRecipientDropdown();
  refreshTransfers();
  if (AppState.activeTab === 'messaging') refreshMessages();
}

function selectProfileCard(profile) {
  document.querySelectorAll('.profile-card').forEach(c => {
    c.classList.toggle('selected', c.dataset.profile === profile);
  });
  AppState.selectedProfile = profile;
}

function setupProfileSelector() {
  const cards = document.querySelectorAll('.profile-card');
  cards.forEach(card => {
    card.addEventListener('click', () => {
      const u = AppState.users[AppState.activeUser];
      if (u && u.profile !== card.dataset.profile) {
        alert(`${u.user_id}'s keys use the ${u.profile} suite. Switch to (or create) an identity with the ${card.dataset.profile} suite to use it.`);
        return;
      }
      selectProfileCard(card.dataset.profile);
    });
  });
  const lockBtn = document.getElementById('btn-lock-keys');
  if (lockBtn) lockBtn.addEventListener('click', () => {
    AppState.passwords = {};
    if (AppState.activeTab === 'messaging') refreshMessages();
  });
  const pwForm = document.getElementById('password-modal-form');
  if (pwForm) pwForm.addEventListener('submit', e => {
    e.preventDefault();
    resolvePasswordModal(document.getElementById('password-modal-input').value);
  });
}

function setupIdentityForm() {
  const form = document.getElementById('create-identity-form');
  if (!form) return;
  form.addEventListener('submit', async e => {
    e.preventDefault();
    const status = document.getElementById('create-identity-status');
    const fd = new FormData();
    const userId = document.getElementById('new-user-id').value.trim();
    fd.append('user_id', userId);
    fd.append('display_name', document.getElementById('new-display-name').value.trim());
    fd.append('profile', document.getElementById('new-profile').value);
    fd.append('password', document.getElementById('new-password').value);
    status.style.color = '#00f2fe';
    status.textContent = 'Generating keys...';
    try {
      const res = await fetch('/api/users/generate', { method: 'POST', body: fd });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || 'Failed');
      status.style.color = '#34d399';
      status.textContent = `Created ${data.user_id} (${data.profile}).`;
      form.reset();
      AppState.activeUser = data.user_id;
      await refreshUsers();
      await loadSecurityAuditLogs();
    } catch (err) {
      status.style.color = '#ef4444';
      status.textContent = err.message;
    }
  });
}

// ==============================================================================
// Data Fetching & Sync
// ==============================================================================

async function loadSystemStatus() {
  try {
    const res = await fetch('/api/status');
    const data = await res.json();
    const statusPill = document.getElementById('system-status-pill');
    if (statusPill) {
      statusPill.textContent = 'FIPS 203 & 204 Active';
      statusPill.style.display = 'inline-block';
    }
  } catch (err) {
    console.error('Failed to load system status:', err);
  }
}

async function refreshUsers() {
  try {
    const res = await fetch('/api/users');
    const list = await res.json();
    AppState.users = {};
    list.forEach(u => AppState.users[u.user_id] = u);
    const activeSelect = document.getElementById('active-user-select');
    if (activeSelect) {
      activeSelect.innerHTML = list.length === 0
        ? '<option value="">(create an identity first)</option>'
        : list.map(u =>
            `<option value="${escapeHtml(u.user_id)}">${escapeHtml(u.display_name)} (${escapeHtml(u.profile)}${u.client_managed ? ', client app' : ''})</option>`
          ).join('');
      if (AppState.activeUser && AppState.users[AppState.activeUser]) {
        activeSelect.value = AppState.activeUser;
      } else {
        AppState.activeUser = list[0]?.user_id || null;
        activeSelect.value = AppState.activeUser || '';
      }
    }
    renderUserDirectory(list);
    updateRecipientDropdown();
    onActorChanged();
  } catch (err) {
    console.error('Failed to fetch users:', err);
  }
}

function updateRecipientDropdown() {
  const select = document.getElementById('transfer-recipient-select');
  const msgSelect = document.getElementById('message-recipient-select');
  if (!select) return;

  const current = AppState.activeUser;
  const me = AppState.users[current];
  let optionsHtml = '';
  // Only identities using the same suite can exchange packages.
  Object.values(AppState.users).forEach(u => {
    if (u.user_id !== current && (!me || u.profile === me.profile)) {
      optionsHtml += `<option value="${escapeHtml(u.user_id)}">${escapeHtml(u.display_name)} (${escapeHtml(u.profile)})</option>`;
    }
  });
  if (!optionsHtml) optionsHtml = '<option value="">(no other identity with the same suite)</option>';

  select.innerHTML = optionsHtml;
  if (msgSelect) msgSelect.innerHTML = optionsHtml;
}

async function loadCorpusFiles() {
  try {
    const res = await fetch('/api/corpus');
    AppState.corpusFiles = await res.json();
    const select = document.getElementById('transfer-corpus-select');
    if (!select) return;

    let html = '<option value="">-- Choose from Synthetic Test Corpus --</option>';
    AppState.corpusFiles.forEach(f => {
      html += `<option value="${escapeHtml(f.filename)}">${escapeHtml(f.filename)} (${escapeHtml(f.size_formatted)}) - ${escapeHtml(f.description)}</option>`;
    });
    select.innerHTML = html;
  } catch (err) {
    console.error('Failed to load corpus files:', err);
  }
}

// ==============================================================================
// File Transfer Workflow
// ==============================================================================

function setupForms() {
  // Transfer Form
  const transferForm = document.getElementById('file-transfer-form');
  if (transferForm) {
    transferForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      await handleFileTransfer();
    });
  }

  // Live Attack Form
  const attackBtn = document.getElementById('btn-execute-attack');
  if (attackBtn) {
    attackBtn.addEventListener('click', async () => {
      await handleExecuteAttack();
    });
  }

  // Run Benchmark Button
  const benchBtn = document.getElementById('btn-run-benchmark');
  if (benchBtn) {
    benchBtn.addEventListener('click', async () => {
      await handleRunBenchmark();
    });
  }

  // Algorithm sweep only
  const algoBtn = document.getElementById('btn-run-algorithm-sweep');
  if (algoBtn) {
    algoBtn.addEventListener('click', async () => {
      algoBtn.disabled = true;
      algoBtn.textContent = 'Running sweep...';
      try {
        const fd = new FormData();
        fd.append('iterations', '200');
        const res = await fetch('/api/benchmarks/algorithms', { method: 'POST', body: fd });
        const data = await res.json();
        if (!res.ok) throw new Error(data.detail || 'Sweep failed');
        renderAlgorithmComparison(data);
      } catch (err) {
        alert(`Algorithm sweep failed: ${err.message}`);
      } finally {
        algoBtn.disabled = false;
        algoBtn.textContent = 'Run Algorithm Sweep (~20 s)';
      }
    });
  }

  // Run Security Tests Button
  const secBtn = document.getElementById('btn-run-security-suite');
  if (secBtn) {
    secBtn.addEventListener('click', async () => {
      await handleRunSecuritySuite();
    });
  }

  // Messaging Form
  const msgForm = document.getElementById('chat-form');
  if (msgForm) {
    msgForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      await handleSendMessage();
    });
  }
}

async function handleFileTransfer() {
  const recipientId = document.getElementById('transfer-recipient-select').value;
  const corpusFilename = document.getElementById('transfer-corpus-select').value;
  const fileInput = document.getElementById('transfer-custom-file');
  const me = AppState.users[AppState.activeUser];
  const profile = me ? me.profile : AppState.selectedProfile;
  const statusEl = document.getElementById('transfer-status-log');

  if (!recipientId) {
    alert('Please select a recipient.');
    return;
  }
  if (!corpusFilename && (!fileInput.files || fileInput.files.length === 0)) {
    alert('Please choose either a corpus file or upload a file.');
    return;
  }

  const formData = new FormData();
  formData.append('sender_id', AppState.activeUser);
  formData.append('recipient_id', recipientId);
  formData.append('profile', profile);

  if (fileInput.files && fileInput.files.length > 0) {
    formData.append('custom_file', fileInput.files[0]);
  } else {
    formData.append('corpus_filename', corpusFilename);
  }

  if (statusEl) {
    statusEl.innerHTML = '<span style="color:#00f2fe;">[1/4] Generating fresh 256-bit DEK & encrypting chunks (AES-256-GCM)...</span><br>' +
                         '<span style="color:#a78bfa;">[2/4] Encapsulating shared secret via ' + profile.toUpperCase() + ' KEM...</span><br>' +
                         '<span style="color:#34d399;">[3/4] Deriving KEK via HKDF-SHA-256 & signing canonical manifest...</span>';
  }

  try {
    const data = await postWithPassword('/api/transfers/encrypt-and-send', formData,
                                        AppState.activeUser, 'sign and send this file');

    if (statusEl) {
      statusEl.innerHTML += `<br><span style="color:#10b981; font-weight:700;">[COMPLETE] Transfer Package ${data.package_id.substring(0, 8)}... created in ${data.encryption_duration_ms} ms!</span>`;
    }

    // Render Package Inspector
    renderPackageInspector(data.package);
    await refreshTransfers();
    await loadSecurityAuditLogs();
  } catch (err) {
    if (statusEl) {
      statusEl.innerHTML += `<br><span style="color:#ef4444;">[ERROR] ${escapeHtml(err.message)}</span>`;
    }
  }
}

function renderPackageInspector(preview) {
  const inspector = document.getElementById('package-inspector-card');
  const codeEl = document.getElementById('package-inspector-code');
  if (!inspector || !codeEl) return;

  inspector.style.display = 'block';
  const summary = {
    package_id: preview.package_id,
    manifest: preview.manifest,
    kem_ciphertext_preview: preview.kem_ciphertext_hex.substring(0, 48) + '... (' + (preview.kem_ciphertext_hex.length / 2) + ' bytes)',
    wrapped_dek: preview.wrapped_dek,
    encrypted_header_bytes: preview.encrypted_header.ciphertext_hex.length / 2,
    signature_preview: preview.signature_hex.substring(0, 48) + '... (' + (preview.signature_hex.length / 2) + ' bytes)',
    chunks_count: preview.chunk_count,
    first_chunk_preview: preview.first_chunk,
  };
  codeEl.textContent = JSON.stringify(summary, null, 2);
}

async function inspectPackage(packageId) {
  try {
    const res = await fetch(`/api/transfers/${encodeURIComponent(packageId)}`);
    if (!res.ok) throw new Error('Package not found');
    renderPackageInspector(await res.json());
  } catch (err) {
    alert(err.message);
  }
}

function formatBytes(n) {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / (1024 * 1024)).toFixed(2)} MB`;
}

async function refreshTransfers() {
  try {
    const res = await fetch('/api/transfers');
    const transfers = await res.json();
    AppState.transfers = {};
    transfers.forEach(t => AppState.transfers[t.package_id] = t);
    renderTransferLists(transfers);
    updateAttackPackageDropdown(transfers);
  } catch (err) {
    console.error('Failed to refresh transfers:', err);
  }
}

function renderTransferLists(transfers) {
  const inboxListEl = document.getElementById('transfer-inbox-list');
  const outboxListEl = document.getElementById('transfer-outbox-list');
  if (!inboxListEl) return;

  const active = AppState.activeUser;
  const inboxItems = transfers.filter(t => t.recipient_id === active);
  const outboxItems = transfers.filter(t => t.sender_id === active);

  // Render Inbox
  if (inboxItems.length === 0) {
    inboxListEl.innerHTML = '<div style="color:var(--text-dim); padding:20px 0; text-align:center;">No pending packages for ' + escapeHtml(active || '-') + '.</div>';
  } else {
    inboxListEl.innerHTML = inboxItems.map(t => {
      const m = t.manifest;
      return `
        <div class="transfer-item">
          <div class="transfer-info">
            <div class="transfer-file-icon">
              <svg width="20" height="20" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24"><path d="M13 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V9z"></path><polyline points="13 2 13 9 20 9"></polyline></svg>
            </div>
            <div class="transfer-details">
              <h4>Encrypted file <span style="font-size:11px; color:var(--text-dim);">${escapeHtml(t.package_id.substring(0, 8))}</span></h4>
              <div class="transfer-meta">
                <span>From: <strong style="color:#bae6fd;">${escapeHtml(t.sender_id)}</strong></span>
                <span>Profile: <span class="profile-tag ${profileTagClass(t.profile)}">${escapeHtml(t.profile.toUpperCase())}</span></span>
                <span>Package: ${formatBytes(t.package_size_bytes)}</span>
                <span>Chunks: ${Number(m.chunks.chunk_count)}</span>
              </div>
            </div>
          </div>
          <div class="transfer-actions">
            <button class="btn btn-primary btn-sm" data-decrypt="${escapeHtml(t.package_id)}">
              <svg width="14" height="14" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24"><rect x="3" y="11" width="18" height="11" rx="2" ry="2"></rect><path d="M7 11V7a5 5 0 0 1 10 0v4"></path></svg>
              Verify & Decrypt
            </button>
            <button class="btn btn-outline btn-sm" data-inspect="${escapeHtml(t.package_id)}">
              Inspect
            </button>
          </div>
        </div>
      `;
    }).join('');
    inboxListEl.querySelectorAll('[data-decrypt]').forEach(b =>
      b.addEventListener('click', () => decryptPackage(b.dataset.decrypt)));
    inboxListEl.querySelectorAll('[data-inspect]').forEach(b =>
      b.addEventListener('click', () => inspectPackage(b.dataset.inspect)));
  }

  // Render Outbox
  if (outboxListEl) {
    if (outboxItems.length === 0) {
      outboxListEl.innerHTML = '<div style="color:var(--text-dim); padding:10px 0;">No sent transfers yet.</div>';
    } else {
      outboxListEl.innerHTML = outboxItems.map(t => {
        const m = t.manifest;
        return `
          <div class="transfer-item" style="padding:10px 14px; margin-bottom:8px;">
            <div class="transfer-details">
              <div style="font-weight:600; font-size:13px;">Package ${escapeHtml(t.package_id.substring(0, 8))} &rarr; <span style="color:#d8b4fe;">${escapeHtml(t.recipient_id)}</span></div>
              <div style="font-size:11px; color:var(--text-dim);">Profile: ${escapeHtml(t.profile)} | ${formatBytes(t.package_size_bytes)} on the wire</div>
            </div>
            <span class="badge-fips">Ciphertext Stored</span>
          </div>
        `;
      }).join('');
    }
  }
}

async function decryptPackage(packageId) {
  const formData = new FormData();
  formData.append('active_user_id', AppState.activeUser);

  try {
    const data = await postWithPassword(`/api/transfers/${encodeURIComponent(packageId)}/decrypt`, formData,
                                        AppState.activeUser, 'decrypt this package');

    // Show modal with recovered file preview and cryptographic confirmation
    showDecryptedModal(data);
    await loadSecurityAuditLogs();
  } catch (err) {
    alert(`Decryption Rejected: ${err.message}`);
  }
}

function showDecryptedModal(data) {
  const modal = document.getElementById('decrypted-modal');
  const detailsEl = document.getElementById('modal-decrypt-details');
  const downloadLink = document.getElementById('modal-download-btn');
  if (!modal || !detailsEl) return;

  detailsEl.innerHTML = `
    <div style="margin-bottom:16px;">
      <div style="font-size:16px; font-weight:700; color:#34d399; margin-bottom:4px;">
        &#10004; ${escapeHtml(data.manifest.algorithms.signature)} Signature Verified & Plaintext Authenticated!
      </div>
      <div style="font-size:13px; color:var(--text-muted);">
        Package was decapsulated with recipient private key and AES-256-GCM chunk tags verified in <strong>${data.decryption_duration_ms} ms</strong>.
      </div>
    </div>
    <table class="benchmark-table" style="margin-bottom:16px;">
      <tr><th>Filename (from encrypted header)</th><td>${escapeHtml(data.filename)}</td></tr>
      <tr><th>Recovered Size</th><td>${Number(data.original_size)} bytes (${(data.original_size/1024).toFixed(2)} KB)</td></tr>
      <tr><th>SHA-256 Digest</th><td class="num-cell" style="color:#38bdf8; font-size:11px;">${escapeHtml(data.sha256)}</td></tr>
      <tr><th>Sender Identity</th><td>${escapeHtml(data.manifest.sender.user_id)} (${escapeHtml(data.manifest.sender.sig_fingerprint)})</td></tr>
      <tr><th>Algorithms Used</th><td>${escapeHtml(data.manifest.algorithms.key_exchange)} + ${escapeHtml(data.manifest.algorithms.signature)} + ${escapeHtml(data.manifest.algorithms.aead)}</td></tr>
    </table>
  `;

  if (downloadLink) {
    // Always download as an opaque binary blob (never render attacker-chosen MIME types).
    downloadLink.href = `data:application/octet-stream;base64,${data.file_base64}`;
    downloadLink.download = data.filename;
  }

  modal.classList.add('active');
}

function closeDecryptedModal() {
  const modal = document.getElementById('decrypted-modal');
  if (modal) modal.classList.remove('active');
}

// ==============================================================================
// Live Attack & Tamper Studio
// ==============================================================================

function updateAttackPackageDropdown(transfers) {
  const select = document.getElementById('attack-package-select');
  if (!select) return;

  if (transfers.length === 0) {
    select.innerHTML = '<option value="">-- No packages available (send a file first) --</option>';
    return;
  }

  let html = '';
  transfers.forEach(t => {
    html += `<option value="${escapeHtml(t.package_id)}">[${escapeHtml(t.profile.toUpperCase())}] ${escapeHtml(t.package_id.substring(0, 8))} (${escapeHtml(t.sender_id)} &rarr; ${escapeHtml(t.recipient_id)}, ${Number(t.manifest.chunks.chunk_count)} chunks)</option>`;
  });
  select.innerHTML = html;
}

async function handleExecuteAttack() {
  const packageId = document.getElementById('attack-package-select').value;
  const attackType = document.getElementById('attack-type-select').value;
  const logTerminal = document.getElementById('attack-results-terminal');

  if (!packageId) {
    alert('Please select a transfer package to attack.');
    return;
  }

  const target = AppState.transfers[packageId];
  const formData = new FormData();
  formData.append('package_id', packageId);
  formData.append('attack_type', attackType);

  if (logTerminal) {
    logTerminal.innerHTML += `<div class="log-entry"><span class="log-time">[${new Date().toLocaleTimeString()}]</span> <span class="log-msg" style="color:#f59e0b;">&gt; Injecting adversarial mutation: ${attackType}...</span></div>`;
  }

  try {
    // The legitimate recipient's keys are needed to show that THEY reject the mutation.
    const result = await postWithPassword('/api/transfers/tamper-attack-simulation', formData,
                                          target.recipient_id, `run the attack demo against ${target.recipient_id}'s package`);

    if (result.tamper_detected) {
      logTerminal.innerHTML += `
        <div class="log-entry">
          <span class="log-time">[${new Date().toLocaleTimeString()}]</span>
          <span class="log-event DEFENDED">[DEFENDED]</span>
          <span class="log-msg" style="color:#34d399;">${escapeHtml(result.mutation)}</span>
        </div>
        <div class="log-entry">
          <span class="log-time">[${new Date().toLocaleTimeString()}]</span>
          <span class="log-event BLOCKED">[BLOCKED IN ${result.verification_duration_ms}ms]</span>
          <span class="log-msg" style="color:#f87171;">Barrier: ${escapeHtml(result.exception_type)} &mdash; ${escapeHtml(result.rejection_reason)}</span>
        </div>
      `;
    } else {
      logTerminal.innerHTML += `
        <div class="log-entry">
          <span class="log-time">[${new Date().toLocaleTimeString()}]</span>
          <span class="log-event ERROR">[VULNERABILITY]</span>
          <span class="log-msg" style="color:#ef4444;">${escapeHtml(result.message)}</span>
        </div>
      `;
    }
    logTerminal.scrollTop = logTerminal.scrollHeight;
    await loadSecurityAuditLogs();
  } catch (err) {
    console.error('Attack execution failed:', err);
    if (logTerminal) logTerminal.innerHTML += `<div class="log-entry"><span class="log-event ERROR">[ERROR]</span> <span class="log-msg">${escapeHtml(err.message)}</span></div>`;
  }
}

async function handleRunSecuritySuite() {
  const profile = AppState.selectedProfile;
  const btn = document.getElementById('btn-run-security-suite');
  const resultsContainer = document.getElementById('security-suite-results');

  if (btn) btn.disabled = true;
  if (resultsContainer) {
    resultsContainer.innerHTML = '<div style="color:#00f2fe; padding:20px 0;">Running active security test matrix...</div>';
  }

  const formData = new FormData();
  formData.append('profile', profile);

  try {
    const res = await fetch('/api/security/run-tests', {
      method: 'POST',
      body: formData,
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.detail || 'Security suite failed');

    let tableHtml = `
      <div style="margin-bottom:10px; font-size:13px; color:${data.all_passed ? '#34d399' : '#f87171'};">
        ${Number(data.passed_tests)}/${Number(data.total_tests)} tests passed for profile <strong>${escapeHtml(data.profile_evaluated)}</strong>
      </div>
      <table class="benchmark-table">
        <thead>
          <tr>
            <th>ID</th>
            <th>Attack Vector / Test Name</th>
            <th>Threat Model</th>
            <th>Latency</th>
            <th>Security Status</th>
          </tr>
        </thead>
        <tbody>
    `;

    data.results.forEach(r => {
      tableHtml += `
        <tr>
          <td class="num-cell" style="color:#38bdf8;">${escapeHtml(r.test_id)}</td>
          <td><strong>${escapeHtml(r.name)}</strong><br><span style="font-size:11px; color:var(--text-dim);">${escapeHtml(r.expected_outcome)}</span><br><span style="font-size:11px; color:var(--text-muted);">Observed: ${escapeHtml(r.actual_outcome)}</span></td>
          <td style="font-size:12px; color:var(--text-muted);">${escapeHtml(r.threat_model)}</td>
          <td class="num-cell">${Number(r.duration_ms)} ms</td>
          <td><span class="badge-fips" style="background:${r.status === 'PASSED' ? 'rgba(16,185,129,0.2)' : 'rgba(239,68,68,0.2)'}; color:${r.status === 'PASSED' ? '#34d399' : '#f87171'};">${escapeHtml(r.status)}</span></td>
        </tr>
      `;
    });

    tableHtml += `</tbody></table>`;
    resultsContainer.innerHTML = tableHtml;
    await loadSecurityAuditLogs();
  } catch (err) {
    resultsContainer.innerHTML = `<div style="color:#ef4444;">Failed to run security suite: ${escapeHtml(err.message)}</div>`;
  } finally {
    if (btn) btn.disabled = false;
  }
}

async function loadSecurityAuditLogs() {
  const body = document.getElementById('security-audit-log-body');
  if (!body) return;

  try {
    const res = await fetch('/api/security/logs');
    const logs = await res.json();
    if (logs.length === 0) {
      body.innerHTML = '<div style="color:var(--text-dim); padding:10px 0;">No security events recorded yet.</div>';
      return;
    }

    body.innerHTML = logs.map(l => {
      const d = new Date(l.timestamp * 1000).toLocaleTimeString();
      return `
        <div class="log-entry">
          <span class="log-time">[${d}]</span>
          <span class="log-event ${escapeHtml(l.status)}">${escapeHtml(l.event_type)}</span>
          <span class="log-msg">${escapeHtml(l.details)}</span>
        </div>
      `;
    }).join('');
  } catch (err) {
    console.error('Failed to load audit logs:', err);
  }
}

// ==============================================================================
// Benchmarks Dashboard
// ==============================================================================

async function loadLatestBenchmarks() {
  try {
    const res = await fetch('/api/benchmarks/latest');
    const data = await res.json();
    AppState.latestBenchmarks = data;
    renderBenchmarkCharts(data);
  } catch (err) {
    console.error('Failed to load benchmarks:', err);
  }
}

async function handleRunBenchmark() {
  const btn = document.getElementById('btn-run-benchmark');
  if (btn) {
    btn.disabled = true;
    btn.textContent = 'Running Repeatable Benchmarks...';
  }

  try {
    const res = await fetch('/api/benchmarks/run', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      // 1 MB and 10 MB workloads; 100 MB is available via the API but takes minutes.
      body: JSON.stringify({
        profiles: ['classical', 'post-quantum', 'hybrid'],
        file_sizes_kb: [1024, 10240],
        iterations: 10,
        primitive_iterations: 300,
        warmup: 20,
        include_algorithms: true,
        algorithm_iterations: 200,
      }),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.detail ? JSON.stringify(data.detail) : 'Benchmark failed');
    AppState.latestBenchmarks = data;
    renderBenchmarkCharts(data);
  } catch (err) {
    alert(`Benchmark execution failed: ${err.message}`);
  } finally {
    if (btn) {
      btn.disabled = false;
      btn.textContent = 'Run Full Benchmark Suite';
    }
  }
}

function renderAlgorithmComparison(cmp) {
  const body = document.getElementById('algorithm-comparison-body');
  if (!body || !cmp || !cmp.algorithms) return;
  const med = st => (st ? st.median : '-');
  const n = st => (st ? st.n : '-');
  const cat = a => a.nist_category ? `Cat ${a.nist_category}` : '<span style="color:#f87171;">none (Shor)</span>';
  const highlight = a => (a.algorithm === 'ML-KEM-768' || a.algorithm === 'ML-DSA-65') ? ' style="background:rgba(16,185,129,0.08);"' : '';
  const kems = cmp.algorithms.filter(a => a.type === 'KEM');
  const sigs = cmp.algorithms.filter(a => a.type === 'Signature');
  const kemRows = kems.map(a => `
    <tr${highlight(a)}>
      <td><strong>${escapeHtml(a.algorithm)}</strong><br><span style="font-size:11px; color:var(--text-dim);">${escapeHtml(a.family)} · ${escapeHtml(a.standard)}</span></td>
      <td>${cat(a)}</td>
      <td class="num-cell">${a.sizes_bytes.public_key}</td>
      <td class="num-cell">${a.sizes_bytes.ciphertext}</td>
      <td class="num-cell">${med(a.timings_ms.keygen)}</td>
      <td class="num-cell">${med(a.timings_ms.encapsulate)}</td>
      <td class="num-cell">${med(a.timings_ms.decapsulate)}</td>
    </tr>`).join('');
  const sigRows = sigs.map(a => `
    <tr${highlight(a)}>
      <td><strong>${escapeHtml(a.algorithm)}</strong><br><span style="font-size:11px; color:var(--text-dim);">${escapeHtml(a.family)} · ${escapeHtml(a.standard)}</span></td>
      <td>${cat(a)}</td>
      <td class="num-cell">${a.sizes_bytes.public_key}</td>
      <td class="num-cell">${a.sizes_bytes.signature}</td>
      <td class="num-cell">${med(a.timings_ms.keygen)}</td>
      <td class="num-cell" title="n=${n(a.timings_ms.sign)}">${med(a.timings_ms.sign)}</td>
      <td class="num-cell">${med(a.timings_ms.verify)}</td>
    </tr>`).join('');
  body.innerHTML = `
    <table class="benchmark-table" style="margin-bottom:18px;">
      <thead><tr><th>KEM</th><th>NIST level</th><th>Public key (B)</th><th>Ciphertext (B)</th><th>KeyGen (ms)</th><th>Encaps (ms)</th><th>Decaps (ms)</th></tr></thead>
      <tbody>${kemRows}</tbody>
    </table>
    <table class="benchmark-table">
      <thead><tr><th>Signature</th><th>NIST level</th><th>Public key (B)</th><th>Signature (B)</th><th>KeyGen (ms)</th><th>Sign (ms)</th><th>Verify (ms)</th></tr></thead>
      <tbody>${sigRows}</tbody>
    </table>
    <p style="font-size:11px; color:var(--text-dim); margin-top:8px;">
      Highlighted rows are the algorithms QuantumShield uses. Up to ${Number(cmp.iterations_max)} runs or ${Number(cmp.time_budget_s_per_op)} s per operation (hover a Sign cell for n).
      ${cmp.skipped && cmp.skipped.length ? 'Not available in this liboqs build: ' + escapeHtml(cmp.skipped.join(', ')) : ''}
    </p>`;
}

function renderWireFormatComparison(workloads) {
  const body = document.getElementById('wire-format-body');
  if (!body || !workloads) return;
  const rows = [];
  Object.entries(workloads).forEach(([pid, list]) => {
    (list || []).forEach(w => {
      if (w.binary_wire_size_bytes === undefined) return;
      const saving = (100 * (1 - w.binary_wire_size_bytes / w.package_wire_size_bytes)).toFixed(1);
      rows.push(`
        <tr>
          <td>${escapeHtml(pid)}</td>
          <td>${escapeHtml(w.filename)} <span style="font-size:11px; color:var(--text-dim);">(${escapeHtml(w.file_size_formatted)})</span></td>
          <td class="num-cell">${formatBytes(w.package_wire_size_bytes)} <span style="color:var(--text-dim);">(+${w.overhead_pct}%)</span></td>
          <td class="num-cell" style="color:#34d399;">${formatBytes(w.binary_wire_size_bytes)} <span style="color:var(--text-dim);">(+${w.binary_overhead_pct}%)</span></td>
          <td class="num-cell" style="color:#34d399;">-${saving}%</td>
          <td class="num-cell">${w.serialize_ms.median} / ${w.deserialize_ms.median}</td>
          <td class="num-cell" style="color:#34d399;">${w.binary_pack_ms.median} / ${w.binary_unpack_ms.median}</td>
        </tr>`);
    });
  });
  if (!rows.length) return;
  body.innerHTML = `
    <table class="benchmark-table">
      <thead><tr><th>Profile</th><th>File</th><th>JSON+hex size</th><th>Binary size</th><th>Saving</th><th>JSON ser/deser (ms)</th><th>Binary pack/unpack (ms)</th></tr></thead>
      <tbody>${rows.join('')}</tbody>
    </table>`;
}

function fmtStat(st) {
  if (!st) return '-';
  const med = st.median ?? st.mean;
  const ci = st.ci95_halfwidth;
  return typeof ci === 'number' ? `${med} ± ${ci} ms` : `${med} ms`;
}

function renderBenchmarkCharts(data) {
  if (!data || !data.primitive_benchmarks) return;

  const primitives = data.primitive_benchmarks;
  const workloads = data.workload_benchmarks;

  // 1. Handshake / Primitive Latency Chart (Encapsulation + Decapsulation)
  const kems = [
    { label: 'Classical (X25519)', value: primitives.classical?.timings_ms.encapsulation.median, color: '#3b82f6' },
    { label: 'PQ (ML-KEM-768)', value: primitives['post-quantum']?.timings_ms.encapsulation.median, color: '#10b981' },
    { label: 'Hybrid (X25519+ML-KEM)', value: primitives.hybrid?.timings_ms.encapsulation.median, color: '#8b5cf6' },
  ].filter(d => typeof d.value === 'number');  // never chart placeholder numbers
  QSCharts.renderBarChart('chart-kem-encaps-latency', kems, { yLabel: 'Median latency (ms)', unit: 'ms' });

  // 2. Signatures Latency Chart (Signing + Verifying)
  const sigs = [
    { label: 'Classical (Ed25519 Sign)', value: primitives.classical?.timings_ms.signing.median, color: '#3b82f6' },
    { label: 'PQ (ML-DSA-65 Sign)', value: primitives['post-quantum']?.timings_ms.signing.median, color: '#10b981' },
    { label: 'Hybrid (Ed25519+ML-DSA-65 Sign)', value: primitives.hybrid?.timings_ms.signing.median, color: '#8b5cf6' },
  ].filter(d => typeof d.value === 'number');
  QSCharts.renderBarChart('chart-sig-signing-latency', sigs, { yLabel: 'Median latency (ms)', unit: 'ms' });

  // 3. Artifact Size Comparison Chart (Bytes)
  const sizes = [
    { label: 'X25519 PK', value: primitives.classical?.artifact_sizes_bytes.kem_public_key, color: '#3b82f6' },
    { label: 'ML-KEM-768 PK', value: primitives['post-quantum']?.artifact_sizes_bytes.kem_public_key, color: '#10b981' },
    { label: 'Hybrid KEM PK', value: primitives.hybrid?.artifact_sizes_bytes.kem_public_key, color: '#8b5cf6' },
    { label: 'ML-DSA-65 Sig', value: primitives['post-quantum']?.artifact_sizes_bytes.signature, color: '#f59e0b' },
    { label: 'Composite Sig', value: primitives.hybrid?.artifact_sizes_bytes.signature, color: '#ec4899' },
  ].filter(d => typeof d.value === 'number');
  QSCharts.renderBarChart('chart-artifact-sizes', sizes, { yLabel: 'Size (Bytes)', unit: 'B' });

  if (data.algorithm_comparison) renderAlgorithmComparison(data.algorithm_comparison);
  renderWireFormatComparison(workloads);

  // Stat cards: measured values only.
  const setStat = (id, text) => { const el = document.getElementById(id); if (el) el.textContent = text; };
  const pq = primitives['post-quantum'];
  const hy = primitives.hybrid;
  if (pq) {
    setStat('stat-kem-latency', `${pq.timings_ms.encapsulation.median} ms`);
    setStat('stat-dsa-latency', `${pq.timings_ms.verification.median} ms`);
  }
  if (pq && hy) {
    const d = hy.artifact_sizes_bytes.kem_ciphertext - pq.artifact_sizes_bytes.kem_ciphertext;
    setStat('stat-hybrid-overhead', `+${d} Bytes`);
  }
  if (data.system_info?.process_rss_mb) setStat('stat-mem-rss', `${data.system_info.process_rss_mb} MB`);

  // 4. Populate Detailed Comparative Table
  const tableBody = document.getElementById('benchmark-table-body');
  if (tableBody) {
    let rowsHtml = '';
    ['classical', 'post-quantum', 'hybrid'].forEach(pid => {
      const prim = primitives[pid];
      if (!prim) return;
      const t = prim.timings_ms;
      const a = prim.artifact_sizes_bytes;
      rowsHtml += `
        <tr>
          <td><strong style="color:#fff;">${prim.display_name}</strong><br><span style="font-size:11px; color:var(--text-dim);">${prim.algorithms.kem} + ${prim.algorithms.signature}</span></td>
          <td class="num-cell" title="median ± 95% CI half-width">${fmtStat(t.keygen)}</td>
          <td class="num-cell" title="median ± 95% CI half-width">${fmtStat(t.encapsulation)}</td>
          <td class="num-cell" title="median ± 95% CI half-width">${fmtStat(t.decapsulation)}</td>
          <td class="num-cell" title="median ± 95% CI half-width">${fmtStat(t.signing)}</td>
          <td class="num-cell" title="median ± 95% CI half-width">${fmtStat(t.verification)}</td>
          <td class="num-cell" style="color:#a78bfa;">${a.total_public_identity} B</td>
          <td class="num-cell" style="color:#38bdf8;">${a.kem_ciphertext} B</td>
          <td class="num-cell" style="color:#f59e0b;">${a.signature} B</td>
        </tr>
      `;
    });
    tableBody.innerHTML = rowsHtml;
  }
}

// ==============================================================================
// Encrypted Messaging
// ==============================================================================

async function handleSendMessage() {
  const recipientId = document.getElementById('message-recipient-select').value;
  const textInput = document.getElementById('message-text-input');
  const text = textInput.value.trim();

  if (!recipientId || !text) return;

  const formData = new FormData();
  const me = AppState.users[AppState.activeUser];
  formData.append('sender_id', AppState.activeUser);
  formData.append('recipient_id', recipientId);
  formData.append('profile', me ? me.profile : AppState.selectedProfile);
  formData.append('message_text', text);

  try {
    await postWithPassword('/api/messages/send', formData, AppState.activeUser, 'sign and send this message');
    textInput.value = '';
    await refreshMessages();
  } catch (err) {
    alert(`Message sending failed: ${err.message}`);
  }
}

async function refreshMessages(promptForPassword = false) {
  const chatContainer = document.getElementById('chat-messages-container');
  const recipientSelect = document.getElementById('message-recipient-select');
  if (!chatContainer || !recipientSelect) return;

  const peer = recipientSelect.value;
  const active = AppState.activeUser;
  if (!peer || !active) return;

  // Background polling never prompts; it only uses an already-cached password.
  let pw = AppState.passwords[active] || '';
  if (!pw && promptForPassword) pw = (await getPassword(active, 'read your messages')) || '';

  try {
    const fd = new FormData();
    fd.append('user1', active);
    fd.append('user2', peer);
    fd.append('password', pw);
    const res = await fetch('/api/messages/conversation', { method: 'POST', body: fd });
    if (res.status === 401) {
      forgetPassword(active);
      chatContainer.innerHTML = '<div style="color:#f87171; text-align:center; padding:40px 0;">Wrong password.</div>';
      return;
    }
    const msgs = await res.json();
    if (!res.ok) throw new Error(msgs.detail || 'Failed');

    const unlockBar = pw ? '' : `
      <div style="text-align:center; padding:8px 0;">
        <button class="btn btn-outline btn-sm" id="btn-unlock-messages">Unlock to read messages</button>
      </div>`;

    if (msgs.length === 0) {
      chatContainer.innerHTML = '<div style="color:var(--text-dim); text-align:center; padding:40px 0;">No messages yet. Send a post-quantum encrypted message above!</div>';
      return;
    }

    chatContainer.innerHTML = unlockBar + msgs.map(m => {
      const isSent = (m.sender_id === active);
      const timeStr = new Date(m.timestamp * 1000).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
      const badge = m.verified
        ? '<span style="color:#34d399;">&#10004; Signed</span>'
        : m.rejected
          ? '<span style="color:#f87171;">&#10006; Rejected</span>'
          : '<span style="color:#38bdf8;">E2EE</span>';
      return `
        <div class="chat-msg ${isSent ? 'sent' : 'received'}">
          <div style="font-weight:600; font-size:11px; margin-bottom:3px; color:${isSent ? '#bae6fd' : '#cbd5e1'};">
            ${escapeHtml(m.sender_id)} &bull; <span class="profile-tag ${profileTagClass(m.profile)}">${escapeHtml(m.profile.toUpperCase())}</span>
          </div>
          <div>${escapeHtml(m.content)}</div>
          <div class="chat-msg-meta">
            <span>${timeStr}</span>
            <span>${badge}</span>
          </div>
        </div>
      `;
    }).join('');

    const unlockBtn = document.getElementById('btn-unlock-messages');
    if (unlockBtn) unlockBtn.addEventListener('click', () => refreshMessages(true));
    chatContainer.scrollTop = chatContainer.scrollHeight;
  } catch (err) {
    console.error('Failed to load messages:', err);
  }
}

// ==============================================================================
// Identity Directory
// ==============================================================================

function renderUserDirectory(users) {
  const container = document.getElementById('user-directory-tbody');
  if (!container) return;

  container.innerHTML = users.map(u => {
    return `
      <tr>
        <td><strong>${escapeHtml(u.display_name)}</strong><br><span style="font-size:11px; color:var(--text-dim);">@${escapeHtml(u.user_id)}</span>
          ${u.client_managed
            ? '<br><span class="badge-fips" style="background:rgba(16,185,129,0.15); color:#34d399;" title="Keys generated and stored only in the QuantumShield client app; the server has no vault for this user">End-to-end (client app)</span>'
            : '<br><span class="badge-fips" style="background:rgba(148,163,184,0.15); color:#cbd5e1;" title="Keys sealed with the user password and stored on the server (web demo mode)">Server vault (web demo)</span>'}</td>
        <td><span class="profile-tag ${profileTagClass(u.profile)}">${escapeHtml(u.profile.toUpperCase())}</span></td>
        <td><span class="key-fingerprint">${escapeHtml(u.public_keys.kem_fingerprint || 'N/A')}</span></td>
        <td><span class="key-fingerprint" style="color:#38bdf8; background:rgba(56,189,248,0.1);">${escapeHtml(u.public_keys.sig_fingerprint || 'N/A')}</span></td>
        <td><span class="badge-fips" style="background:rgba(245,158,11,0.15); color:#fbbf24;" title="Self-certified key. Compare this fingerprint with the owner out-of-band (in person / phone) to rule out key substitution.">Compare out-of-band</span></td>
      </tr>
    `;
  }).join('');
}

function escapeHtml(text) {
  // Escapes for both element content and quoted attributes.
  return String(text ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}
