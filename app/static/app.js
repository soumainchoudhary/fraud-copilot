/**
 * Fraud Investigation Copilot — Tactile Skeuomorphic Console Logic
 */

const ROLE_META = {
  USER: { initials: 'US', name: 'Customer', subtitle: 'Cardholder Portal' },
  ADMIN: { initials: 'AD', name: 'Admin', subtitle: 'Full Access + Governance' },
  COMPLIANCE_OFFICER: { initials: 'CO', name: 'Compliance', subtitle: 'SAR / STR Regulatory' },
  INVESTIGATOR_L2: { initials: 'L2', name: 'Investigator L2', subtitle: 'Forensics & Velocity' },
  ANALYST_L1: { initials: 'L1', name: 'Analyst L1', subtitle: 'PII Redacted View' },
};

const state = {
  currentTab: 'scoring',
  casesPage: 1,
  casesPageSize: 15,
  casesStatusFilter: 'all',
  casesSearchQuery: '',
  casesTotal: 0,
  activeCaseModalId: null,
  pcaFeatures: {},
  lastScorePercent: 0,
  user: null,
  userRole: null,
  scoringMode: 'payment',
  tickerPaused: false,
  tickerFlaggedOnly: false,
  graphHitNodes: [],
};

// ==========================================================================
// Sign-In Gate, Role-Scoped Workspaces & Secure Fetch
// ==========================================================================

function showSignInError(msg) {
  const el = document.getElementById('signin-error');
  if (!el) return;
  if (!msg) {
    el.style.display = 'none';
    el.textContent = '';
  } else {
    el.style.display = 'block';
    el.textContent = msg;
  }
}

async function loadDemoAccounts() {
  const container = document.getElementById('demo-accounts-list');
  const section = document.getElementById('demo-accounts-section');
  if (!container) return;

  try {
    const res = await fetch('/auth/demo-accounts');
    if (!res.ok) throw new Error('Failed loading accounts');
    const data = await res.json();
    if (!data.enabled || !data.accounts || data.accounts.length === 0) {
      if (section) section.style.display = 'none';
      return;
    }

    container.innerHTML = data.accounts.map((acc, idx) => {
      const initials = String(acc.display_name || 'U')
        .trim()
        .split(/\s+/)
        .slice(0, 2)
        .map(part => part[0]?.toUpperCase() || '')
        .join('') || 'U';
      return `
        <button type="button" class="demo-account-btn" onclick="demoLogin('${escapeHtml(acc.user_id)}')">
          <span class="avatar" data-tone="${idx % 3}">${escapeHtml(initials)}</span>
          <span class="demo-account-meta">
            <strong>${escapeHtml(acc.display_name)}</strong>
          </span>
          <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" style="color: var(--muted); flex-shrink: 0;" aria-hidden="true"><path d="M9 18l6-6-6-6"/></svg>
        </button>
      `;
    }).join('');
  } catch (err) {
    container.innerHTML = `<div class="login-error-banner">Could not load demo workspaces: ${escapeHtml(err.message)}</div>`;
  }
}

async function handleCredentialLogin(event) {
  event.preventDefault();
  showSignInError(null);
  const btn = document.getElementById('login-submit-btn');
  const email = document.getElementById('login-email').value.trim();
  const password = document.getElementById('login-password').value;

  if (btn) {
    btn.disabled = true;
    btn.textContent = 'Signing in...';
  }

  try {
    const res = await fetch('/auth/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email, password }),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      throw new Error(data.detail || 'Invalid credentials');
    }
    completeSignIn(data);
  } catch (err) {
    showSignInError(err.message);
  } finally {
    if (btn) {
      btn.disabled = false;
      btn.textContent = 'Sign In';
    }
  }
}

async function demoLogin(userId) {
  showSignInError(null);
  try {
    const res = await fetch('/auth/demo-login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ user_id: userId }),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      throw new Error(data.detail || 'Demo sign-in failed');
    }
    completeSignIn(data);
  } catch (err) {
    showSignInError(err.message);
  }
}

function getCookieValue(name) {
  const prefix = `${name}=`;
  const parts = document.cookie ? document.cookie.split(';') : [];
  for (const part of parts) {
    const trimmed = part.trim();
    if (trimmed.startsWith(prefix)) {
      return decodeURIComponent(trimmed.slice(prefix.length));
    }
  }
  return '';
}

function completeSignIn(authPayload) {
  state.user = authPayload.user;
  state.userRole = authPayload.user.role;
  localStorage.removeItem('fraud_copilot_jwt');
  enterAuthorizedWorkspace(authPayload.user);
}

function signOut() {
  const csrf = getCookieValue('fraud_copilot_csrf');
  const headers = csrf ? { 'X-CSRF-Token': csrf } : {};
  fetch('/auth/logout', {
    method: 'POST',
    credentials: 'same-origin',
    headers,
  }).catch(() => {});
  state.user = null;
  state.userRole = null;
  localStorage.removeItem('fraud_copilot_jwt');
  if (liveWs) {
    try { liveWs.close(); } catch (_) {}
    liveWs = null;
  }
  clearTimeout(wsReconnectTimer);

  const signinView = document.getElementById('signin-view');
  const appShell = document.getElementById('app-shell');
  if (appShell) appShell.style.display = 'none';
  if (signinView) signinView.style.display = 'grid';
  loadDemoAccounts();
}

function applyRolePermissions(user) {
  const allowed = new Set(user.allowed_tabs || []);
  const role = user.role;

  // Update topbar verified identity pill
  const meta = ROLE_META[role] || ROLE_META.USER;
  const avatar = document.getElementById('role-avatar');
  const nameEl = document.getElementById('role-name-label');
  const titleEl = document.getElementById('role-title-label');
  const ctxEl = document.getElementById('topbar-context-label');
  if (avatar) avatar.textContent = meta.initials;
  if (nameEl) nameEl.textContent = user.display_name || meta.name;
  if (titleEl) titleEl.textContent = `${role} · ${user.role_title || meta.subtitle}`;
  if (ctxEl) {
    ctxEl.textContent = role === 'USER'
      ? `Customer Protection Portal • Acct ${user.account_number || ''}`
      : `Sentinel Operations • Tenant: ${user.tenant_id || 'default'}`;
  }

  // Show only allowed navigation tabs in sidebar
  document.querySelectorAll('.nav-tab[data-tab]').forEach(btn => {
    const t = btn.getAttribute('data-tab');
    btn.style.display = allowed.has(t) ? 'flex' : 'none';
  });

  const isOperator = role !== 'USER';
  const canSimulate = role === 'ADMIN' || role === 'INVESTIGATOR_L2';
  const canFileSar = role === 'ADMIN' || role === 'COMPLIANCE_OFFICER';
  const canLabelFeedback = role !== 'ANALYST_L1' && role !== 'USER';

  const simSection = document.getElementById('sidebar-sim-section');
  const tickerBar = document.getElementById('live-stream-ticker-bar');
  const ribbon = document.getElementById('operator-metrics-ribbon');

  if (simSection) simSection.style.display = canSimulate ? 'block' : 'none';
  if (tickerBar) tickerBar.style.display = isOperator ? 'flex' : 'none';
  if (ribbon) ribbon.style.display = isOperator ? 'grid' : 'none';

  // Case Modal privilege visibility
  const sarXmlBtn = document.getElementById('btn-export-sar-xml');
  const sarJsonBtn = document.getElementById('btn-export-sar-json');
  const sarJur = document.getElementById('sar-jurisdiction-select');
  if (sarXmlBtn) sarXmlBtn.style.display = canFileSar ? 'inline-flex' : 'none';
  if (sarJsonBtn) sarJsonBtn.style.display = canFileSar ? 'inline-flex' : 'none';
  if (sarJur) sarJur.style.display = canFileSar ? 'inline-block' : 'none';

  document.querySelectorAll('#case-modal button[onclick^="submitDisposition"]').forEach(b => {
    b.style.display = canLabelFeedback ? 'inline-flex' : 'none';
  });
}

function enterAuthorizedWorkspace(user) {
  const signinView = document.getElementById('signin-view');
  const appShell = document.getElementById('app-shell');
  if (signinView) signinView.style.display = 'none';
  if (appShell) appShell.style.display = 'grid';

  applyRolePermissions(user);
  switchTab(user.landing_tab || 'scoring');

  if (user.role === 'USER') {
    const custLabel = document.getElementById('cust-account-label');
    if (custLabel) custLabel.textContent = user.account_number || 'Bound Account';
    loadCustomerCases();
  } else {
    loadStats();
    loadCases();
    checkHealth();
    initWebSocketLiveStream();
    if (user.role === 'ADMIN' || user.role === 'INVESTIGATOR_L2') {
      refreshDriftAndShadow();
    }
    if (user.role === 'COMPLIANCE_OFFICER' || user.role === 'ADMIN') {
      loadComplianceQueue();
    }
    if (user.role === 'ADMIN') {
      loadAdminPanel();
    }
  }
}

async function secureFetch(url, options = {}) {
  const method = (options.method || 'GET').toUpperCase();
  const headers = options.headers ? { ...options.headers } : {};
  if (['POST', 'PUT', 'PATCH', 'DELETE'].includes(method)) {
    const csrf = getCookieValue('fraud_copilot_csrf');
    if (csrf) {
      headers['X-CSRF-Token'] = csrf;
    }
  }
  const response = await fetch(url, { ...options, headers, credentials: 'same-origin' });
  if (response.status === 401) {
    showToast('Session expired or unauthorized. Please sign in again.', 'danger', 'Auth Error');
  } else if (response.status === 403) {
    showToast('Access denied for your current security role.', 'warning', 'RBAC Restricted');
  }
  return response;
}

// ==========================================================================
// Initialization
// ==========================================================================

document.addEventListener('DOMContentLoaded', async () => {
  localStorage.removeItem('fraud_copilot_api_key');
  localStorage.removeItem('fraud_copilot_jwt');
  startSystemClock();
  buildGaugeTicks();
  buildPcaGrid();
  initGraphCanvasInteractions();

  try {
    const res = await fetch('/auth/me', { credentials: 'same-origin' });
    if (res.ok) {
      const user = await res.json();
      state.user = user;
      state.userRole = user.role;
      enterAuthorizedWorkspace(user);
      return;
    }
  } catch (_) {}

  loadDemoAccounts();
});

// ==========================================================================
// Navigation & Responsive Sidebar
// ==========================================================================

function toggleSideMenu(btn) {
  const menu = document.getElementById('side-menu');
  if (!menu) return;
  const expanded = menu.classList.toggle('expanded');
  if (btn) btn.setAttribute('aria-expanded', String(expanded));
}

function switchTab(tabId) {
  state.currentTab = tabId;
  document.querySelectorAll('.nav-tab').forEach(el => {
    el.classList.remove('active');
    el.setAttribute('aria-selected', 'false');
  });
  document.querySelectorAll('.tab-pane').forEach(el => el.classList.remove('active'));

  const tabBtn = document.getElementById(`tab-${tabId}-btn`);
  const pane = document.getElementById(`pane-${tabId}`);
  if (tabBtn) {
    tabBtn.classList.add('active');
    tabBtn.setAttribute('aria-selected', 'true');
  }
  if (pane) pane.classList.add('active');

  const menu = document.getElementById('side-menu');
  if (menu) menu.classList.remove('expanded');
}

// ==========================================================================
// Health & Stats
// ==========================================================================

async function checkHealth() {
  try {
    await fetch('/health');
  } catch (err) {
    console.warn('Health check failed:', err);
  }
}

async function loadStats() {
  try {
    const res = await secureFetch('/cases/stats');
    if (!res.ok) return;
    const stats = await res.json();

    const total = Math.max(1, stats.total_cases || 0);
    const totalEl = document.getElementById('stat-total-cases');
    const escalatedEl = document.getElementById('stat-escalated-cases');
    const reviewEl = document.getElementById('stat-under-review');
    const resolvedEl = document.getElementById('stat-resolved-cases');

    if (totalEl) totalEl.textContent = stats.total_cases.toLocaleString();
    if (escalatedEl) escalatedEl.textContent = stats.escalated_cases.toLocaleString();
    if (reviewEl) reviewEl.textContent = stats.under_review_cases.toLocaleString();
    if (resolvedEl) resolvedEl.textContent = stats.resolved_cases.toLocaleString();

    const barEsc = document.getElementById('bar-escalated-cases');
    const barRev = document.getElementById('bar-under-review');
    const barRes = document.getElementById('bar-resolved-cases');
    if (barEsc) barEsc.style.width = `${Math.min(100, (stats.escalated_cases / total) * 100).toFixed(1)}%`;
    if (barRev) barRev.style.width = `${Math.min(100, (stats.under_review_cases / total) * 100).toFixed(1)}%`;
    if (barRes) barRes.style.width = `${Math.min(100, (stats.resolved_cases / total) * 100).toFixed(1)}%`;
  } catch (err) {
    console.error('Failed to load case stats:', err);
  }
}

// ==========================================================================
// Skeuomorphic Gauge Calibration & Scoring Simulator
// ==========================================================================

function buildGaugeTicks() {
  const group = document.getElementById('gauge-ticks');
  if (!group) return;
  const ticks = [];
  for (let i = 0; i < 20; i++) {
    const deg = (i / 20) * 360;
    const isMajor = i % 5 === 0;
    const r1 = isMajor ? 66 : 69;
    const r2 = 72;
    const rad = (deg * Math.PI) / 180;
    const x1 = (100 + r1 * Math.cos(rad)).toFixed(2);
    const y1 = (100 + r1 * Math.sin(rad)).toFixed(2);
    const x2 = (100 + r2 * Math.cos(rad)).toFixed(2);
    const y2 = (100 + r2 * Math.sin(rad)).toFixed(2);
    ticks.push(`<line x1="${x1}" y1="${y1}" x2="${x2}" y2="${y2}" />`);
  }
  group.innerHTML = ticks.join('');
}

function buildPcaGrid() {
  const container = document.getElementById('pca-grid');
  if (!container) return;
  container.innerHTML = '';

  for (let i = 1; i <= 28; i++) {
    const defaultVal = i === 14 ? -0.14 : i === 12 ? 1.07 : i === 10 ? -0.17 : i === 4 ? 1.38 : 0.0;
    state.pcaFeatures[`v${i}`] = defaultVal;

    const cell = document.createElement('div');
    cell.className = 'pca-cell';
    cell.innerHTML = `
      <label for="pca-v${i}">V${i}</label>
      <input type="number" id="pca-v${i}" step="0.01" value="${defaultVal}" onchange="updatePcaInput(${i}, this.value)" />
    `;
    container.appendChild(cell);
  }
}

function updateSlider(feature) {
  const slider = document.getElementById(`slider-${feature}`);
  const label = document.getElementById(`val-${feature}`);
  if (!slider || !label) return;
  const val = parseFloat(slider.value);
  label.textContent = val.toFixed(2);
  state.pcaFeatures[feature] = val;

  const numInput = document.getElementById(`pca-${feature}`);
  if (numInput) numInput.value = val;
}

function updatePcaInput(index, val) {
  const num = parseFloat(val) || 0.0;
  state.pcaFeatures[`v${index}`] = num;

  const slider = document.getElementById(`slider-v${index}`);
  const label = document.getElementById(`val-v${index}`);
  if (slider && label) {
    slider.value = num;
    label.textContent = num.toFixed(2);
  }
}

function clearActivePreset() {
  document.querySelectorAll('.preset-btn').forEach(b => b.classList.remove('active-preset'));
}

function randomizeFeatures() {
  clearActivePreset();
  document.getElementById('txn-id').value = `TXN-SIM-${Math.floor(1000 + Math.random() * 9000)}`;
  document.getElementById('txn-amount').value = (Math.random() * 300 + 5).toFixed(2);
  document.getElementById('txn-time').value = Math.floor(Math.random() * 86400);

  for (let i = 1; i <= 28; i++) {
    const randVal = (Math.random() * 4 - 2).toFixed(2);
    updatePcaInput(i, randVal);
  }
}

function applyPreset(type, btn = null) {
  clearActivePreset();
  if (btn) btn.classList.add('active-preset');

  if (type === 'legit') {
    document.getElementById('txn-id').value = `TXN-NORM-${Math.floor(1000 + Math.random() * 9000)}`;
    document.getElementById('txn-amount').value = '24.50';
    document.getElementById('txn-time').value = '34200';
    for (let i = 1; i <= 28; i++) updatePcaInput(i, 0.0);
    updatePcaInput(14, 0.15);
    updatePcaInput(12, 0.22);
    updatePcaInput(10, 0.05);
    updatePcaInput(4, -0.10);
  } else if (type === 'fraud_heavy') {
    document.getElementById('txn-id').value = `TXN-FRAUD-${Math.floor(1000 + Math.random() * 9000)}`;
    document.getElementById('txn-amount').value = '550.00';
    document.getElementById('txn-time').value = '7200';
    for (let i = 1; i <= 28; i++) updatePcaInput(i, 0.0);
    updatePcaInput(14, -7.50);
    updatePcaInput(12, -6.10);
    updatePcaInput(10, -5.20);
    updatePcaInput(4, 4.80);
    updatePcaInput(17, -8.10);
  } else if (type === 'structuring') {
    document.getElementById('txn-id').value = `TXN-STRUC-${Math.floor(1000 + Math.random() * 9000)}`;
    document.getElementById('txn-amount').value = '149.99';
    document.getElementById('txn-time').value = '1800';
    for (let i = 1; i <= 28; i++) updatePcaInput(i, 0.0);
    updatePcaInput(14, -2.50);
    updatePcaInput(10, -1.80);
    updatePcaInput(4, 2.10);
  }
}

function setScoringMode(mode, btn) {
  state.scoringMode = mode;
  const payDiv = document.getElementById('scoring-mode-payment');
  const pcaDiv = document.getElementById('scoring-mode-pca');
  if (payDiv) payDiv.style.display = mode === 'payment' ? 'block' : 'none';
  if (pcaDiv) pcaDiv.style.display = mode === 'pca' ? 'block' : 'none';

  document.getElementById('mode-payment-btn')?.classList.toggle('active', mode === 'payment');
  document.getElementById('mode-pca-btn')?.classList.toggle('active', mode === 'pca');
  if (btn) btn.classList.add('active');
}

function applyPaymentPreset(type, btn = null) {
  clearActivePreset();
  if (btn) btn.classList.add('active-preset');

  const randSuffix = Math.floor(1000 + Math.random() * 9000);
  if (type === 'legit') {
    document.getElementById('pay-txn-id').value = `TXN-PAY-${randSuffix}`;
    document.getElementById('pay-account').value = '051204618723';
    document.getElementById('pay-counterparty').value = 'freshmart@okicici';
    document.getElementById('pay-amount').value = '420.00';
    document.getElementById('pay-rail').value = 'UPI';
    document.getElementById('pay-mcc').value = 'grocery';
    document.getElementById('pay-device').value = 'DEV-PRIMARY-01';
    document.getElementById('pay-ip').value = '103.21.58.14';
    document.getElementById('pay-lat').value = '19.0760';
    document.getElementById('pay-lon').value = '72.8777';
  } else if (type === 'ato_night') {
    document.getElementById('pay-txn-id').value = `TXN-ATO-${randSuffix}`;
    document.getElementById('pay-account').value = '051204618723';
    document.getElementById('pay-counterparty').value = `mule_exit_${randSuffix}@ybl`;
    document.getElementById('pay-amount').value = '145000.00';
    document.getElementById('pay-rail').value = 'WIRE';
    document.getElementById('pay-mcc').value = 'crypto_exchange';
    document.getElementById('pay-device').value = `DEV-ROGUE-${randSuffix}`;
    document.getElementById('pay-ip').value = '185.220.101.9';
    document.getElementById('pay-lat').value = '28.6139';
    document.getElementById('pay-lon').value = '77.2090';
  } else if (type === 'impossible_travel') {
    document.getElementById('pay-txn-id').value = `TXN-GEO-${randSuffix}`;
    document.getElementById('pay-account').value = '051204618723';
    document.getElementById('pay-counterparty').value = 'lux_overseas@okaxis';
    document.getElementById('pay-amount').value = '68500.00';
    document.getElementById('pay-rail').value = 'CARD';
    document.getElementById('pay-mcc').value = 'electronics';
    document.getElementById('pay-device').value = `DEV-FOREIGN-${randSuffix}`;
    document.getElementById('pay-ip').value = '82.132.248.10';
    document.getElementById('pay-lat').value = '51.5074';
    document.getElementById('pay-lon').value = '-0.1278';
  } else if (type === 'crypto_burst') {
    document.getElementById('pay-txn-id').value = `TXN-CRYP-${randSuffix}`;
    document.getElementById('pay-account').value = '382675869261';
    document.getElementById('pay-counterparty').value = `otc_desk_${randSuffix}@ibl`;
    document.getElementById('pay-amount').value = '49500.00';
    document.getElementById('pay-rail').value = 'IMPS';
    document.getElementById('pay-mcc').value = 'crypto_exchange';
    document.getElementById('pay-device').value = 'DEV-SHARED-MULE-7';
    document.getElementById('pay-ip').value = '198.51.100.77';
    document.getElementById('pay-lat').value = '12.9716';
    document.getElementById('pay-lon').value = '77.5946';
  }
}

async function handlePaymentScoreSubmit(event) {
  event.preventDefault();
  const submitBtn = document.getElementById('payment-submit-btn');
  submitBtn.disabled = true;
  submitBtn.innerHTML = `<span class="loading-spinner"></span> Evaluating Velocity &amp; Policy...`;

  const payload = {
    transaction_id: document.getElementById('pay-txn-id').value.trim(),
    account_number: document.getElementById('pay-account').value.trim(),
    counterparty_id: document.getElementById('pay-counterparty').value.trim(),
    amount: parseFloat(document.getElementById('pay-amount').value),
    payment_rail: document.getElementById('pay-rail').value,
    merchant_category: document.getElementById('pay-mcc').value,
    device_id: document.getElementById('pay-device').value.trim(),
    ip_address: document.getElementById('pay-ip').value.trim(),
    geo_lat: parseFloat(document.getElementById('pay-lat').value),
    geo_lon: parseFloat(document.getElementById('pay-lon').value),
    currency: 'INR',
    auto_create_case: true,
  };

  const startTime = performance.now();
  try {
    const res = await secureFetch('/score/payment', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      throw new Error(err.detail || 'Payment scoring failed');
    }
    const data = await res.json();
    const duration = (performance.now() - startTime).toFixed(1);
    renderScoreResult(data, duration);
    refreshDriftAndShadow();
    if (data.created_case_id) {
      loadCases();
      loadStats();
    }
  } catch (err) {
    showToast(`Payment scoring error: ${err.message}`, 'danger', 'Scoring Error');
  } finally {
    submitBtn.disabled = false;
    submitBtn.innerHTML = `
      <svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="10"/><polygon points="10 8 16 12 10 16 10 8"/></svg>
      Evaluate Payment Risk
    `;
  }
}

async function handleScoreSubmit(event) {
  event.preventDefault();
  const submitBtn = document.getElementById('score-submit-btn');
  submitBtn.disabled = true;
  submitBtn.innerHTML = `<span class="loading-spinner"></span> Scoring...`;

  const payload = {
    transaction_id: document.getElementById('txn-id').value,
    amount: parseFloat(document.getElementById('txn-amount').value),
    time: parseFloat(document.getElementById('txn-time').value),
  };

  for (let i = 1; i <= 28; i++) {
    payload[`v${i}`] = state.pcaFeatures[`v${i}`] || 0.0;
  }

  const startTime = performance.now();

  try {
    const res = await secureFetch('/score', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });

    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      throw new Error(err.detail || 'Scoring request failed');
    }

    const data = await res.json();
    const duration = (performance.now() - startTime).toFixed(1);

    renderScoreResult(data, duration);
    refreshDriftAndShadow();
  } catch (err) {
    showToast(`Scoring error: ${err.message}`, 'danger', 'Scoring Error');
  } finally {
    submitBtn.disabled = false;
    submitBtn.innerHTML = `
      <svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="10"/><polygon points="10 8 16 12 10 16 10 8"/></svg>
      Score Transaction
    `;
  }
}

function renderScoreResult(data, latencyMs) {
  const percent = (data.risk_score * 100).toFixed(1);
  const targetPercent = parseFloat(percent);
  const gaugeVal = document.getElementById('gauge-score');
  const gaugeCircle = document.getElementById('gauge-circle');
  const thresholdPin = document.getElementById('gauge-threshold-pin');
  const decisionPill = document.getElementById('decision-pill');
  const decisionText = document.getElementById('decision-text');
  const latencyInfo = document.getElementById('latency-info');
  const modelBadge = document.getElementById('model-version-badge');

  if (modelBadge) modelBadge.textContent = data.model_version || 'xgboost-v1';

  if (gaugeVal) {
    animateValue(gaugeVal, state.lastScorePercent || 0, targetPercent, 650);
  }
  state.lastScorePercent = targetPercent;

  const circumference = 502.65;
  const offset = circumference - (data.risk_score * circumference);
  if (gaugeCircle) {
    gaugeCircle.style.strokeDashoffset = offset;
    if (data.flagged) {
      gaugeCircle.style.stroke = '#c04347';
    } else if (data.risk_score > 0.4) {
      gaugeCircle.style.stroke = '#b36818';
    } else {
      gaugeCircle.style.stroke = '#42c492';
    }
  }

  if (thresholdPin && data.threshold !== undefined && data.threshold !== null) {
    const angle = Math.max(0, Math.min(1, data.threshold)) * 360;
    thresholdPin.style.display = 'block';
    thresholdPin.setAttribute('transform', `rotate(${angle.toFixed(1)} 100 100)`);
  }

  if (decisionPill && decisionText) {
    if (data.decision === 'BLOCK_AND_CASE' || (data.flagged && !data.decision)) {
      decisionPill.className = 'decision-pill flagged';
      decisionText.textContent = data.decision ? 'BLOCKED — AUTO-CASE OPENED' : 'HIGH RISK — FRAUD ALERT TRIGGERED';
      showToast(`Alert: ${percent}% risk (${data.decision || 'FLAGGED'}).`, 'danger', 'Fraud Alert Triggered');
    } else if (data.decision === 'CHALLENGE_STEP_UP') {
      decisionPill.className = 'decision-pill challenge';
      decisionText.textContent = 'STEP-UP CHALLENGE (OTP / BIOMETRIC)';
      showToast(`Step-up challenge triggered (${percent}% risk).`, 'warning', 'Challenge Required');
    } else {
      decisionPill.className = 'decision-pill clean';
      decisionText.textContent = 'CLEAN TRANSACTION — APPROVED';
      showToast(`Transaction approved: ${percent}% risk score (${latencyMs}ms).`, 'success', 'Scoring Complete');
    }
  }

  const rulesRow = document.getElementById('policy-rules-row');
  if (rulesRow) {
    const rules = data.triggered_rules || [];
    rulesRow.innerHTML = rules.map(r => `<span class="badge badge-red">${escapeHtml(r)}</span>`).join('');
  }

  const caseBanner = document.getElementById('auto-case-banner');
  if (caseBanner) {
    if (data.created_case_id) {
      caseBanner.style.display = 'block';
      caseBanner.innerHTML = `<button type="button" class="btn btn-sm btn-outline-danger" onclick="openCaseById('${escapeHtml(data.created_case_id)}')">🔍 Inspect Auto-Created Case: ${escapeHtml(data.created_case_id)}</button>`;
    } else {
      caseBanner.style.display = 'none';
      caseBanner.innerHTML = '';
    }
  }

  const velGrid = document.getElementById('velocity-telemetry-grid');
  if (velGrid) {
    if (data.velocity_features && Object.keys(data.velocity_features).length > 0) {
      const vf = data.velocity_features;
      velGrid.style.display = 'grid';
      document.getElementById('vel-txns-1h').textContent = Math.round(vf.txns_1h || 1);
      document.getElementById('vel-recip-24h').textContent = Math.round(vf.unique_recipients_24h || 1);
      document.getElementById('vel-geo-kmh').textContent = `${Math.round(vf.geo_velocity_kmh || 0)} km/h`;
      document.getElementById('vel-amt-ratio').textContent = `${Number(vf.amount_ratio_vs_avg || 1).toFixed(1)}x`;
    } else {
      velGrid.style.display = 'none';
    }
  }

  if (latencyInfo) {
    const thresholdText = data.threshold !== undefined && data.threshold !== null
      ? `${(data.threshold * 100).toFixed(1)}%`
      : 'Configured';
    latencyInfo.textContent = `Latency: ${latencyMs}ms • Flag Threshold: ${thresholdText}`;
  }

  renderXaiFactors(data.risk_factors || []);
}

function renderXaiFactors(factors) {
  const list = document.getElementById('xai-factors-list');
  if (!list) return;

  if (!factors || factors.length === 0) {
    list.innerHTML = `<div class="xai-empty">No dominant risk factors detected. Baseline risk parameters.</div>`;
    return;
  }

  const maxAbs = Math.max(...factors.map(f => Math.abs(f.contribution)), 0.05);

  list.innerHTML = factors.map(f => {
    const isUp = f.direction === 'risk_increasing';
    const sign = f.contribution > 0 ? '+' : '';
    const impactClass = isUp ? 'increasing' : 'decreasing';
    const arrow = isUp ? '▲ Risk' : '▼ Safe';
    // Bi-directional bar occupies up to 48% of the center-split track
    const halfWidth = Math.min(48, Math.max(6, (Math.abs(f.contribution) / maxAbs) * 48)).toFixed(1);

    return `
      <div class="xai-card">
        <div class="xai-card-top">
          <span class="reason-code">${escapeHtml(f.feature)}</span>
          <span class="xai-impact-badge ${impactClass}">${sign}${f.contribution.toFixed(3)} ${arrow}</span>
        </div>
        <div class="xai-bipolar-track">
          <div class="xai-bipolar-fill ${impactClass}" style="width: 0%;" data-target-width="${halfWidth}%"></div>
        </div>
        <p class="xai-desc">${escapeHtml(f.description)}</p>
      </div>
    `;
  }).join('');

  requestAnimationFrame(() => {
    setTimeout(() => {
      document.querySelectorAll('.xai-bipolar-fill').forEach(bar => {
        const target = bar.getAttribute('data-target-width');
        if (target) bar.style.width = target;
      });
    }, 30);
  });
}

// ==========================================================================
// Copilot Chat (Hybrid RAG)
// ==========================================================================

function applyPrompt(text) {
  const input = document.getElementById('chat-input');
  if (input) {
    input.value = text;
    input.focus();
  }
}

function clearChat() {
  const feed = document.getElementById('chat-messages');
  if (feed) {
    feed.innerHTML = `
      <div class="chat-msg assistant">
        <div class="msg-avatar">
          <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2"/></svg>
        </div>
        <div class="msg-bubble">
          <p>Chat cleared. Ask any question about flagged cases, UPI handles, accounts, or mule networks.</p>
        </div>
      </div>
    `;
  }
}

async function handleAskSubmit(event) {
  event.preventDefault();
  const input = document.getElementById('chat-input');
  const askBtn = document.getElementById('ask-btn');
  const query = input.value.trim();
  if (!query) return;

  const topK = parseInt(document.getElementById('top-k-input').value, 10) || 5;

  appendChatMessage('user', query);
  input.value = '';

  const placeholderId = `ai-msg-${Date.now()}`;
  appendChatMessage('assistant', 'Running Hybrid RAG (BM25 + ChromaDB RRF) and synthesizing cited answer...', placeholderId);

  askBtn.disabled = true;

  try {
    const res = await secureFetch('/ask', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ query, top_k: topK }),
    });

    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      throw new Error(err.detail || 'Copilot assistant error');
    }

    const data = await res.json();
    updateAssistantMessage(placeholderId, data.answer, data.sources || []);
  } catch (err) {
    updateAssistantMessage(placeholderId, `Error: ${err.message}`, []);
  } finally {
    askBtn.disabled = false;
  }
}

function appendChatMessage(role, text, id = null) {
  const feed = document.getElementById('chat-messages');
  if (!feed) return;

  const msgDiv = document.createElement('div');
  msgDiv.className = `chat-msg ${role}`;
  if (id) msgDiv.id = id;

  const iconSvg = role === 'user'
    ? `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2"/><circle cx="12" cy="7" r="4"/></svg>`
    : `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2"/></svg>`;

  msgDiv.innerHTML = `
    <div class="msg-avatar">${iconSvg}</div>
    <div class="msg-bubble">
      <p>${escapeHtml(text)}</p>
    </div>
  `;

  feed.appendChild(msgDiv);
  feed.scrollTop = feed.scrollHeight;
}

function updateAssistantMessage(id, answerText, sources) {
  const msgDiv = document.getElementById(id);
  if (!msgDiv) return;

  const bubble = msgDiv.querySelector('.msg-bubble');
  if (!bubble) return;

  let formatted = escapeHtml(answerText).replace(/\[Case:\s*([A-Za-z0-9-]+)\]/g, (match, caseId) => {
    const safeId = escapeHtml(caseId);
    return `<button type="button" class="citation-pill" onclick="openCaseById('${safeId}')">🔍 ${safeId}</button>`;
  });

  formatted = formatted.replace(/\*\*(.*?)\*\*/g, '<strong>$1</strong>');
  formatted = formatted.split('\n\n').map(p => `<p>${p.replace(/\n/g, '<br/>')}</p>`).join('');

  let sourcesHtml = '';
  if (sources && sources.length > 0) {
    sourcesHtml = `
      <div class="sources-container">
        <div class="sources-title">Retrieved Evidence Sources (${sources.length})</div>
        <div class="sources-grid">
          ${sources.map(s => `
            <div class="source-card" onclick="openCaseById('${escapeHtml(s.case_id)}')">
              <div class="source-header">
                <span class="mono">${escapeHtml(s.case_id)}</span>
                <span class="badge ${s.score > 0.5 ? 'badge-red' : 'badge-amber'}">Score: ${Number(s.score).toFixed(3)}</span>
              </div>
              <div class="source-snippet">${escapeHtml(s.snippet)}</div>
            </div>
          `).join('')}
        </div>
      </div>
    `;
  }

  bubble.innerHTML = formatted + sourcesHtml;

  const feed = document.getElementById('chat-messages');
  if (feed) feed.scrollTop = feed.scrollHeight;
}

// ==========================================================================
// Case Explorer Table
// ==========================================================================

let searchDebounceTimer = null;
function debounceCaseSearch() {
  clearTimeout(searchDebounceTimer);
  searchDebounceTimer = setTimeout(() => {
    state.casesSearchQuery = document.getElementById('case-search-input').value.trim();
    state.casesPage = 1;
    loadCases();
  }, 300);
}

function setCaseStatusFilter(status, btn) {
  state.casesStatusFilter = status;
  state.casesPage = 1;
  document.querySelectorAll('.filter-pill').forEach(el => el.classList.remove('active'));
  if (btn) btn.classList.add('active');
  loadCases();
}

function changePage(delta) {
  state.casesPage += delta;
  loadCases();
}

async function loadCases() {
  const tbody = document.getElementById('cases-table-body');
  if (!tbody) return;

  tbody.innerHTML = `<tr><td colspan="8" class="text-center py-4">Loading cases...</td></tr>`;

  try {
    const params = new URLSearchParams({
      page: state.casesPage,
      page_size: state.casesPageSize,
    });
    if (state.casesStatusFilter !== 'all') {
      params.append('status', state.casesStatusFilter);
    }
    if (state.casesSearchQuery) {
      params.append('search', state.casesSearchQuery);
    }

    const res = await secureFetch(`/cases?${params.toString()}`);
    if (!res.ok) throw new Error('Failed to fetch cases');
    const data = await res.json();

    state.casesTotal = data.total;
    renderCasesTable(data.items);
    updatePaginationControls(data.total);
  } catch (err) {
    tbody.innerHTML = `<tr><td colspan="8" class="text-center text-danger py-4">Error loading cases: ${escapeHtml(err.message)}</td></tr>`;
  }
}

function renderCasesTable(cases) {
  const tbody = document.getElementById('cases-table-body');
  if (!tbody) return;

  if (cases.length === 0) {
    tbody.innerHTML = `<tr><td colspan="8" class="text-center py-4 text-muted">No cases match the selected filters.</td></tr>`;
    return;
  }

  tbody.innerHTML = cases.map(c => {
    const riskPercent = (c.risk_score * 100).toFixed(1);
    const riskBadgeClass = c.risk_score >= 0.85 ? 'badge-red' : c.risk_score >= 0.65 ? 'badge-amber' : 'badge-green';
    const statusBadgeClass = c.status === 'escalated' ? 'badge-red' : c.status === 'open' ? 'badge-purple' : c.status === 'under_review' ? 'badge-amber' : 'badge-green';
    const dateFormatted = new Date(c.timestamp).toLocaleDateString('en-GB', { day: '2-digit', month: 'short', hour: '2-digit', minute: '2-digit' });

    return `
      <tr>
        <td class="mono text-bold">${escapeHtml(c.case_id)}</td>
        <td>${escapeHtml(c.account_holder)}</td>
        <td class="mono">${escapeHtml(c.upi_id)}</td>
        <td class="text-bold">₹${Number(c.amount).toLocaleString('en-IN', { minimumFractionDigits: 2 })}</td>
        <td><span class="badge ${riskBadgeClass}">${riskPercent}%</span></td>
        <td><span class="badge ${statusBadgeClass}">${escapeHtml(c.status.toUpperCase())}</span></td>
        <td class="mono text-muted">${dateFormatted}</td>
        <td>
          <button type="button" class="btn btn-secondary btn-sm" onclick="openCaseById('${escapeHtml(c.case_id)}')">
            Inspect
          </button>
        </td>
      </tr>
    `;
  }).join('');
}

function updatePaginationControls(total) {
  const pageInfo = document.getElementById('page-info');
  const prevBtn = document.getElementById('btn-prev-page');
  const nextBtn = document.getElementById('btn-next-page');
  const pageNum = document.getElementById('current-page-num');

  const start = total === 0 ? 0 : (state.casesPage - 1) * state.casesPageSize + 1;
  const end = Math.min(state.casesPage * state.casesPageSize, total);

  if (pageInfo) pageInfo.textContent = `Showing ${start}-${end} of ${total} cases`;
  if (pageNum) pageNum.textContent = state.casesPage;
  if (prevBtn) prevBtn.disabled = state.casesPage <= 1;
  if (nextBtn) nextBtn.disabled = end >= total;
}

// ==========================================================================
// 2-Column Case Detail Modal & Audit Timeline
// ==========================================================================

function renderAuditTimeline(trail) {
  const ul = document.getElementById('modal-audit-timeline');
  if (!ul) return;

  if (!trail || trail.length === 0) {
    ul.innerHTML = `<li>No audit events recorded.</li>`;
    return;
  }

  ul.innerHTML = [...trail].reverse().map(ev => {
    const timeStr = ev.timestamp ? new Date(ev.timestamp).toLocaleString('en-GB', { hour12: false }) : 'N/A';
    const action = escapeHtml(ev.action || 'EVENT');
    const actor = escapeHtml(ev.actor || 'system');
    const role = escapeHtml(ev.role || 'SYSTEM');
    const details = ev.details && Object.keys(ev.details).length > 0
      ? Object.entries(ev.details).map(([k, v]) => `${k}: ${String(v).slice(0, 60)}`).join(' · ')
      : '';

    return `
      <li>
        <strong>${action}</strong> <span class="badge">${role}</span>
        <span class="timeline-meta">${timeStr} · ${actor}</span>
        ${details ? `<span class="timeline-meta">${escapeHtml(details)}</span>` : ''}
      </li>
    `;
  }).join('');
}

async function openCaseById(caseId) {
  state.activeCaseModalId = caseId;
  const modal = document.getElementById('case-modal');

  try {
    const res = await secureFetch(`/cases/${caseId}`);
    if (!res.ok) throw new Error('Case not found');
    const caseData = await res.json();

    document.getElementById('modal-case-id').textContent = caseData.case_id;
    document.getElementById('modal-holder-name').textContent = caseData.account_holder;
    document.getElementById('modal-account-num').textContent = caseData.account_number;
    document.getElementById('modal-upi-id').textContent = caseData.upi_id;
    document.getElementById('modal-amount').textContent = `₹${Number(caseData.amount).toLocaleString('en-IN', { minimumFractionDigits: 2 })}`;
    document.getElementById('modal-assigned').textContent = caseData.assigned_to;
    document.getElementById('modal-contact').textContent = `${caseData.phone} • ${caseData.email}`;
    document.getElementById('modal-address').textContent = caseData.address;
    document.getElementById('modal-complaint').textContent = caseData.complaint_text;
    document.getElementById('modal-notes').textContent = caseData.investigator_notes;

    const riskBadge = document.getElementById('modal-risk-badge');
    const statusBadge = document.getElementById('modal-status-badge');
    const dispBadge = document.getElementById('modal-disposition-badge');
    const currentStatusEl = document.getElementById('modal-current-status');
    const noteInput = document.getElementById('new-note-input');
    if (noteInput) noteInput.value = '';

    riskBadge.textContent = `RISK: ${(caseData.risk_score * 100).toFixed(1)}%`;
    riskBadge.className = `badge ${caseData.risk_score >= 0.85 ? 'badge-red' : 'badge-amber'}`;

    const statusUpper = caseData.status.toUpperCase();
    statusBadge.textContent = statusUpper;
    const statusClass = caseData.status === 'escalated' ? 'badge-red' : caseData.status === 'under_review' ? 'badge-amber' : caseData.status === 'resolved' ? 'badge-green' : 'badge-purple';
    statusBadge.className = `badge ${statusClass}`;
    if (currentStatusEl) currentStatusEl.textContent = statusUpper;

    if (dispBadge) {
      const disp = (caseData.disposition || 'pending').toUpperCase();
      dispBadge.textContent = disp.replaceAll('_', ' ');
      dispBadge.className = `badge ${disp === 'CONFIRMED_FRAUD' ? 'badge-red' : disp === 'FALSE_POSITIVE' ? 'badge-green' : 'badge-purple'}`;
    }

    const linkedContainer = document.getElementById('modal-linked-accounts');
    if (caseData.linked_accounts && caseData.linked_accounts.length > 0) {
      linkedContainer.innerHTML = caseData.linked_accounts.map(acc => `
        <span class="linked-tag">🔗 Acct: ${escapeHtml(acc)}</span>
      `).join('');
    } else {
      linkedContainer.innerHTML = `<span class="text-muted">No linked mule accounts identified</span>`;
    }

    renderAuditTimeline(caseData.audit_trail || []);

    if (modal) modal.classList.add('open');
  } catch (err) {
    showToast(`Could not load case details: ${err.message}`, 'danger', 'Load Error');
  }
}

async function updateCurrentCaseStatus(newStatus) {
  if (!state.activeCaseModalId) return;
  const caseId = state.activeCaseModalId;
  try {
    const res = await secureFetch(`/cases/${caseId}`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ status: newStatus }),
    });
    if (!res.ok) throw new Error('Failed to update case status');
    const updated = await res.json();

    const statusBadge = document.getElementById('modal-status-badge');
    const currentStatusEl = document.getElementById('modal-current-status');
    const statusUpper = updated.status.toUpperCase();
    if (statusBadge) {
      statusBadge.textContent = statusUpper;
      const statusClass = updated.status === 'escalated' ? 'badge-red' : updated.status === 'under_review' ? 'badge-amber' : updated.status === 'resolved' ? 'badge-green' : 'badge-purple';
      statusBadge.className = `badge ${statusClass}`;
    }
    if (currentStatusEl) currentStatusEl.textContent = statusUpper;
    renderAuditTimeline(updated.audit_trail || []);

    showToast(`Case #${caseId} status updated to ${statusUpper}`, 'success', 'Status Updated');
    loadCases();
    loadStats();
  } catch (err) {
    showToast(`Could not update case status: ${err.message}`, 'danger', 'Update Error');
  }
}

async function submitDisposition(disposition) {
  if (!state.activeCaseModalId) return;
  const caseId = state.activeCaseModalId;
  try {
    const res = await secureFetch(`/cases/${caseId}`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ disposition, status: 'resolved' }),
    });
    if (!res.ok) throw new Error('Failed to record disposition');
    const updated = await res.json();
    const dispBadge = document.getElementById('modal-disposition-badge');
    if (dispBadge) {
      const disp = (updated.disposition || disposition).toUpperCase();
      dispBadge.textContent = disp.replaceAll('_', ' ');
      dispBadge.className = `badge ${disp === 'CONFIRMED_FRAUD' ? 'badge-red' : 'badge-green'}`;
    }
    renderAuditTimeline(updated.audit_trail || []);
    showToast(`Feedback recorded for ${caseId}: ${disposition.replaceAll('_', ' ')}`, 'success', 'Active Learning Label Saved');
    loadCases();
    loadStats();
  } catch (err) {
    showToast(`Disposition error: ${err.message}`, 'danger', 'Feedback Error');
  }
}

async function submitCaseNote() {
  if (!state.activeCaseModalId) return;
  const caseId = state.activeCaseModalId;
  const noteInput = document.getElementById('new-note-input');
  if (!noteInput) return;
  const text = noteInput.value.trim();
  if (!text) {
    showToast('Please enter a note before saving.', 'warning', 'Validation');
    return;
  }

  const saveBtn = document.getElementById('save-note-btn');
  if (saveBtn) {
    saveBtn.disabled = true;
    saveBtn.textContent = 'Saving...';
  }

  try {
    const res = await secureFetch(`/cases/${caseId}`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ investigator_notes: text }),
    });
    if (!res.ok) throw new Error('Failed to save note');
    const updated = await res.json();

    document.getElementById('modal-notes').textContent = updated.investigator_notes;
    renderAuditTimeline(updated.audit_trail || []);
    noteInput.value = '';
    showToast(`Forensic note appended to case #${caseId}`, 'success', 'Note Saved');
    loadCases();
    loadStats();
  } catch (err) {
    showToast(`Could not save note: ${err.message}`, 'danger', 'Save Error');
  } finally {
    if (saveBtn) {
      saveBtn.disabled = false;
      saveBtn.textContent = 'Save Note';
    }
  }
}

async function exportCurrentCase() {
  if (!state.activeCaseModalId) return;
  const caseId = state.activeCaseModalId;
  try {
    const res = await secureFetch(`/cases/${caseId}/export`);
    if (!res.ok) throw new Error('Failed to export case report');
    const blob = await res.blob();
    downloadBlob(blob, `case_${caseId}_report.json`);
    showToast(`Dossier case_${caseId}_report.json downloaded`, 'success', 'Export Complete');
  } catch (err) {
    showToast(`Export failed: ${err.message}`, 'danger', 'Export Error');
  }
}

function closeCaseModal() {
  const modal = document.getElementById('case-modal');
  if (modal) modal.classList.remove('open');
}

function closeModal(event) {
  if (event.target.id === 'case-modal') {
    closeCaseModal();
  }
}

function askAboutCurrentCase() {
  if (!state.activeCaseModalId) return;
  const caseId = state.activeCaseModalId;
  closeCaseModal();
  switchTab('copilot');
  const chatInput = document.getElementById('chat-input');
  if (chatInput) {
    chatInput.value = `Provide a full investigation summary and risk analysis for case ${caseId}`;
    document.getElementById('ask-btn').click();
  }
}

// ==========================================================================
// Animation, Clock & Toasts (Matched to styles.css .toast-* classes)
// ==========================================================================

function animateValue(element, start, end, duration) {
  if (!element) return;
  const startTime = performance.now();
  const startNum = parseFloat(start) || 0;
  const endNum = parseFloat(end) || 0;

  function update(currentTime) {
    const elapsed = currentTime - startTime;
    const progress = Math.min(elapsed / duration, 1);
    const ease = 1 - Math.pow(1 - progress, 3);
    const currentVal = (startNum + (endNum - startNum) * ease).toFixed(1);
    element.textContent = `${currentVal}%`;

    if (progress < 1) {
      requestAnimationFrame(update);
    } else {
      element.textContent = `${endNum.toFixed(1)}%`;
    }
  }

  requestAnimationFrame(update);
}

function showToast(message, type = 'info', title = null) {
  const container = document.getElementById('toast-container');
  if (!container) return;

  const toast = document.createElement('div');
  toast.className = `toast toast-${type}`;

  const iconSvg = type === 'success'
    ? '<svg class="toast-icon" viewBox="0 0 24 24" fill="none" stroke="#167a57" stroke-width="2"><polyline points="20 6 9 17 4 12"/></svg>'
    : type === 'danger'
    ? '<svg class="toast-icon" viewBox="0 0 24 24" fill="none" stroke="#b8383c" stroke-width="2"><circle cx="12" cy="12" r="10"/><line x1="15" y1="9" x2="9" y2="15"/><line x1="9" y1="9" x2="15" y2="15"/></svg>'
    : type === 'warning'
    ? '<svg class="toast-icon" viewBox="0 0 24 24" fill="none" stroke="#b46314" stroke-width="2"><path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg>'
    : '<svg class="toast-icon" viewBox="0 0 24 24" fill="none" stroke="#247b5b" stroke-width="2"><circle cx="12" cy="12" r="10"/><line x1="12" y1="16" x2="12" y2="12"/><line x1="12" y1="8" x2="12.01" y2="8"/></svg>';

  const displayTitle = title || (type.charAt(0).toUpperCase() + type.slice(1));

  toast.innerHTML = `
    ${iconSvg}
    <div class="toast-content">
      <div class="toast-title">${escapeHtml(displayTitle)}</div>
      <div class="toast-msg">${escapeHtml(message)}</div>
    </div>
    <button type="button" class="toast-close" aria-label="Close notification" onclick="this.parentElement.remove()">&times;</button>
  `;

  container.appendChild(toast);

  setTimeout(() => {
    if (toast.parentElement) {
      toast.classList.add('toast-exit');
      setTimeout(() => toast.remove(), 220);
    }
  }, 3500);
}

function startSystemClock() {
  const clock = document.getElementById('system-clock');
  if (!clock) return;

  function tick() {
    clock.textContent = new Date().toISOString().slice(11, 19) + ' UTC';
  }
  tick();
  setInterval(tick, 1000);
}

// ==========================================================================
// High-Throughput Batch Scoring Simulator
// ==========================================================================

function openBatchModal() {
  const modal = document.getElementById('batch-modal');
  if (modal) {
    modal.style.display = 'flex';
    modal.classList.add('open');
  }
}

function closeBatchModal() {
  const modal = document.getElementById('batch-modal');
  if (modal) {
    modal.classList.remove('open');
    modal.style.display = 'none';
  }
}

function generateSyntheticBatch(count = 20) {
  const categories = ['misc_net', 'grocery_pos', 'shopping_net', 'gas_transport', 'travel', 'entertainment'];
  const transactions = [];

  for (let i = 0; i < count; i++) {
    const isSuspicious = Math.random() < 0.25;
    const amount = isSuspicious
      ? parseFloat((Math.random() * 2500 + 400).toFixed(2))
      : parseFloat((Math.random() * 85 + 5).toFixed(2));
    const velocity = isSuspicious ? Math.floor(Math.random() * 12 + 6) : Math.floor(Math.random() * 3 + 1);
    const category = categories[Math.floor(Math.random() * categories.length)];

    const pca = {};
    for (let p = 1; p <= 28; p++) {
      const val = isSuspicious && (p === 4 || p === 14 || p === 10)
        ? (Math.random() * 5 + 3) * (Math.random() > 0.5 ? 1 : -1)
        : (Math.random() * 2 - 1);
      pca[`v${p}`] = parseFloat(val.toFixed(4));
    }

    transactions.push({
      transaction_id: `TXN-SYNTH-${Date.now().toString().slice(-6)}-${i + 1}`,
      amount,
      time: parseFloat(((Date.now() / 1000) % 172800).toFixed(1)),
      category,
      velocity_1h: velocity,
      ...pca,
    });
  }

  return transactions;
}

async function runBatchScoreDemo(count = 20) {
  const runBtn = document.getElementById('btn-run-batch');
  const tbody = document.getElementById('batch-results-body');
  if (runBtn) {
    runBtn.disabled = true;
    runBtn.innerHTML = `<span class="loading-spinner"></span> Scoring ${count} Txns...`;
  }

  if (tbody) {
    tbody.innerHTML = `
      <tr>
        <td colspan="6" class="text-center py-4 text-muted">
          Executing vectorized batch inference across ${count} transactions...
        </td>
      </tr>
    `;
  }

  const batchPayload = generateSyntheticBatch(count);
  const startTime = performance.now();

  try {
    const res = await secureFetch('/score/batch', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ transactions: batchPayload }),
    });

    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      throw new Error(err.detail || `Batch request failed with status ${res.status}`);
    }

    const data = await res.json();
    const duration = (performance.now() - startTime).toFixed(1);

    const statTotal = document.getElementById('batch-stat-total');
    const statFlagged = document.getElementById('batch-stat-flagged');
    const statLatency = document.getElementById('batch-stat-latency');
    const statAvgScore = document.getElementById('batch-stat-avg-score');

    if (statTotal) statTotal.textContent = data.total_processed ?? data.results?.length ?? 0;
    if (statFlagged) statFlagged.textContent = data.total_flagged ?? 0;
    if (statLatency) statLatency.textContent = `${data.total_latency_ms ? data.total_latency_ms.toFixed(1) : duration} ms`;

    const avg = data.results && data.results.length > 0
      ? (data.results.reduce((acc, r) => acc + r.risk_score, 0) / data.results.length * 100).toFixed(1)
      : '0.0';
    if (statAvgScore) statAvgScore.textContent = `${avg}%`;

    if (tbody && data.results) {
      tbody.innerHTML = data.results.map((r, idx) => {
        const txn = batchPayload[idx] || {};
        const scorePercent = (r.risk_score * 100).toFixed(1);
        const scoreColor = r.flagged ? '#c43038' : r.risk_score > 0.4 ? '#d97706' : '#0c7e5e';
        const badgeClass = r.flagged ? 'status-badge escalated' : 'status-badge resolved';
        const decisionText = r.flagged ? 'FLAGGED' : 'CLEAN';

        return `
          <tr>
            <td class="mono text-bold" style="font-size: 0.78rem;">${escapeHtml(r.transaction_id)}</td>
            <td class="mono text-bold">₹${(txn.amount || 0).toLocaleString('en-IN', { minimumFractionDigits: 2 })}</td>
            <td><span class="category-tag">${escapeHtml(txn.category || 'misc')}</span></td>
            <td class="mono">${txn.velocity_1h || 1}/hr</td>
            <td>
              <div style="display: flex; align-items: center; gap: 8px;">
                <span class="mono text-bold" style="color: ${scoreColor}; width: 45px;">${scorePercent}%</span>
                <div class="bar-track" style="flex: 1; min-width: 55px; max-width: 80px;">
                  <div class="bar-fill" style="width: ${scorePercent}%; background: ${scoreColor};"></div>
                </div>
              </div>
            </td>
            <td><span class="${badgeClass}">${decisionText}</span></td>
          </tr>
        `;
      }).join('');
    }

    showToast(`Batch completed: ${data.total_processed} txns scored in ${duration}ms (${data.total_flagged} flagged).`, 'success', 'Batch Scoring Success');
  } catch (err) {
    showToast(`Batch scoring failed: ${err.message}`, 'danger', 'Batch Error');
    if (tbody) {
      tbody.innerHTML = `
        <tr>
          <td colspan="6" class="text-center text-danger py-4">
            Failed to score batch: ${escapeHtml(err.message)}
          </td>
        </tr>
      `;
    }
  } finally {
    if (runBtn) {
      runBtn.disabled = false;
      runBtn.textContent = 'Run Synthetic Batch';
    }
  }
}

function escapeHtml(str) {
  if (!str) return '';
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#039;');
}

// ==========================================================================
// Real-Time WebSocket Stream, Drift Telemetry & Pinboard Network Graph
// ==========================================================================

let liveWs = null;
let wsReconnectTimer = null;

function toggleTickerPause() {
  state.tickerPaused = !state.tickerPaused;
  const btn = document.getElementById('btn-ticker-pause');
  if (btn) {
    btn.classList.toggle('active', state.tickerPaused);
    btn.textContent = state.tickerPaused ? 'Resume' : 'Pause';
  }
}

function toggleTickerFlaggedOnly() {
  state.tickerFlaggedOnly = !state.tickerFlaggedOnly;
  const btn = document.getElementById('btn-ticker-flagged');
  if (btn) btn.classList.toggle('active', state.tickerFlaggedOnly);
}

function initWebSocketLiveStream() {
  if (!state.user || state.userRole === 'USER') return;
  const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
  const wsUrl = `${protocol}//${window.location.host}/ws/live-transactions`;

  try {
    liveWs = new WebSocket(wsUrl);

    liveWs.onopen = () => {
      const dot = document.getElementById('ws-pulse-dot');
      const badge = document.getElementById('ws-status-badge');
      if (dot) dot.className = 'stream-dot connected';
      if (badge) badge.title = 'Live WebSocket feed connected';
    };

    liveWs.onmessage = (event) => {
      try {
        const data = JSON.parse(event.data);
        if (data.event === 'TRANSACTION_SCORED') {
          handleIncomingLiveTransaction(data);
        }
      } catch (e) {
        console.debug('WS parse error:', e);
      }
    };

    liveWs.onclose = () => {
      const dot = document.getElementById('ws-pulse-dot');
      const badge = document.getElementById('ws-status-badge');
      if (dot) dot.className = 'stream-dot reconnecting';
      if (badge) badge.title = 'Reconnecting to live transaction feed...';
      clearTimeout(wsReconnectTimer);
      if (state.user && state.userRole !== 'USER') {
        wsReconnectTimer = setTimeout(initWebSocketLiveStream, 4000);
      }
    };

    liveWs.onerror = () => {
      if (liveWs) liveWs.close();
    };
  } catch (err) {
    console.debug('WS initialization deferred:', err);
  }
}

function handleIncomingLiveTransaction(data) {
  if (state.tickerPaused) return;
  if (state.tickerFlaggedOnly && !data.flagged && data.risk_score < 0.5) return;

  const feed = document.getElementById('ticker-feed');
  if (!feed) return;

  const emptyState = document.getElementById('ticker-empty-state');
  if (emptyState) emptyState.remove();

  const pill = document.createElement('div');
  const alertClass = data.risk_score >= 0.8 ? 'critical' : (data.risk_score >= 0.5 ? 'warning' : 'low');
  pill.className = `ticker-pill ${alertClass}${data.created_case_id ? ' clickable' : ''}`;
  if (data.created_case_id) {
    pill.title = `Open case ${data.created_case_id}`;
    pill.onclick = () => openCaseModal(data.created_case_id);
  }
  pill.innerHTML = `
    <span class="ticker-pill-dot" aria-hidden="true"></span>
    <strong>${escapeHtml(data.transaction_id || 'TXN')}</strong>
    <span class="ticker-pill-amt">₹${Number(data.amount || 0).toLocaleString('en-IN', { maximumFractionDigits: 0 })}</span>
    <span class="ticker-pill-score">${(data.risk_score * 100).toFixed(0)}%</span>
  `;

  feed.insertBefore(pill, feed.firstChild);
  while (feed.children.length > 8) {
    feed.removeChild(feed.lastChild);
  }
}

async function triggerSimulatedStream() {
  const btn = document.getElementById('btn-stream-sim');
  const simIcon = '<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="22 12 18 12 15 21 9 3 6 12 2 12"/></svg>';
  if (btn) {
    btn.disabled = true;
    btn.innerHTML = `${simIcon}<span>Sending…</span>`;
  }
  try {
    const res = await secureFetch('/scoring/simulate-stream', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ count: 6, delay_ms: 80, high_risk_ratio: 0.5 }),
    });
    if (res.ok) {
      showToast('Sample transactions emitted to live feed', 'info', 'Feed Updated');
    }
  } catch (err) {
    console.error('Simulate stream error:', err);
  } finally {
    if (btn) {
      btn.disabled = false;
      btn.innerHTML = `${simIcon}<span>Simulate</span>`;
    }
  }
}

async function refreshDriftAndShadow() {
  try {
    const [driftRes, shadowRes] = await Promise.all([
      secureFetch('/scoring/drift'),
      secureFetch('/scoring/shadow-metrics'),
    ]);

    if (driftRes.ok) {
      const drift = await driftRes.json();
      const psiEl = document.getElementById('drift-psi-val');
      const badgeEl = document.getElementById('drift-status-badge');
      if (psiEl) psiEl.textContent = drift.max_psi !== undefined ? drift.max_psi.toFixed(3) : '0.000';
      if (badgeEl) {
        badgeEl.textContent = drift.overall_status || 'HEALTHY';
        badgeEl.className = drift.overall_status === 'HEALTHY' ? 'badge badge-green' : 'badge badge-red';
      }

      const pillsEl = document.getElementById('monitored-features-pills');
      if (pillsEl && drift.features) {
        pillsEl.innerHTML = Object.entries(drift.features).slice(0, 5).map(([f, info]) => `
          <span class="feature-drift-pill">
            <span>${escapeHtml(f.toUpperCase())}:</span>
            <strong>${info.psi !== undefined ? info.psi.toFixed(3) : '0.000'} (${info.status || 'STABLE'})</strong>
          </span>
        `).join('');
      }
    }

    if (shadowRes.ok) {
      const shadow = await shadowRes.json();
      const agreeEl = document.getElementById('shadow-agreement-val');
      const maeEl = document.getElementById('shadow-mae-val');
      const latEl = document.getElementById('shadow-latency-val');
      if (agreeEl) agreeEl.textContent = `${(shadow.decision_agreement_rate * 100).toFixed(1)}%`;
      if (maeEl) maeEl.textContent = shadow.mean_absolute_error.toFixed(3);
      if (latEl) latEl.textContent = `${shadow.average_challenger_latency_ms.toFixed(2)} ms`;
    }
  } catch (err) {
    console.debug('Drift refresh deferred:', err);
  }
}

// Forensic Pinboard Network Graph Modal
async function openNetworkGraphModal(caseId) {
  if (!caseId) return;
  const modal = document.getElementById('network-modal');
  const subtitle = document.getElementById('network-case-subtitle');
  if (subtitle) subtitle.textContent = `Target Ego-Network: ${caseId} (Click any CASE node to pivot)`;
  if (modal) {
    modal.style.display = 'flex';
    modal.classList.add('open');
  }

  try {
    const res = await secureFetch(`/cases/${caseId}/network?hops=2`);
    if (!res.ok) throw new Error('Network graph unavailable');
    const data = await res.json();

    const banner = document.getElementById('network-alerts-banner');
    if (banner) {
      if (data.mule_ring_alerts && data.mule_ring_alerts.length > 0) {
        const ring = data.mule_ring_alerts[0];
        banner.style.display = 'block';
        banner.innerHTML = `
          <strong>CRITICAL MULE RING DETECTED:</strong> Hub entity <code>${escapeHtml(ring.hub_label || ring.hub_entity)}</code>
          interconnects ${ring.case_count} distinct fraud cases with cumulative exposure of
          <strong>₹${Number(ring.total_exposure_amount || 0).toLocaleString('en-IN')}</strong>.
        `;
      } else {
        banner.style.display = 'none';
      }
    }

    const metricsEl = document.getElementById('network-metrics-row');
    if (metricsEl && data.graph && data.graph.metrics) {
      const m = data.graph.metrics;
      metricsEl.innerHTML = `
        <span class="badge badge-purple">Nodes: ${m.total_nodes}</span>
        <span class="badge badge-cyan">Edges: ${m.total_edges}</span>
        <span class="badge ${m.shared_entities > 0 ? 'badge-red' : 'badge-green'}">Shared Hubs: ${m.shared_entities}</span>
        <span class="badge badge-amber">Density: ${(m.density * 100).toFixed(1)}%</span>
      `;
    }

    renderNetworkCanvas(data.graph);
  } catch (err) {
    showToast(`Network graph load failed: ${err.message}`, 'danger', 'Graph Error');
  }
}

function closeNetworkModal() {
  const modal = document.getElementById('network-modal');
  if (modal) {
    modal.classList.remove('open');
    modal.style.display = 'none';
  }
  const tip = document.getElementById('network-tooltip');
  if (tip) tip.style.display = 'none';
}

function renderNetworkCanvas(graph) {
  const canvas = document.getElementById('network-canvas');
  if (!canvas || !graph || !graph.nodes) return;
  const ctx = canvas.getContext('2d');
  const width = canvas.width;
  const height = canvas.height;
  ctx.clearRect(0, 0, width, height);

  // Blueprint Grid Background (Light Mint)
  ctx.strokeStyle = 'rgba(31, 138, 99, 0.12)';
  ctx.lineWidth = 1;
  for (let x = 0; x < width; x += 30) {
    ctx.beginPath();
    ctx.moveTo(x, 0);
    ctx.lineTo(x, height);
    ctx.stroke();
  }
  for (let y = 0; y < height; y += 30) {
    ctx.beginPath();
    ctx.moveTo(0, y);
    ctx.lineTo(width, y);
    ctx.stroke();
  }

  const nodes = graph.nodes;
  const edges = graph.edges || [];
  const nodeCount = nodes.length;
  if (nodeCount === 0) return;

  const positions = {};
  const cx = width / 2;
  const cy = height / 2;

  let nonTargetIdx = 0;
  const nonTargetCount = Math.max(1, nodes.filter(n => !n.is_target).length);
  nodes.forEach((n) => {
    if (n.is_target) {
      positions[n.id] = { x: cx, y: cy };
    } else {
      const angle = (nonTargetIdx / nonTargetCount) * 2 * Math.PI;
      const radius = 125 + (nonTargetIdx % 2 === 0 ? 42 : 0);
      positions[n.id] = {
        x: cx + radius * Math.cos(angle),
        y: cy + radius * Math.sin(angle),
      };
      nonTargetIdx++;
    }
  });

  // Draw Edges + Relation Labels
  edges.forEach((edge) => {
    const p1 = positions[edge.source];
    const p2 = positions[edge.target];
    if (p1 && p2) {
      ctx.strokeStyle = 'rgba(31, 138, 99, 0.35)';
      ctx.lineWidth = 1.5;
      ctx.beginPath();
      ctx.moveTo(p1.x, p1.y);
      ctx.lineTo(p2.x, p2.y);
      ctx.stroke();

      if (edge.relation) {
        const mx = (p1.x + p2.x) / 2;
        const my = (p1.y + p2.y) / 2;
        ctx.font = '9px JetBrains Mono, monospace';
        ctx.fillStyle = 'rgba(22, 48, 39, 0.72)';
        ctx.textAlign = 'center';
        ctx.fillText(edge.relation.replaceAll('_', ' '), mx, my - 3);
      }
    }
  });

  // Draw Nodes & Record Hitboxes
  state.graphHitNodes = [];
  nodes.forEach((n) => {
    const pos = positions[n.id];
    if (!pos) return;

    let fill = '#94a3b8';
    let radius = 11;
    if (n.type === 'case') { fill = '#ef4444'; radius = 15; }
    else if (n.type === 'account') { fill = '#60a5fa'; radius = 12; }
    else if (n.type === 'upi') { fill = '#fbbf24'; radius = 11; }
    else if (n.type === 'device') { fill = '#34d399'; radius = 10; }
    else if (n.type === 'ip') { fill = '#22d3ee'; radius = 10; }

    if (n.is_target) {
      ctx.beginPath();
      ctx.arc(pos.x, pos.y, radius + 8, 0, 2 * Math.PI);
      ctx.fillStyle = 'rgba(239, 68, 68, 0.25)';
      ctx.fill();
    }

    ctx.beginPath();
    ctx.arc(pos.x, pos.y, radius, 0, 2 * Math.PI);
    ctx.fillStyle = fill;
    ctx.fill();
    ctx.strokeStyle = '#ffffff';
    ctx.lineWidth = 2;
    ctx.stroke();

    ctx.font = '11px Inter, sans-serif';
    ctx.fillStyle = '#163027';
    ctx.textAlign = 'center';
    const label = (n.label || n.id).slice(0, 18);
    ctx.fillText(label, pos.x, pos.y + radius + 14);

    state.graphHitNodes.push({
      x: pos.x,
      y: pos.y,
      r: radius + 4,
      node: n,
    });
  });
}

function initGraphCanvasInteractions() {
  const canvas = document.getElementById('network-canvas');
  const tooltip = document.getElementById('network-tooltip');
  if (!canvas) return;

  canvas.addEventListener('mousemove', (e) => {
    const rect = canvas.getBoundingClientRect();
    const scaleX = canvas.width / rect.width;
    const scaleY = canvas.height / rect.height;
    const mx = (e.clientX - rect.left) * scaleX;
    const my = (e.clientY - rect.top) * scaleY;

    const hit = state.graphHitNodes.find(h => Math.hypot(mx - h.x, my - h.y) <= h.r);
    if (hit && tooltip) {
      canvas.style.cursor = hit.node.type === 'case' ? 'pointer' : 'default';
      tooltip.style.display = 'block';
      tooltip.style.left = `${e.clientX - rect.left + 12}px`;
      tooltip.style.top = `${e.clientY - rect.top + 12}px`;
      tooltip.innerHTML = `
        <strong>${escapeHtml(hit.node.label || hit.node.id)}</strong><br/>
        Type: ${escapeHtml(hit.node.type)} · Degree: ${hit.node.degree ?? 0}<br/>
        Risk: ${(Number(hit.node.risk_score || 0) * 100).toFixed(1)}%
      `;
    } else if (tooltip) {
      canvas.style.cursor = 'default';
      tooltip.style.display = 'none';
    }
  });

  canvas.addEventListener('click', (e) => {
    const rect = canvas.getBoundingClientRect();
    const scaleX = canvas.width / rect.width;
    const scaleY = canvas.height / rect.height;
    const mx = (e.clientX - rect.left) * scaleX;
    const my = (e.clientY - rect.top) * scaleY;

    const hit = state.graphHitNodes.find(h => Math.hypot(mx - h.x, my - h.y) <= h.r);
    if (hit && hit.node.type === 'case' && hit.node.label) {
      closeNetworkModal();
      openCaseById(hit.node.label);
    }
  });
}

// Regulatory SAR / STR Export
async function exportFinCENSar(caseId, format = 'xml') {
  if (!caseId) return;
  const jurSelect = document.getElementById('sar-jurisdiction-select');
  const jurisdiction = jurSelect ? jurSelect.value : 'IN_FIU_IND';
  try {
    const res = await secureFetch(`/cases/${caseId}/sar?format=${format}&jurisdiction=${jurisdiction}`, {
      method: 'POST',
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({ detail: 'SAR generation failed' }));
      throw new Error(err.detail || 'Access Denied');
    }

    const prefix = jurisdiction === 'IN_FIU_IND' ? 'STR_FIUIND' : 'SAR_FinCEN';
    if (format === 'json') {
      const data = await res.json();
      const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
      downloadBlob(blob, `${prefix}_${caseId}_dossier.json`);
      showToast(`SAR JSON dossier (${jurisdiction}) downloaded for ${caseId}`, 'success', 'SAR Export');
    } else {
      const blob = await res.blob();
      downloadBlob(blob, `${prefix}_${caseId}.xml`);
      showToast(`Regulatory XML (${jurisdiction}) downloaded for ${caseId}`, 'success', 'Regulatory Export');
    }
  } catch (err) {
    showToast(`SAR export error: ${err.message}`, 'danger', 'Compliance Error');
  }
}

function downloadBlob(blob, filename) {
  const url = window.URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  window.URL.revokeObjectURL(url);
  a.remove();
}


// ==========================================================================
// Role-Specific Workspaces: Customer Portal, Compliance Hub & Admin Governance
// ==========================================================================

async function loadCustomerCases() {
  const tbody = document.getElementById('customer-cases-body');
  if (!tbody) return;
  try {
    const res = await secureFetch('/customer/cases');
    if (!res.ok) throw new Error('Could not load account alerts');
    const data = await res.json();
    const items = data.items || [];
    if (items.length === 0) {
      tbody.innerHTML = `<tr><td colspan="5" class="text-center py-4 text-muted">No alerts or disputes on your account.</td></tr>`;
      return;
    }
    tbody.innerHTML = items.map(c => `
      <tr>
        <td class="mono text-bold">${escapeHtml(c.case_id)}</td>
        <td class="mono">${escapeHtml(c.counterparty_id)}</td>
        <td class="text-bold">₹${Number(c.amount).toLocaleString('en-IN', { minimumFractionDigits: 2 })}</td>
        <td><span class="badge ${c.status === 'escalated' ? 'badge-red' : 'badge-purple'}">${escapeHtml(c.status.toUpperCase())}</span></td>
        <td><span class="badge">${escapeHtml((c.disposition || 'pending').toUpperCase())}</span></td>
      </tr>
    `).join('');
  } catch (err) {
    tbody.innerHTML = `<tr><td colspan="5" class="text-center text-danger py-4">${escapeHtml(err.message)}</td></tr>`;
  }
}

async function handleCustomerDisputeSubmit(event) {
  event.preventDefault();
  const btn = document.getElementById('cust-dispute-btn');
  if (btn) {
    btn.disabled = true;
    btn.textContent = 'Submitting...';
  }
  try {
    const res = await secureFetch('/customer/disputes', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        counterparty_id: document.getElementById('cust-counterparty').value.trim(),
        amount: parseFloat(document.getElementById('cust-amount').value),
        description: document.getElementById('cust-desc').value.trim(),
      }),
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      throw new Error(err.detail || 'Dispute submission failed');
    }
    const data = await res.json();
    showToast(`Dispute ${data.case_id} logged and routed to triage.`, 'success', 'Dispute Submitted');
    document.getElementById('customer-dispute-form').reset();
    loadCustomerCases();
  } catch (err) {
    showToast(err.message, 'danger', 'Dispute Error');
  } finally {
    if (btn) {
      btn.disabled = false;
      btn.textContent = 'Submit Dispute Alert';
    }
  }
}

async function loadComplianceQueue() {
  const tbody = document.getElementById('compliance-table-body');
  if (!tbody) return;
  try {
    const res = await secureFetch('/cases?status=escalated&page=1&page_size=25');
    if (!res.ok) throw new Error('Failed loading escalated queue');
    const data = await res.json();
    const items = data.items || [];
    if (items.length === 0) {
      tbody.innerHTML = `<tr><td colspan="7" class="text-center py-4 text-muted">No escalated cases awaiting SAR/STR filing.</td></tr>`;
      return;
    }
    tbody.innerHTML = items.map(c => `
      <tr>
        <td class="mono text-bold">${escapeHtml(c.case_id)}</td>
        <td>${escapeHtml(c.account_holder)}</td>
        <td class="mono">${escapeHtml(c.upi_id)}</td>
        <td class="text-bold">₹${Number(c.amount).toLocaleString('en-IN', { minimumFractionDigits: 2 })}</td>
        <td><span class="badge badge-red">${(c.risk_score * 100).toFixed(1)}%</span></td>
        <td><span class="badge badge-red">${escapeHtml(c.status.toUpperCase())}</span></td>
        <td style="display: flex; gap: 6px;">
          <button type="button" class="btn btn-sm btn-outline-danger" onclick="fileSarFromCompliance('${escapeHtml(c.case_id)}', 'xml')">XML</button>
          <button type="button" class="btn btn-sm btn-secondary" onclick="fileSarFromCompliance('${escapeHtml(c.case_id)}', 'json')">JSON</button>
          <button type="button" class="btn btn-sm btn-outline-primary" onclick="openCaseById('${escapeHtml(c.case_id)}')">Dossier</button>
        </td>
      </tr>
    `).join('');
  } catch (err) {
    tbody.innerHTML = `<tr><td colspan="7" class="text-center text-danger py-4">${escapeHtml(err.message)}</td></tr>`;
  }
}

function fileSarFromCompliance(caseId, format) {
  const jur = document.getElementById('compliance-jurisdiction-select')?.value || 'IN_FIU_IND';
  const modalJur = document.getElementById('sar-jurisdiction-select');
  if (modalJur) modalJur.value = jur;
  exportFinCENSar(caseId, format);
}

async function loadAdminPanel() {
  const tbody = document.getElementById('admin-users-body');
  if (tbody) {
    try {
      const res = await secureFetch('/admin/users');
      if (res.ok) {
        const data = await res.json();
        tbody.innerHTML = (data.users || []).map(u => `
          <tr>
            <td><strong>${escapeHtml(u.display_name)}</strong><br/><small class="text-muted">${escapeHtml(u.role_title)}</small></td>
            <td class="mono" style="font-size: 0.76rem;">${escapeHtml(u.email)}</td>
            <td><span class="badge badge-purple">${escapeHtml(u.role)}</span></td>
            <td class="mono">${escapeHtml(u.account_number || '—')}</td>
          </tr>
        `).join('');
      }
    } catch (_) {}
  }

  try {
    const [fbRes, driftRes, readyRes] = await Promise.all([
      secureFetch('/scoring/feedback'),
      secureFetch('/scoring/drift'),
      fetch('/health/ready'),
    ]);
    if (fbRes.ok) {
      const fb = await fbRes.json();
      const el = document.getElementById('admin-feedback-count');
      if (el) el.textContent = fb.count ?? 0;
    }
    if (driftRes.ok) {
      const dr = await driftRes.json();
      const el = document.getElementById('admin-baseline-src');
      const subEl = document.getElementById('admin-baseline-sub');
      const isHealthy = (dr.overall_status || 'HEALTHY') === 'HEALTHY';
      if (el) {
        el.textContent = isHealthy ? 'Healthy' : 'Drift Detected';
        el.style.color = isHealthy ? 'var(--success)' : 'var(--critical)';
      }
      if (subEl) {
        subEl.textContent = dr.baseline_source === 'trained_model_artifact'
          ? 'Production baseline active'
          : 'Reference baseline active';
      }
    }
    if (readyRes.ok) {
      const rd = await readyRes.json();
      const secEl = document.getElementById('admin-security-posture');
      const secSubEl = document.getElementById('admin-security-sub');
      const piiActive = rd.llm_pii_redaction === 'enabled';
      if (secEl) {
        secEl.textContent = piiActive ? 'Protected' : 'Review Needed';
        secEl.style.color = piiActive ? 'var(--success)' : 'var(--warning)';
      }
      if (secSubEl) {
        secSubEl.textContent = piiActive
          ? 'Customer PII masked · Role access enforced'
          : 'PII masking disabled · Role access enforced';
      }
    }
  } catch (_) {}
}

async function triggerPaymentRetrain() {
  const btn = document.getElementById('btn-retrain-payment');
  const out = document.getElementById('admin-retrain-result');
  if (btn) {
    btn.disabled = true;
    btn.textContent = 'Updating Model...';
  }
  try {
    const res = await secureFetch('/admin/retrain-payment', { method: 'POST' });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.detail || 'Retrain failed');
    if (out) {
      out.style.display = 'block';
      out.innerHTML = `<strong>Model Updated</strong> · Precision-Recall: ${escapeHtml(String(data.metrics?.pr_auc ?? '—'))} · F1: ${escapeHtml(String(data.metrics?.f1 ?? '—'))} · Alert Threshold: ${escapeHtml(String(data.threshold ?? '—'))} · Confirmed Outcomes: ${escapeHtml(String(data.feedback_samples_included ?? 0))}`;
    }
    showToast('Risk scoring model updated and activated.', 'success', 'Model Updated');
    refreshDriftAndShadow();
  } catch (err) {
    showToast(err.message, 'danger', 'Retrain Error');
  } finally {
    if (btn) {
      btn.disabled = false;
      btn.textContent = 'Retrain Risk Model';
    }
  }
}
