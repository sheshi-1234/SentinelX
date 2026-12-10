let activeMitre = '';
let debounceTimer = null;
let autoTimer = null;
let currentAlert = null;
let activeDialogHandler = null;
let activeDialogCancel = null;
let cachedVulns = [];
let currentReport = { filename: 'sentinelx-report.md', markdown: '' };

function setActiveNav(el) {
  document.querySelectorAll('.sidebar .nav').forEach(n => n.classList.remove('active'));
  if (el) el.classList.add('active');
}

function showToast(message, type = 'info') {
  const stack = document.getElementById('toastStack');
  if (!stack) return;
  const el = document.createElement('div');
  el.className = `toast ${type}`;
  el.textContent = message;
  stack.appendChild(el);
  setTimeout(() => el.remove(), 3800);
}

function copyText(text, label = 'Copied to clipboard') {
  navigator.clipboard.writeText(text)
    .then(() => showToast(label, 'success'))
    .catch(() => showToast('Clipboard copy failed', 'error'));
}

function openDialog({ title, subtitle = '', submitLabel = 'Save', fields = [], onSubmit, onCancel }) {
  document.getElementById('modalTitle').textContent = title;
  document.getElementById('modalSubtitle').textContent = subtitle;
  document.getElementById('modalSubmitBtn').textContent = submitLabel;
  document.getElementById('modalFields').innerHTML = fields.map(f => {
    const val = esc(f.value ?? '');
    const req = f.required ? 'required' : '';
    const ph = esc(f.placeholder ?? '');
    if (f.type === 'select') {
      const opts = f.options.map(o => `<option value="${esc(o)}" ${o === f.value ? 'selected' : ''}>${esc(o.replace('_', ' '))}</option>`).join('');
      return `<div class="field-group"><label for="dlg_${f.name}">${esc(f.label)}</label><select class="form-control" id="dlg_${f.name}" name="${esc(f.name)}" ${req}>${opts}</select></div>`;
    }
    if (f.type === 'textarea') {
      return `<div class="field-group"><label for="dlg_${f.name}">${esc(f.label)}</label><textarea class="form-control" id="dlg_${f.name}" name="${esc(f.name)}" rows="3" placeholder="${ph}" ${req}>${val}</textarea></div>`;
    }
    return `<div class="field-group"><label for="dlg_${f.name}">${esc(f.label)}</label><input class="form-control" id="dlg_${f.name}" name="${esc(f.name)}" type="${esc(f.type || 'text')}" value="${val}" placeholder="${ph}" ${req}></div>`;
  }).join('');
  activeDialogHandler = onSubmit;
  activeDialogCancel = onCancel || null;
  document.getElementById('actionModal').classList.add('open');
  const firstInput = document.querySelector('#modalFields input, #modalFields select, #modalFields textarea');
  if (firstInput) setTimeout(() => firstInput.focus(), 40);
}

function closeDialog(submitted = false) {
  document.getElementById('actionModal').classList.remove('open');
  const cancelFn = activeDialogCancel;
  activeDialogHandler = null;
  activeDialogCancel = null;
  if (!submitted && cancelFn) cancelFn();
}

async function submitDialog(event) {
  event.preventDefault();
  const data = Object.fromEntries(new FormData(event.target).entries());
  const handler = activeDialogHandler;
  closeDialog(true);
  if (handler) await handler(data);
}

function updateKeyButton() {
  const btn = document.getElementById('keyBtn');
  if (!btn) return;
  const unlocked = !!sessionStorage.getItem('sx_api_key');
  btn.textContent = unlocked ? 'API Key: Unlocked' : 'Unlock API Key';
  btn.classList.toggle('btn-unlocked', unlocked);
}

function requestApiKey() {
  return new Promise((resolve, reject) => {
    const existing = sessionStorage.getItem('sx_api_key') || '';
    openDialog({
      title: 'Session API Key',
      subtitle: 'Stored in sessionStorage for this tab only. Leave blank to lock.',
      submitLabel: 'Save Key',
      fields: [{ name: 'key', label: 'APP_API_KEY', type: 'password', value: existing, placeholder: 'Paste key from .env' }],
      onSubmit: ({ key }) => {
        const trimmed = (key || '').trim();
        if (trimmed) {
          sessionStorage.setItem('sx_api_key', trimmed);
          updateKeyButton();
          showToast('API key unlocked for this session', 'success');
          resolve(trimmed);
        } else {
          sessionStorage.removeItem('sx_api_key');
          updateKeyButton();
          showToast('Session API key cleared', 'info');
          reject(new Error('API key cleared.'));
        }
      },
      onCancel: () => reject(new Error('API key entry cancelled.'))
    });
  });
}

function setSessionKey() {
  requestApiKey().catch(() => {});
}

async function api(path, opts = {}) {
  const write = !!opts.method && opts.method !== 'GET';
  const headers = { 'Content-Type': 'application/json', ...(opts.headers || {}) };
  if (write) {
    let key = sessionStorage.getItem('sx_api_key');
    if (!key) key = await requestApiKey();
    headers['X-API-Key'] = key;
  }
  const r = await fetch('/api' + path, { ...opts, headers });
  if (r.status === 401 || r.status === 403) {
    sessionStorage.removeItem('sx_api_key');
    updateKeyButton();
  }
  if (!r.ok) {
    let detail = r.statusText;
    try { detail = (await r.json()).detail || detail; } catch {}
    throw new Error(detail);
  }
  return r.json();
}

function esc(s) {
  return String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

function fmtTime(iso) {
  try {
    return new Date(iso).toLocaleString(undefined, {
      month: 'short', day: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit'
    });
  } catch {
    return iso || '';
  }
}

function debounceAlerts() {
  clearTimeout(debounceTimer);
  debounceTimer = setTimeout(loadAlerts, 250);
}

function toggleAutoRefresh() {
  clearInterval(autoTimer);
  if (document.getElementById('autoRefresh').checked) {
    autoTimer = setInterval(refresh, 10000);
    showToast('Auto-refresh enabled (10s)', 'info');
  }
}

function alertQueryParams(limit = 100) {
  const p = new URLSearchParams();
  p.set('limit', String(limit));
  const sev = document.getElementById('severityFilter').value;
  const st = document.getElementById('statusFilter').value;
  const q = document.getElementById('searchInput').value.trim();
  const hideSca = document.getElementById('hideSca').checked;
  const customOnly = document.getElementById('customOnly').checked;
  if (sev) p.set('severity', sev);
  if (st) p.set('status', st);
  if (q) p.set('search', q);
  if (activeMitre) p.set('mitre', activeMitre);
  if (hideSca) p.set('hide_sca', 'true');
  if (customOnly) p.set('custom_only', 'true');
  return p.toString();
}

async function refresh() {
  await Promise.all([
    loadStats(),
    loadAnalytics(),
    loadAttackChains(),
    loadMitre(),
    loadAlerts(),
    loadVulnerabilities(),
    loadIncidents(),
    loadIOCs()
  ]);
}

async function loadStats() {
  const hideSca = document.getElementById('hideSca').checked;
  const s = await api('/stats' + (hideSca ? '?hide_sca=true' : ''));
  document.getElementById('total').textContent = s.total_alerts;
  document.getElementById('totalSub').textContent = hideSca ? 'CIS/SCA baseline noise filtered' : 'All ingested detections';
  document.getElementById('open').textContent = s.open_alerts;
  document.getElementById('critical').textContent = s.critical_alerts;
  document.getElementById('incidentsCount').textContent = s.open_incidents;
}

function riskColor(level) {
  const l = String(level || '').toLowerCase();
  if (l === 'critical') return '#f43f5e';
  if (l === 'high') return '#f97316';
  if (l === 'elevated') return '#f59e0b';
  return '#10b981';
}

const RULE_LABELS = {
  '100011': 'PowerShell Exec',
  '100012': 'Encoded PowerShell',
  '100013': 'Account Enum',
  '100014': 'LOLBin Staging',
  '100015': 'Scheduled Task',
  '100016': 'Registry Run Key',
  '23504': 'CVE Medium',
  '23505': 'CVE High',
  '23506': 'CVE Critical'
};

function filterByRule(ruleId) {
  const input = document.getElementById('searchInput');
  if (input) input.value = ruleId;
  loadAlerts();
  document.getElementById('alerts')?.scrollIntoView({ behavior: 'smooth' });
}

async function loadAnalytics() {
  const hideSca = document.getElementById('hideSca').checked;
  const data = await api('/analytics?hide_sca=' + (hideSca ? 'true' : 'false'));
  const score = Number(data.risk_score || 0);
  const level = data.risk_level || 'Low';
  const color = riskColor(level);
  const circumference = 314.16;

  document.getElementById('riskScoreValue').textContent = score;
  const ring = document.getElementById('riskScoreRing');
  ring.style.strokeDashoffset = String(circumference - (circumference * Math.min(100, Math.max(0, score))) / 100);
  ring.style.stroke = color;

  const badge = document.getElementById('riskLevelBadge');
  badge.textContent = level;
  badge.className = `pill ${level.toLowerCase()}`;

  const endpoints = data.endpoint_risks || [];
  const epEl = document.getElementById('endpointRisks');
  epEl.innerHTML = endpoints.map(ep => `
    <div class="ep-row">
      <div class="ep-row-top">
        <strong>${esc(ep.agent)}</strong>
        <span class="pill ${esc(ep.risk_level.toLowerCase())}">${ep.risk_score}/100</span>
      </div>
      <div class="ep-bar-track">
        <div class="ep-bar-fill" style="width:${Math.min(100, ep.risk_score)}%;background:${riskColor(ep.risk_level)}"></div>
      </div>
      <div class="ep-row-meta">Open: ${ep.open_alerts} &middot; Crit: ${ep.critical} &middot; High: ${ep.high} &middot; Med: ${ep.medium}</div>
    </div>
  `).join('') || '<div class="empty-state">No endpoint telemetry scored yet.</div>';

  const topRulesEl = document.getElementById('topRulesGrid');
  if (topRulesEl) {
    topRulesEl.innerHTML = (data.top_rules || []).map(r => {
      const rid = String(r.rule_id || '');
      const isCustom = rid.length >= 6 && rid.startsWith('1');
      const label = RULE_LABELS[rid] || (isCustom ? 'Custom Rule' : 'Wazuh Rule');
      return `
        <button class="rule-chip" onclick="filterByRule('${esc(rid)}')" title="Filter queue by Rule ${esc(rid)}">
          <div class="rule-chip-left">
            <span class="code-tag ${isCustom ? 'mitre-tag' : ''}">${esc(rid)}</span>
            <span class="rule-chip-name">${esc(label)}</span>
          </div>
          <span class="rule-chip-count">${r.count}</span>
        </button>
      `;
    }).join('') || '<div class="empty-state" style="grid-column:1/-1">No rule hits recorded.</div>';
  }

  const trend = data.trend || [];
  const trendEl = document.getElementById('trendChart');
  if (trend.length) {
    const maxVal = Math.max(...trend.map(t => Number(t.total || 0)), 1);
    const logMax = Math.log10(maxVal + 1);
    trendEl.innerHTML = trend.map(t => {
      const total = Number(t.total || 0);
      const crit = Number(t.critical || 0);
      const high = Number(t.high || 0);
      const hPct = Math.max(12, Math.round((Math.log10(total + 1) / logMax) * 100));
      const critPct = total > 0 ? Math.min(100, Math.round(((crit + high) / total) * 100)) : 0;
      return `
        <div class="trend-col" title="${esc(t.bucket)}: ${total} total (${crit} critical, ${high} high)">
          <span class="trend-val">${total}</span>
          <div class="trend-bar-wrap">
            <div class="trend-bar" style="height:${hPct}%">
              ${critPct > 0 ? `<div class="trend-bar-crit" style="height:${critPct}%"></div>` : ''}
            </div>
          </div>
          <span class="trend-lbl">${esc(String(t.bucket || '').slice(-5))}</span>
        </div>
      `;
    }).join('');
  } else {
    trendEl.innerHTML = '<div class="empty-state" style="width:100%">No time-series data yet.</div>';
  }

  const sev = data.severity_breakdown || {};
  const rawTotal = Object.values(sev).reduce((a, b) => a + Number(b || 0), 0);
  const sevTotal = rawTotal || 1;
  document.getElementById('severityBars').innerHTML = ['critical', 'high', 'medium', 'low', 'info'].map(k => {
    const count = Number(sev[k] || 0);
    const pct = Math.round((count / sevTotal) * 100);
    return `
      <div class="sev-bar-row">
        <span>${k}</span>
        <div class="sev-track"><div class="sev-fill ${k}" style="width:${pct}%"></div></div>
        <span>${count}</span>
      </div>
    `;
  }).join('');

  const summaryEl = document.getElementById('telemetrySummary');
  if (summaryEl) {
    const highCrit = Number(sev.critical || 0) + Number(sev.high || 0);
    const highCritPct = rawTotal ? Math.round((highCrit / rawTotal) * 100) : 0;
    const peak = trend.reduce((best, t) => (!best || Number(t.total || 0) > Number(best.total || 0) ? t : best), null);
    const topEp = endpoints.reduce((best, ep) => (!best || Number(ep.risk_score || 0) > Number(best.risk_score || 0) ? ep : best), null);

    summaryEl.innerHTML = `
      <div class="telemetry-stat">
        <label>High / Crit Share</label>
        <strong>${highCritPct}%</strong>
        <small>${highCrit} of ${rawTotal} alerts</small>
      </div>
      <div class="telemetry-stat">
        <label>Peak Bucket</label>
        <strong>${peak ? Number(peak.total || 0) : 0} alerts</strong>
        <small>${peak ? esc(peak.bucket) : 'No trend data'}</small>
      </div>
      <div class="telemetry-stat">
        <label>Top Risk Host</label>
        <strong title="${topEp ? esc(topEp.agent) : ''}">${topEp ? esc(topEp.agent) : '—'}</strong>
        <small>${topEp ? `${topEp.risk_score}/100 &middot; ${endpoints.length} hosts` : 'No endpoints'}</small>
      </div>
    `;
  }
}

async function loadMitre() {
  const hideSca = document.getElementById('hideSca').checked;
  const rows = await api('/mitre?hide_sca=' + (hideSca ? 'true' : 'false'));
  const clearBtn = document.getElementById('clearMitreBtn');
  clearBtn.style.display = activeMitre ? 'inline-flex' : 'none';
  document.getElementById('mitreChips').innerHTML = rows.map(m => `
    <button class="mitre-chip ${activeMitre === m.technique ? 'active' : ''}" onclick="filterMitre('${esc(m.technique)}')">
      <span>${esc(m.technique)}</span>
      <b>${m.count}</b>
    </button>
  `).join('') || '<div class="empty-state">No MITRE ATT&amp;CK mappings in current view.</div>';
}

function filterMitre(tid) {
  activeMitre = (activeMitre === tid) ? '' : tid;
  loadMitre();
  loadAlerts();
}

function clearMitreFilter() {
  activeMitre = '';
  loadMitre();
  loadAlerts();
}

async function loadAlerts() {
  const rows = await api('/alerts?' + alertQueryParams(100));
  const badge = document.getElementById('alertCountBadge');
  if (badge) badge.textContent = `${rows.length} shown`;
  document.getElementById('alertRows').innerHTML = rows.map(a => `
    <tr>
      <td><span class="pill ${esc(a.severity)}">${esc(a.severity)}</span></td>
      <td class="mono-muted">${esc(fmtTime(a.timestamp))}</td>
      <td>
        <span class="det-title">${esc(a.title)}</span>
        <span class="det-desc" title="${esc(a.description)}">${esc(a.description)}</span>
      </td>
      <td class="mono">${esc(a.agent)}</td>
      <td class="mono-muted">${esc(a.src_ip || '—')}</td>
      <td><span class="code-tag">${esc(a.rule_id || '—')}</span></td>
      <td>${a.mitre_id ? `<span class="code-tag mitre-tag">${esc(a.mitre_id)}</span>` : '<span class="mono-muted">—</span>'}</td>
      <td><span class="status-pill status-${esc(a.status)}">${esc(String(a.status || '').replace('_', ' '))}</span></td>
      <td><button class="btn btn-ghost btn-sm" onclick="inspectAlert(${a.id})">Inspect</button></td>
    </tr>
  `).join('') || '<tr><td colspan="9" class="empty-cell">No alerts match the active filters.</td></tr>';
}

async function loadAttackChains() {
  const panel = document.getElementById('chainsPanel');
  const listEl = document.getElementById('attackChainsList');
  const badge = document.getElementById('chainsCountBadge');
  if (!panel || !listEl) return;

  const statusFilter = document.getElementById('chainStatusFilter')?.value || '';
  const allChains = await api('/chains');
  if (!allChains.length) {
    panel.style.display = 'none';
    return;
  }

  panel.style.display = 'block';
  const openCount = allChains.filter(c => c.status === 'OPEN').length;
  if (badge) badge.textContent = `${openCount} open / ${allChains.length} total`;

  const visible = statusFilter ? allChains.filter(c => c.status === statusFilter) : allChains;

  listEl.innerHTML = visible.map(c => {
    const sevClass = String(c.severity || 'high').toLowerCase();
    const statusClass = String(c.status || 'open').toLowerCase();
    const flowHtml = (c.tactics || [])
      .map(t => `<span class="tactic-pill">${esc(t)}</span>`)
      .join('<span class="tactic-arrow">&rarr;</span>');
    const techHtml = (c.techniques || [])
      .map(tid => `<span class="code-tag mitre-tag">${esc(tid)}</span>`)
      .join(' ');

    return `
      <div class="chain-card">
        <div class="chain-card-top">
          <strong>${esc(c.chain_name)}</strong>
          <div class="chain-badges">
            <span class="pill ${esc(sevClass)}">${esc(c.severity)}</span>
            <span class="status-pill status-${esc(statusClass)}">${esc(c.status.replace('_', ' '))}</span>
          </div>
        </div>
        <div class="list-card-meta">
          CHAIN-${c.id} &middot; Host: ${esc(c.agent)} &middot; Risk: ${c.risk_score}/100 &middot; ${c.alert_count} alerts &middot; Last: ${esc(fmtTime(c.last_seen))}
        </div>
        <div class="chain-flow">${flowHtml}</div>
        <div class="chain-flow">${techHtml}</div>
        <div class="list-card-foot">
          <button class="btn btn-ghost btn-sm" onclick="inspectChain(${c.id})">Inspect Chain</button>
          <button class="btn btn-ghost btn-sm" onclick="openChainStatusDialog(${c.id}, '${esc(c.status)}')">Update Status</button>
        </div>
      </div>
    `;
  }).join('') || '<div class="empty-state">No attack chains match this status filter.</div>';
}

async function inspectChain(chainId) {
  const drawer = document.getElementById('alertDrawer');
  document.getElementById('mMeta').textContent = 'LOADING CHAIN #' + chainId;
  document.getElementById('mTitle').textContent = 'Fetching correlated kill chain...';
  document.getElementById('mBody').innerHTML = '';
  drawer.classList.add('open');

  try {
    const c = await api('/chains/' + chainId);
    const sevClass = String(c.severity || 'high').toLowerCase();
    const statusOptions = ['OPEN', 'INVESTIGATING', 'CONTAINED', 'RESOLVED', 'FALSE_POSITIVE']
      .map(s => `<option value="${s}" ${c.status === s ? 'selected' : ''}>${s.replace('_', ' ')}</option>`)
      .join('');
    const flowHtml = (c.tactics || [])
      .map(t => `<span class="tactic-pill">${esc(t)}</span>`)
      .join('<span class="tactic-arrow">&rarr;</span>');

    document.getElementById('mMeta').textContent = `ATTACK CHAIN #${c.id} · ${fmtTime(c.first_seen)} → ${fmtTime(c.last_seen)}`;
    document.getElementById('mTitle').textContent = c.chain_name;

    const timelineHtml = (c.alerts || []).map((a, idx) => `
      <div class="chain-step">
        <div class="chain-step-info">
          <div class="chain-step-meta">
            <span class="mono-muted">#${idx + 1} · ${esc(fmtTime(a.timestamp))}</span>
            <span class="pill ${esc(a.severity)}">${esc(a.severity)}</span>
            ${a.rule_id ? `<span class="code-tag">Rule ${esc(a.rule_id)}</span>` : ''}
            ${a.mitre_id ? `<span class="code-tag mitre-tag">${esc(a.mitre_id)}</span>` : ''}
          </div>
          <span class="det-title">${esc(a.title)}</span>
        </div>
        <button class="btn btn-ghost btn-sm" onclick="inspectAlert(${a.id})">Inspect</button>
      </div>
    `).join('') || '<div class="empty-state">No linked alerts found.</div>';

    document.getElementById('mBody').innerHTML = `
      <div class="kv-grid">
        <div class="kv-card"><label>Severity</label><span class="pill ${esc(sevClass)}">${esc(c.severity)}</span></div>
        <div class="kv-card"><label>Endpoint</label><span class="mono">${esc(c.agent)}</span></div>
        <div class="kv-card"><label>Risk Score</label><span class="mono">${c.risk_score}/100</span></div>
        <div class="kv-card"><label>Linked Alerts</label><span class="mono">${c.alert_count}</span></div>
      </div>
      <div class="desc-box">
        <div class="sub-eyebrow" style="margin-bottom:8px;">Correlated Kill-Chain Progression</div>
        <div class="chain-flow">${flowHtml}</div>
      </div>
      <div class="actions-bar">
        <select id="cStatus" class="select-input">${statusOptions}</select>
        <button class="btn btn-primary btn-sm" onclick="saveChainStatus(${c.id})">Update Chain Status</button>
      </div>
      <div>
        <div class="sub-eyebrow" style="margin-bottom:8px;">Chronological Linked Alerts</div>
        <div class="chain-timeline">${timelineHtml}</div>
      </div>
    `;
  } catch (e) {
    document.getElementById('mBody').innerHTML = `<div class="empty-state">Error loading attack chain: ${esc(e.message)}</div>`;
  }
}

async function saveChainStatus(chainId) {
  const status = document.getElementById('cStatus').value;
  try {
    await api(`/chains/${chainId}`, { method: 'PATCH', body: JSON.stringify({ status }) });
    showToast(`CHAIN-${chainId} marked as ${status.replace('_', ' ')}`, 'success');
    await refresh();
    await inspectChain(chainId);
  } catch (e) {
    showToast(e.message, 'error');
  }
}

function openChainStatusDialog(chainId, current) {
  openDialog({
    title: `Update Attack Chain CHAIN-${chainId}`,
    subtitle: 'Change correlated kill-chain status',
    submitLabel: 'Update',
    fields: [
      {
        name: 'status',
        label: 'Status',
        type: 'select',
        value: current === 'OPEN' ? 'INVESTIGATING' : current,
        options: ['OPEN', 'INVESTIGATING', 'CONTAINED', 'RESOLVED', 'FALSE_POSITIVE']
      }
    ],
    onSubmit: async ({ status }) => {
      try {
        await api(`/chains/${chainId}`, { method: 'PATCH', body: JSON.stringify({ status }) });
        showToast(`CHAIN-${chainId} updated to ${status.replace('_', ' ')}`, 'success');
        await refresh();
      } catch (e) {
        showToast(e.message, 'error');
      }
    }
  });
}

async function loadVulnerabilities() {
  const data = await api('/vulnerabilities?limit=60');
  cachedVulns = data.items || [];
  const s = data.summary || { total_weaknesses: 0, critical_high: 0, medium: 0, low_info: 0 };
  document.getElementById('vulnBadge').textContent = `${s.total_weaknesses} weaknesses`;
  document.getElementById('vulnSummaryBar').innerHTML = `
    <span class="pill critical">Crit / High: ${s.critical_high}</span>
    <span class="pill medium">Medium: ${s.medium}</span>
    <span class="pill info">Low / Info: ${s.low_info}</span>
  `;
  renderVulnerabilities();
}

function renderVulnerabilities() {
  const q = (document.getElementById('vulnSearch')?.value || '').trim().toLowerCase();
  const sev = document.getElementById('vulnSeverityFilter')?.value || '';
  const filtered = cachedVulns.filter(v => {
    if (sev && v.severity !== sev) return false;
    if (q) {
      const hay = `${v.cve} ${v.rule_id} ${v.agent} ${v.title} ${v.remediation} ${v.category}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });
  document.getElementById('vulnRows').innerHTML = filtered.map(v => `
    <tr>
      <td><span class="priority-score">${v.priority_score}/100</span></td>
      <td><span class="pill ${esc(v.severity)}">${esc(v.severity)}</span></td>
      <td><span class="code-tag ${v.cve ? 'mitre-tag' : ''}">${esc(v.cve || 'Rule ' + v.rule_id)}</span></td>
      <td class="mono-muted">${esc(v.category)}</td>
      <td class="mono">${esc(v.agent)}</td>
      <td>
        <span class="det-title">${esc(v.title)}</span>
        <span class="det-desc" title="${esc(v.remediation)}">${esc(v.remediation)}</span>
      </td>
      <td class="mono-muted">${v.occurrences}</td>
      <td><button class="btn btn-ghost btn-sm" onclick="inspectAlert(${v.alert_id})">Inspect</button></td>
    </tr>
  `).join('') || '<tr><td colspan="8" class="empty-cell">No vulnerabilities or misconfigurations match this filter.</td></tr>';
}

function renderPlaybookBlock(pb) {
  if (!pb) return '';
  const section = (label, steps) => (steps && steps.length) ? `
    <div class="playbook-phase">
      <h4>${label}</h4>
      ${steps.map(step => `<label class="playbook-step"><input type="checkbox"><span>${esc(step)}</span></label>`).join('')}
    </div>
  ` : '';
  return `
    <div class="playbook-box">
      <div class="playbook-head">
        <strong>Response Playbook: ${esc(pb.name)}</strong>
        <span class="code-tag">${esc(pb.id)} &middot; ${esc(pb.tactic)}</span>
      </div>
      <div class="playbook-summary">${esc(pb.summary)}</div>
      ${section('Containment', pb.containment)}
      ${section('Investigation', pb.investigation)}
      ${section('Remediation', pb.remediation)}
    </div>
  `;
}

async function inspectAlert(id) {
  const drawer = document.getElementById('alertDrawer');
  document.getElementById('mMeta').textContent = 'LOADING ALERT #' + id;
  document.getElementById('mTitle').textContent = 'Fetching raw telemetry...';
  document.getElementById('mBody').innerHTML = '';
  drawer.classList.add('open');
  try {
    const a = await api('/alerts/' + id);
    currentAlert = a;
    document.getElementById('mMeta').textContent = `ALERT #${a.id} · RULE ${a.rule_id || 'N/A'} · ${fmtTime(a.timestamp)}`;
    document.getElementById('mTitle').textContent = a.title;

    const decodedHtml = (a.decoded_commands && a.decoded_commands.length)
      ? `<div class="decoded-box">
          <div class="decoded-head">
            <strong>DECODED POWERSHELL PAYLOAD (UTF-16LE BASE64)</strong>
            <button class="btn btn-ghost btn-sm" onclick="copyDecodedPayload()">Copy Payload</button>
          </div>
          ${a.decoded_commands.map(d => `<pre>${esc(d.decoded)}</pre>`).join('')}
        </div>`
      : '';

    const statusOptions = ['new', 'investigating', 'resolved', 'false_positive']
      .map(s => `<option value="${s}" ${a.status === s ? 'selected' : ''}>${s.replace('_', ' ')}</option>`).join('');

    document.getElementById('mBody').innerHTML = `
      <div class="kv-grid">
        <div class="kv-card"><label>Severity</label><span class="pill ${esc(a.severity)}">${esc(a.severity)}</span></div>
        <div class="kv-card"><label>Endpoint</label><span class="mono">${esc(a.agent)}</span></div>
        <div class="kv-card"><label>Source IP</label><span class="mono">${esc(a.src_ip || '—')}</span></div>
        <div class="kv-card"><label>MITRE ATT&amp;CK</label><span class="mono">${esc(a.mitre_id || '—')}</span></div>
      </div>
      <div class="desc-box">${esc(a.description)}</div>
      ${decodedHtml}
      <div class="actions-bar">
        <select id="mStatus" class="select-input">${statusOptions}</select>
        <button class="btn btn-primary btn-sm" onclick="saveAlertStatus(${a.id})">Update Status</button>
        <button class="btn btn-ghost btn-sm" onclick="escalateCurrentAlert()">+ Escalate to Incident</button>
        ${a.src_ip ? `<button class="btn btn-ghost btn-sm" onclick="extractIocFromAlert()">+ Add IP to IOC</button>` : ''}
      </div>
      ${renderPlaybookBlock(a.playbook)}
      <details class="raw-box" open>
        <summary>
          <span>Raw Wazuh / Sysmon Telemetry JSON</span>
          <button class="btn btn-ghost btn-sm" type="button" onclick="event.preventDefault();copyRawEvent()">Copy JSON</button>
        </summary>
        <div class="raw-inner"><pre>${esc(JSON.stringify(a.raw_event, null, 2))}</pre></div>
      </details>
    `;
  } catch (e) {
    document.getElementById('mBody').innerHTML = `<div class="empty-state">Error loading alert: ${esc(e.message)}</div>`;
  }
}

function copyDecodedPayload() {
  if (!currentAlert || !currentAlert.decoded_commands?.length) return;
  copyText(currentAlert.decoded_commands.map(d => d.decoded).join('\n'), 'Decoded payload copied');
}

function copyRawEvent() {
  if (!currentAlert) return;
  copyText(JSON.stringify(currentAlert.raw_event, null, 2), 'Raw telemetry JSON copied');
}

function closeDrawer() {
  document.getElementById('alertDrawer').classList.remove('open');
}

async function saveAlertStatus(id) {
  const status = document.getElementById('mStatus').value;
  try {
    await api(`/alerts/${id}/status`, { method: 'POST', body: JSON.stringify({ status }) });
    showToast(`Alert #${id} marked as ${status.replace('_', ' ')}`, 'success');
    await refresh();
    await inspectAlert(id);
  } catch (e) {
    showToast(e.message, 'error');
  }
}

function escalateCurrentAlert() {
  if (!currentAlert) return;
  const a = currentAlert;
  const decodedNote = (a.decoded_commands && a.decoded_commands.length)
    ? ` | Decoded PS: ${a.decoded_commands[0].decoded}` : '';
  const defaultNotes = `Alert #${a.id} on ${a.agent} (${a.src_ip || 'no IP'}) | MITRE: ${a.mitre_id || 'N/A'}${decodedNote}`;
  openDialog({
    title: 'Escalate Alert to Incident',
    subtitle: `Creating tracked case for Alert #${a.id}`,
    submitLabel: 'Create Incident',
    fields: [
      { name: 'title', label: 'Incident Title', value: `[Rule ${a.rule_id}] ${a.title}`, required: true },
      { name: 'owner', label: 'Assigned Analyst', value: 'SOC Analyst', required: true },
      { name: 'notes', label: 'Investigation Notes', type: 'textarea', value: defaultNotes }
    ],
    onSubmit: async ({ title, owner, notes }) => {
      try {
        await api('/incidents', {
          method: 'POST',
          body: JSON.stringify({ title, severity: a.severity, owner, notes, alert_id: a.id })
        });
        await api(`/alerts/${a.id}/status`, { method: 'POST', body: JSON.stringify({ status: 'investigating' }) });
        showToast('Alert escalated to Incident Queue', 'success');
        await refresh();
        closeDrawer();
      } catch (e) {
        showToast(e.message, 'error');
      }
    }
  });
}

function extractIocFromAlert() {
  if (!currentAlert || !currentAlert.src_ip) return;
  const a = currentAlert;
  openDialog({
    title: 'Add Indicator to IOC Library',
    subtitle: `Source IP extracted from Alert #${a.id}`,
    submitLabel: 'Add IOC',
    fields: [
      { name: 'indicator', label: 'IP Indicator', value: a.src_ip, required: true },
      { name: 'risk', label: 'Risk Classification', type: 'select', value: 'high', options: ['unknown', 'low', 'medium', 'high', 'malicious'] }
    ],
    onSubmit: async ({ indicator, risk }) => {
      try {
        await api('/iocs', {
          method: 'POST',
          body: JSON.stringify({
            indicator,
            indicator_type: 'ip',
            risk,
            source: `Alert #${a.id} (Rule ${a.rule_id})`,
            notes: a.title
          })
        });
        await loadIOCs();
        showToast(`Added ${indicator} to IOC Library`, 'success');
      } catch (e) {
        showToast(e.message, 'error');
      }
    }
  });
}

async function loadIncidents() {
  const rows = await api('/incidents');
  document.getElementById('incidentRows').innerHTML = rows.map(x => `
    <div class="list-card">
      <div class="list-card-top">
        <strong>${esc(x.title)}</strong>
        <span class="pill ${esc(x.severity)}">${esc(x.severity)}</span>
      </div>
      <div class="list-card-meta">INC-${x.id} &middot; ${esc(x.status)} &middot; Owner: ${esc(x.owner)}${x.alert_id ? ' &middot; Alert #' + x.alert_id : ''}</div>
      ${x.notes ? `<div class="list-card-notes">${esc(x.notes)}</div>` : ''}
      <div class="list-card-foot">
        <button class="btn btn-ghost btn-sm" onclick="openIncidentReport(${x.id})">Case Report</button>
        <button class="btn btn-ghost btn-sm" onclick="updateIncidentStatus(${x.id}, '${esc(x.status)}')">Update Status</button>
      </div>
    </div>
  `).join('') || '<div class="empty-state">No incidents escalated yet.</div>';
}

function updateIncidentStatus(id, current) {
  openDialog({
    title: `Update Incident INC-${id}`,
    subtitle: 'Change investigation lifecycle stage',
    submitLabel: 'Update',
    fields: [
      { name: 'status', label: 'Status', type: 'select', value: current === 'open' ? 'investigating' : current, options: ['open', 'investigating', 'contained', 'closed'] }
    ],
    onSubmit: async ({ status }) => {
      try {
        await api(`/incidents/${id}`, { method: 'PATCH', body: JSON.stringify({ status }) });
        showToast(`INC-${id} updated to ${status}`, 'success');
        refresh();
      } catch (e) {
        showToast(e.message, 'error');
      }
    }
  });
}

async function loadIOCs() {
  const rows = await api('/iocs');
  document.getElementById('iocRows').innerHTML = rows.map(x => {
    const [baseNote, enrichedPart] = String(x.notes || '').split(' || Enriched:');
    const cleanEnriched = enrichedPart ? enrichedPart.trim() : (baseNote.startsWith('Enriched:') ? baseNote.replace(/^Enriched:\s*/, '') : '');
    const cleanNote = baseNote.startsWith('Enriched:') ? '' : baseNote.trim();
    return `
      <div class="list-card">
        <div class="list-card-top">
          <span class="code-tag">${esc(x.indicator)}</span>
          <span class="pill ${x.risk === 'malicious' ? 'critical' : x.risk === 'high' ? 'high' : x.risk === 'medium' ? 'medium' : 'info'}">${esc(x.risk)}</span>
        </div>
        <div class="list-card-meta">${esc(String(x.indicator_type || '').toUpperCase())} &middot; ${esc(x.source || 'Manual')}</div>
        ${cleanNote ? `<div class="list-card-notes">${esc(cleanNote)}</div>` : ''}
        ${cleanEnriched ? `<div class="enrich-strip">${esc(cleanEnriched)}</div>` : ''}
        <div class="list-card-foot">
          <button class="btn btn-ghost btn-sm" onclick="enrichIoc(${x.id})">Enrich Indicator</button>
        </div>
      </div>
    `;
  }).join('') || '<div class="empty-state">No indicators stored yet.</div>';
}

async function enrichIoc(id) {
  try {
    showToast('Enriching indicator...', 'info');
    const res = await api(`/iocs/${id}/enrich`, { method: 'POST' });
    await loadIOCs();
    showToast(`Enriched: ${res.enrichment.summary}`, 'success');
  } catch (e) {
    showToast('Enrichment failed: ' + e.message, 'error');
  }
}

async function openIncidentReport(id) {
  try {
    const r = await api(`/reports/incidents/${id}`);
    const inc = r.incident;
    const al = r.linked_alert;
    const pb = r.playbook;
    currentReport = { filename: `SentinelX-INC-${inc.id}-Report.md`, markdown: r.markdown };

    document.getElementById('reportModalTitle').textContent = `Investigation Report — INC-${inc.id}`;
    document.getElementById('reportModalMeta').textContent = `Generated ${fmtTime(r.generated_at)}`;

    const decodedHtml = (r.decoded_commands && r.decoded_commands.length)
      ? `<h2>Decoded Obfuscated Payloads</h2>${r.decoded_commands.map(d => `<pre>${esc(d.decoded)}</pre>`).join('')}`
      : '';

    const iocHtml = (r.related_iocs && r.related_iocs.length)
      ? `<table><thead><tr><th>Indicator</th><th>Type</th><th>Risk</th><th>Source</th></tr></thead><tbody>${r.related_iocs.map(i => `<tr><td>${esc(i.indicator)}</td><td>${esc(i.indicator_type)}</td><td>${esc(i.risk)}</td><td>${esc(i.source)}</td></tr>`).join('')}</tbody></table>`
      : '<p>No linked IOCs recorded for this case.</p>';

    document.getElementById('reportSheet').innerHTML = `
      <h1>SentinelX Security Investigation Report — INC-${inc.id}</h1>
      <div class="report-meta-grid">
        <div><small>Incident Title</small><strong>${esc(inc.title)}</strong></div>
        <div><small>Severity / Status</small><strong>${esc(inc.severity.toUpperCase())} &middot; ${esc(inc.status)}</strong></div>
        <div><small>Assigned Analyst</small><strong>${esc(inc.owner)}</strong></div>
      </div>
      <h2>1. Executive Summary</h2>
      <p>${esc(inc.notes || 'No investigation notes recorded.')}</p>
      <h2>2. Triggering Detection &amp; Telemetry</h2>
      ${al ? `
        <table>
          <tbody>
            <tr><th>Alert ID</th><td>#${al.id}</td><th>Timestamp</th><td>${esc(fmtTime(al.timestamp))}</td></tr>
            <tr><th>Endpoint</th><td>${esc(al.agent)}</td><th>Source IP</th><td>${esc(al.src_ip || 'N/A')}</td></tr>
            <tr><th>Wazuh Rule</th><td>${esc(al.rule_id || 'N/A')}</td><th>MITRE ATT&amp;CK</th><td>${esc(al.mitre_id || 'N/A')}</td></tr>
            <tr><th>Detection</th><td colspan="3"><strong>${esc(al.title)}</strong><br>${esc(al.description)}</td></tr>
          </tbody>
        </table>
      ` : '<p>Manually opened case without a linked alert.</p>'}
      ${decodedHtml}
      <h2>Indicators of Compromise (IOCs)</h2>
      ${iocHtml}
      <h2>Response Playbook — ${esc(pb.id)} (${esc(pb.name)})</h2>
      <h3>Containment</h3><ul>${pb.containment.map(s => `<li>${esc(s)}</li>`).join('')}</ul>
      <h3>Investigation</h3><ul>${pb.investigation.map(s => `<li>${esc(s)}</li>`).join('')}</ul>
      <h3>Remediation</h3><ul>${pb.remediation.map(s => `<li>${esc(s)}</li>`).join('')}</ul>
    `;
    document.getElementById('reportModal').classList.add('open');
  } catch (e) {
    showToast('Failed to generate report: ' + e.message, 'error');
  }
}

async function openExecutiveReport() {
  try {
    const hideSca = document.getElementById('hideSca').checked;
    const r = await api('/reports/executive?hide_sca=' + (hideSca ? 'true' : 'false'));
    currentReport = { filename: 'SentinelX-Executive-SOC-Report.md', markdown: r.markdown };

    document.getElementById('reportModalTitle').textContent = 'Executive SOC Operations Report';
    document.getElementById('reportModalMeta').textContent = `Generated ${fmtTime(r.generated_at)}`;

    const st = r.stats;
    const an = r.analytics;
    const vulns = r.vulnerabilities?.items || [];
    const vs = r.vulnerabilities?.summary || { total_weaknesses: 0, critical_high: 0 };

    document.getElementById('reportSheet').innerHTML = `
      <h1>SentinelX Executive SOC Operations Report</h1>
      <div class="report-meta-grid">
        <div><small>Environment Risk Score</small><strong>${an.risk_score}/100 (${esc(an.risk_level)})</strong></div>
        <div><small>Open Triage / Critical</small><strong>${st.open_alerts} Open &middot; ${st.critical_alerts} Critical</strong></div>
        <div><small>Weaknesses / Open Cases</small><strong>${vs.total_weaknesses} Weaknesses &middot; ${st.open_incidents} Cases</strong></div>
      </div>
      <h2>1. Endpoint Risk Posture</h2>
      <table>
        <thead><tr><th>Endpoint</th><th>Risk Score</th><th>Level</th><th>Open Alerts</th><th>Critical</th><th>High</th></tr></thead>
        <tbody>
          ${(an.endpoint_risks || []).map(ep => `<tr><td>${esc(ep.agent)}</td><td>${ep.risk_score}/100</td><td>${esc(ep.risk_level)}</td><td>${ep.open_alerts}</td><td>${ep.critical}</td><td>${ep.high}</td></tr>`).join('') || '<tr><td colspan="6">No endpoint data.</td></tr>'}
        </tbody>
      </table>
      <h2>2. Active MITRE ATT&amp;CK Techniques</h2>
      <table>
        <thead><tr><th>Technique ID</th><th>Detections</th></tr></thead>
        <tbody>
          ${(r.mitre || []).map(m => `<tr><td>${esc(m.technique)}</td><td>${m.count}</td></tr>`).join('') || '<tr><td colspan="2">No MITRE mappings in scope.</td></tr>'}
        </tbody>
      </table>
      <h2>3. Top Prioritized Vulnerabilities &amp; Weaknesses</h2>
      <table>
        <thead><tr><th>Priority</th><th>Severity</th><th>CVE / Rule</th><th>Endpoint</th><th>Finding</th></tr></thead>
        <tbody>
          ${vulns.slice(0, 10).map(v => `<tr><td>${v.priority_score}/100</td><td>${esc(v.severity.toUpperCase())}</td><td>${esc(v.cve || 'Rule ' + v.rule_id)}</td><td>${esc(v.agent)}</td><td>${esc(v.title)}</td></tr>`).join('') || '<tr><td colspan="5">No vulnerabilities recorded.</td></tr>'}
        </tbody>
      </table>
      <h2>4. Incident Queue Summary</h2>
      <table>
        <thead><tr><th>ID</th><th>Title</th><th>Severity</th><th>Status</th><th>Owner</th></tr></thead>
        <tbody>
          ${(r.incidents || []).slice(0, 10).map(i => `<tr><td>INC-${i.id}</td><td>${esc(i.title)}</td><td>${esc(i.severity.toUpperCase())}</td><td>${esc(i.status)}</td><td>${esc(i.owner)}</td></tr>`).join('') || '<tr><td colspan="5">No incidents recorded.</td></tr>'}
        </tbody>
      </table>
    `;
    document.getElementById('reportModal').classList.add('open');
  } catch (e) {
    showToast('Failed to generate executive report: ' + e.message, 'error');
  }
}

function closeReportModal() {
  document.getElementById('reportModal').classList.remove('open');
}

function copyReportMd() {
  if (currentReport.markdown) copyText(currentReport.markdown, 'Markdown report copied');
}

function downloadReportMd() {
  if (!currentReport.markdown) return;
  const a = document.createElement('a');
  a.href = URL.createObjectURL(new Blob([currentReport.markdown], { type: 'text/markdown' }));
  a.download = currentReport.filename;
  a.click();
  URL.revokeObjectURL(a.href);
  showToast(`Downloaded ${currentReport.filename}`, 'success');
}

function printReport() {
  window.print();
}

function newIncident() {
  openDialog({
    title: 'New Security Incident',
    subtitle: 'Manually open a tracked SOC case',
    submitLabel: 'Create Incident',
    fields: [
      { name: 'title', label: 'Incident Title', placeholder: 'e.g. Suspicious PowerShell Persistence on WIN10', required: true },
      { name: 'severity', label: 'Severity', type: 'select', value: 'high', options: ['critical', 'high', 'medium', 'low'] },
      { name: 'owner', label: 'Owner', value: 'SOC Analyst' },
      { name: 'notes', label: 'Notes', type: 'textarea', placeholder: 'Initial triage observations...' }
    ],
    onSubmit: async ({ title, severity, owner, notes }) => {
      try {
        await api('/incidents', { method: 'POST', body: JSON.stringify({ title, severity, owner, notes }) });
        showToast('Incident created', 'success');
        refresh();
      } catch (e) {
        showToast(e.message, 'error');
      }
    }
  });
}

function newIOC() {
  openDialog({
    title: 'Add Threat Indicator (IOC)',
    subtitle: 'Track malicious IPs, domains, URLs, or file hashes',
    submitLabel: 'Save IOC',
    fields: [
      { name: 'indicator', label: 'Indicator Value', placeholder: 'e.g. 192.168.118.129 or SHA256 hash', required: true },
      { name: 'indicator_type', label: 'Type', type: 'select', value: 'ip', options: ['ip', 'domain', 'hash', 'url'] },
      { name: 'risk', label: 'Risk Level', type: 'select', value: 'high', options: ['unknown', 'low', 'medium', 'high', 'malicious'] },
      { name: 'notes', label: 'Context / Notes', placeholder: 'Where was this indicator observed?' }
    ],
    onSubmit: async ({ indicator, indicator_type, risk, notes }) => {
      try {
        await api('/iocs', { method: 'POST', body: JSON.stringify({ indicator, indicator_type, risk, source: 'Manual', notes }) });
        showToast(`Added ${indicator} to IOC Library`, 'success');
        refresh();
      } catch (e) {
        showToast(e.message, 'error');
      }
    }
  });
}

async function exportAlerts() {
  try {
    const rows = await api('/alerts?' + alertQueryParams(500));
    const cols = ['id', 'timestamp', 'severity', 'title', 'agent', 'src_ip', 'rule_id', 'mitre_id', 'status'];
    const csv = [cols.join(','), ...rows.map(r => cols.map(c => '"' + String(r[c] ?? '').replaceAll('"', '""') + '"').join(','))].join('\n');
    const a = document.createElement('a');
    a.href = URL.createObjectURL(new Blob([csv], { type: 'text/csv' }));
    a.download = 'sentinelx-alerts.csv';
    a.click();
    URL.revokeObjectURL(a.href);
    showToast(`Exported ${rows.length} alerts to CSV`, 'success');
  } catch (e) {
    showToast('Export failed: ' + e.message, 'error');
  }
}

document.addEventListener('keydown', e => {
  if (e.key === 'Escape') {
    if (document.getElementById('reportModal').classList.contains('open')) closeReportModal();
    else if (document.getElementById('actionModal').classList.contains('open')) closeDialog();
    else if (document.getElementById('alertDrawer').classList.contains('open')) closeDrawer();
  }
});

updateKeyButton();
refresh().catch(e => showToast('Cannot load SentinelX: ' + e.message, 'error'));