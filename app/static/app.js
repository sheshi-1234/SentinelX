let activeMitre = '';
let debounceTimer = null;
let autoTimer = null;
let currentAlert = null;
let activeDialogHandler = null;
let activeDialogCancel = null;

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
  setTimeout(() => el.remove(), 3600);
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
  await Promise.all([loadStats(), loadMitre(), loadAlerts(), loadIncidents(), loadIOCs()]);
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
  document.getElementById('iocRows').innerHTML = rows.map(x => `
    <div class="list-card">
      <div class="list-card-top">
        <span class="code-tag">${esc(x.indicator)}</span>
        <span class="pill ${x.risk === 'malicious' ? 'critical' : x.risk === 'high' ? 'high' : x.risk === 'medium' ? 'medium' : 'info'}">${esc(x.risk)}</span>
      </div>
      <div class="list-card-meta">${esc(String(x.indicator_type || '').toUpperCase())} &middot; ${esc(x.source || 'Manual')}</div>
      ${x.notes ? `<div class="list-card-notes">${esc(x.notes)}</div>` : ''}
    </div>
  `).join('') || '<div class="empty-state">No indicators stored yet.</div>';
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
    if (document.getElementById('actionModal').classList.contains('open')) closeDialog();
    else if (document.getElementById('alertDrawer').classList.contains('open')) closeDrawer();
  }
});

updateKeyButton();
refresh().catch(e => showToast('Cannot load SentinelX: ' + e.message, 'error'));