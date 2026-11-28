let activeMitre = '';
let debounceTimer = null;
let autoTimer = null;
let currentAlert = null;

function updateKeyButton() {
  const btn = document.getElementById('keyBtn');
  if (!btn) return;
  btn.textContent = sessionStorage.getItem('sx_api_key') ? 'API Key: Unlocked' : 'API Key';
}

function setSessionKey() {
  const existing = sessionStorage.getItem('sx_api_key') || '';
  const key = prompt('Enter APP_API_KEY from your .env file (stored only for this browser tab; leave blank to clear):', existing);
  if (key === null) return;
  if (key.trim()) sessionStorage.setItem('sx_api_key', key.trim());
  else sessionStorage.removeItem('sx_api_key');
  updateKeyButton();
}

async function api(path, opts = {}) {
  const write = !!opts.method && opts.method !== 'GET';
  const headers = { 'Content-Type': 'application/json', ...(opts.headers || {}) };
  if (write) {
    let key = sessionStorage.getItem('sx_api_key');
    if (!key) {
      key = prompt('Enter APP_API_KEY from your .env file:');
      if (!key) throw new Error('Write action cancelled: API key required.');
      sessionStorage.setItem('sx_api_key', key.trim());
      updateKeyButton();
    }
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
  try { return new Date(iso).toLocaleString(); } catch { return iso || ''; }
}

function debounceAlerts() {
  clearTimeout(debounceTimer);
  debounceTimer = setTimeout(loadAlerts, 250);
}

function toggleAutoRefresh() {
  clearInterval(autoTimer);
  if (document.getElementById('autoRefresh').checked) {
    autoTimer = setInterval(refresh, 10000);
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
  document.getElementById('totalSub').textContent = hideSca ? 'CIS/SCA noise hidden' : 'All recorded detections';
  document.getElementById('open').textContent = s.open_alerts;
  document.getElementById('critical').textContent = s.critical_alerts;
  document.getElementById('incidentsCount').textContent = s.open_incidents;
}

async function loadMitre() {
  const hideSca = document.getElementById('hideSca').checked;
  const rows = await api('/mitre?hide_sca=' + (hideSca ? 'true' : 'false'));
  const clearBtn = document.getElementById('clearMitreBtn');
  clearBtn.style.display = activeMitre ? 'inline-block' : 'none';
  document.getElementById('mitreChips').innerHTML = rows.map(m => `
    <button class="mitre-chip ${activeMitre === m.technique ? 'active' : ''}" onclick="filterMitre('${esc(m.technique)}')">
      <span>${esc(m.technique)}</span><b>${m.count}</b>
    </button>
  `).join('') || '<small>No MITRE ATT&amp;CK mappings in current view.</small>';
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
  document.getElementById('alertRows').innerHTML = rows.map(a => `
    <tr>
      <td><span class="pill ${esc(a.severity)}">${esc(a.severity)}</span></td>
      <td><small>${esc(fmtTime(a.timestamp))}</small></td>
      <td><b>${esc(a.title)}</b><br><small>${esc(a.description)}</small></td>
      <td>${esc(a.agent)}</td>
      <td>${esc(a.src_ip || '—')}</td>
      <td>${esc(a.rule_id || '—')}</td>
      <td>${esc(a.mitre_id || '—')}</td>
      <td class="status">${esc(a.status)}</td>
      <td><button class="action" onclick="inspectAlert(${a.id})">Inspect</button></td>
    </tr>
  `).join('') || '<tr><td colspan="9">No alerts match the active filters.</td></tr>';
}

async function inspectAlert(id) {
  const modal = document.getElementById('alertModal');
  document.getElementById('mMeta').textContent = 'LOADING ALERT #' + id;
  document.getElementById('mTitle').textContent = 'Fetching raw telemetry...';
  document.getElementById('mBody').innerHTML = '';
  modal.classList.add('open');
  try {
    const a = await api('/alerts/' + id);
    currentAlert = a;
    document.getElementById('mMeta').textContent = `ALERT #${a.id} · RULE ${a.rule_id || 'N/A'} · ${fmtTime(a.timestamp)}`;
    document.getElementById('mTitle').textContent = a.title;

    const decodedHtml = (a.decoded_commands && a.decoded_commands.length)
      ? `<div class="sx-decoded"><strong>DECODED POWERSHELL PAYLOAD (UTF-16LE BASE64)</strong>${a.decoded_commands.map(d => `<pre>${esc(d.decoded)}</pre>`).join('')}</div>`
      : '';

    const statusOptions = ['new', 'investigating', 'resolved', 'false_positive']
      .map(s => `<option value="${s}" ${a.status === s ? 'selected' : ''}>${s}</option>`).join('');

    document.getElementById('mBody').innerHTML = `
      <div class="sx-kv-grid">
        <div><label>Severity</label><span class="pill ${esc(a.severity)}">${esc(a.severity)}</span></div>
        <div><label>Endpoint</label><span>${esc(a.agent)}</span></div>
        <div><label>Source IP</label><span>${esc(a.src_ip || '—')}</span></div>
        <div><label>MITRE ATT&amp;CK</label><span>${esc(a.mitre_id || '—')}</span></div>
      </div>
      <div class="sx-desc">${esc(a.description)}</div>
      ${decodedHtml}
      <div class="sx-actions-bar">
        <select id="mStatus">${statusOptions}</select>
        <button onclick="saveAlertStatus(${a.id})">Update Status</button>
        <button onclick="escalateCurrentAlert()">+ Escalate to Incident</button>
        ${a.src_ip ? `<button class="outline" onclick="extractIocFromAlert()">+ Add IP to IOC Library</button>` : ''}
      </div>
      <details class="sx-raw" open>
        <summary>Raw Wazuh / Sysmon Telemetry JSON</summary>
        <pre>${esc(JSON.stringify(a.raw_event, null, 2))}</pre>
      </details>
    `;
  } catch (e) {
    document.getElementById('mBody').innerHTML = `<p>Error loading alert: ${esc(e.message)}</p>`;
  }
}

function closeModal() {
  document.getElementById('alertModal').classList.remove('open');
}

async function saveAlertStatus(id) {
  const status = document.getElementById('mStatus').value;
  try {
    await api(`/alerts/${id}/status`, { method: 'POST', body: JSON.stringify({ status }) });
    await refresh();
    await inspectAlert(id);
  } catch (e) { alert(e.message); }
}

async function escalateCurrentAlert() {
  if (!currentAlert) return;
  const a = currentAlert;
  const decodedNote = (a.decoded_commands && a.decoded_commands.length)
    ? ` | Decoded PS: ${a.decoded_commands[0].decoded}` : '';
  const title = prompt('Incident title:', `[Rule ${a.rule_id}] ${a.title}`);
  if (!title) return;
  const notes = `Alert #${a.id} on ${a.agent} (${a.src_ip || 'no IP'}) | MITRE: ${a.mitre_id || 'N/A'}${decodedNote}`;
  try {
    await api('/incidents', {
      method: 'POST',
      body: JSON.stringify({ title, severity: a.severity, owner: 'SOC Analyst', notes, alert_id: a.id })
    });
    await api(`/alerts/${a.id}/status`, { method: 'POST', body: JSON.stringify({ status: 'investigating' }) });
    await refresh();
    closeModal();
  } catch (e) { alert(e.message); }
}

async function extractIocFromAlert() {
  if (!currentAlert || !currentAlert.src_ip) return;
  const risk = prompt(`Add ${currentAlert.src_ip} as IOC — risk (unknown, low, medium, high, malicious):`, 'high');
  if (!risk) return;
  try {
    await api('/iocs', {
      method: 'POST',
      body: JSON.stringify({
        indicator: currentAlert.src_ip,
        indicator_type: 'ip',
        risk,
        source: `Alert #${currentAlert.id} (Rule ${currentAlert.rule_id})`,
        notes: currentAlert.title
      })
    });
    await loadIOCs();
    alert(`Added ${currentAlert.src_ip} to IOC library.`);
  } catch (e) { alert(e.message); }
}

async function loadIncidents() {
  const rows = await api('/incidents');
  document.getElementById('incidentRows').innerHTML = rows.map(x => `
    <div class="item">
      <div class="itemtop">
        <strong>${esc(x.title)}</strong>
        <span class="pill ${esc(x.severity)}">${esc(x.severity)}</span>
      </div>
      <small>INC-${x.id} &middot; ${esc(x.status)} &middot; Owner: ${esc(x.owner)}${x.alert_id ? ' &middot; Alert #' + x.alert_id : ''}</small>
      <small>${esc(x.notes)}</small>
      <div style="margin-top:6px"><button class="action" onclick="updateIncidentStatus(${x.id}, '${esc(x.status)}')">Update Status</button></div>
    </div>
  `).join('') || 'No incidents yet.';
}

async function updateIncidentStatus(id, current) {
  const status = prompt('Set incident status: open, investigating, contained, closed', current === 'open' ? 'investigating' : 'closed');
  if (!status) return;
  try {
    await api(`/incidents/${id}`, { method: 'PATCH', body: JSON.stringify({ status }) });
    refresh();
  } catch (e) { alert(e.message); }
}

async function loadIOCs() {
  const rows = await api('/iocs');
  document.getElementById('iocRows').innerHTML = rows.map(x => `
    <div class="item">
      <div class="itemtop">
        <span class="iocvalue">${esc(x.indicator)}</span>
        <span class="pill ${x.risk === 'malicious' ? 'critical' : x.risk === 'high' ? 'high' : 'info'}">${esc(x.risk)}</span>
      </div>
      <small>${esc(x.indicator_type)} &middot; ${esc(x.source)} &middot; ${esc(x.notes)}</small>
    </div>
  `).join('') || 'No IOCs yet.';
}

async function newIncident() {
  const title = prompt('Incident title'); if (!title) return;
  const severity = prompt('Severity: critical, high, medium, low', 'medium') || 'medium';
  try { await api('/incidents', { method: 'POST', body: JSON.stringify({ title, severity }) }); refresh(); }
  catch (e) { alert(e.message); }
}

async function newIOC() {
  const indicator = prompt('IP, domain, URL or file hash'); if (!indicator) return;
  const type = prompt('Type: ip, domain, hash, url', 'ip') || 'ip';
  const risk = prompt('Risk: unknown, low, medium, high, malicious', 'unknown') || 'unknown';
  try { await api('/iocs', { method: 'POST', body: JSON.stringify({ indicator, indicator_type: type, risk }) }); refresh(); }
  catch (e) { alert(e.message); }
}

async function exportAlerts() {
  const rows = await api('/alerts?' + alertQueryParams(500));
  const cols = ['id', 'timestamp', 'severity', 'title', 'agent', 'src_ip', 'rule_id', 'mitre_id', 'status'];
  const csv = [cols.join(','), ...rows.map(r => cols.map(c => '"' + String(r[c] ?? '').replaceAll('"', '""') + '"').join(','))].join('\n');
  const a = document.createElement('a');
  a.href = URL.createObjectURL(new Blob([csv], { type: 'text/csv' }));
  a.download = 'sentinelx-alerts.csv';
  a.click();
  URL.revokeObjectURL(a.href);
}

updateKeyButton();
refresh().catch(e => alert('Cannot load SentinelX: ' + e.message));