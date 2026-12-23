// Nodekeep operator dashboard. Data is real. Never claim payment collection or SLA uptime.
const $ = id => document.getElementById(id);
const esc = val => String(val ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const money = val => new Intl.NumberFormat('en-US', { style: 'currency', currency: 'USD', maximumFractionDigits: 0 }).format(Number(val) || 0);
const date = val => val ? new Date(val).toLocaleString() : 'Not checked';
const state = { view: 'overview', data: null, client: null, loading: false };
let toastTimer = null;

const statusLabel = s => `<span class="status ${esc(s || 'pending')}">${esc((s || 'pending').toUpperCase())}</span>`;
const nice = (a, b = '') => `<div class="primary-cell">${esc(a)}</div>${b ? `<div class="secondary-cell">${esc(b)}</div>` : ''}`;

function toast(message, error = false) {
  const el = $('toast');
  clearTimeout(toastTimer);
  el.textContent = message;
  el.className = 'toast show' + (error ? ' error' : '');
  toastTimer = setTimeout(() => el.classList.remove('show'), 4200);
}

async function req(url, options = {}) {
  const response = await fetch(url, {
    credentials: 'same-origin',
    headers: { 'Content-Type': 'application/json' },
    ...options,
  });
  const data = await response.json().catch(() => ({}));
  if (!response.ok) throw Error(typeof data.detail === 'string' ? data.detail : `HTTP ${response.status}`);
  return data;
}

async function sync(quiet = false) {
  if (state.loading) return;
  state.loading = true;
  try {
    state.data = await req('/api/bootstrap');
    render();
    if (!quiet) toast('Monitoring data refreshed.');
  } catch (err) {
    if (!quiet || !state.data) toast(err.message, true);
  } finally {
    state.loading = false;
  }
}

const button = (text, actionName, style = 'quiet') =>
  `<button type="button" class="btn ${esc(style)}" data-action="${esc(actionName)}">${esc(text)}</button>`;

const heading = (eyebrow, title, subtitle, actions = '') =>
  `<div class="page-header"><div><span class="eyebrow">${esc(eyebrow)}</span><h1>${esc(title)}</h1><p>${esc(subtitle)}</p></div><div class="header-actions">${actions}</div></div>`;

function empty(title, desc, actionHtml = '') {
  return `<div class="panel empty-wrap"><h2>${esc(title)}</h2><p>${esc(desc)}</p>${actionHtml}</div>`;
}

function overview() {
  const d = state.data;
  const active = d.monitors.filter(m => m.enabled);
  const down = active.filter(m => m.state === 'down').length;
  const up = active.filter(m => m.state === 'up').length;
  const inc = d.incidents.filter(i => i.state !== 'resolved').length;
  const cards = [
    ['Client records', d.clients.length, 'Real customer accounts'],
    ['Active monitors', active.length, 'Automated website checks'],
    ['Currently healthy', up, 'Based on latest observation'],
    ['Open incidents', inc, down ? 'Needs investigation' : 'No unresolved alarms'],
  ];
  return heading(
    'NODEKEEP / LIVE WORKSPACE',
    'Your infrastructure, monitored.',
    'Real-time operator console for clients, checks, incidents and reports.',
    button('Add client', 'new-client', 'primary') + button('Refresh', 'refresh')
  ) +
  `<div class="alert-notice">Real endpoint checks only. Availability is measured from this server. Monthly quotes below are not payments or booked revenue.</div>` +
  `<div class="metric-grid">${cards.map(([label, num, sub]) => `<article class="metric"><div class="metric-label">${esc(label)}</div><strong class="metric-number">${esc(num)}</strong><div class="metric-sub">${esc(sub)}</div></article>`).join('')}</div>` +
  `<div class="content-grid"><section class="panel panel-pad"><div class="panel-head"><h2>Latest website checks</h2>${button('View monitoring', 'go:monitors')}</div>${d.monitors.length ? `<div class="table-wrap"><table class="data-table"><caption class="sr-only">Latest website checks</caption><thead><tr><th>System</th><th>Status</th><th>HTTP</th><th>Latency</th></tr></thead><tbody>${d.monitors.slice(0, 7).map(m => `<tr><td>${nice(m.name, m.client_name)}</td><td>${statusLabel(m.enabled ? m.state : 'paused')}</td><td>${esc(m.http_code ?? '—')}</td><td>${m.latency_ms != null ? esc(m.latency_ms) + ' ms' : '—'}</td></tr>`).join('')}</tbody></table></div>` : empty('No monitors yet', 'Start by creating a client and then adding its website.', button('Add first client', 'new-client', 'primary'))}</section>` +
  `<section class="panel panel-pad"><div class="panel-head"><h2>Operator activity</h2></div>${d.events.length ? `<div class="feed">${d.events.slice(0, 7).map(e => `<div class="feed-item"><div class="feed-icon ${e.kind === 'alert' ? 'alert' : 'info'}" aria-hidden="true">●</div><div class="feed-copy"><b>${esc(e.message)}</b><small>${esc(date(e.created_at))}</small></div></div>`).join('')}</div>` : empty('No activity yet', 'Monitoring events will appear here.')}</section></div>` +
  `<div class="panel panel-pad"><div class="panel-head"><h2>Monitoring operations</h2></div><div class="summary-grid"><div class="panel"><small>Check interval</small><strong>${esc(Math.round(d.check_interval_seconds / 60))} min</strong><small>Between automated checks</small></div><div class="panel"><small>Outage threshold</small><strong>${esc(d.failure_threshold)} misses</strong><small>Reduces false alarms</small></div><div class="panel"><small>SMTP incident alerts</small><strong>${d.email_alerts ? 'Enabled' : 'Disabled'}</strong><small>Configure operator notifications in .env</small></div></div></div>`;
}

function clients() {
  const d = state.data;
  return heading(
    'CUSTOMER MANAGEMENT',
    'Client records',
    'Manage scoped monthly service agreements. Nodekeep does not bill these amounts.',
    button('Add client', 'new-client', 'primary')
  ) +
  `<div class="alert-notice">Monthly values are quoted contract amounts only, not actual paid subscriptions. Invoice using your chosen billing provider.</div>` +
  (d.clients.length ? `<div class="panel table-wrap"><table class="data-table"><caption class="sr-only">Client records</caption><thead><tr><th>Client</th><th>Plan</th><th>Quoted monthly</th><th>Monitors</th><th>Action</th></tr></thead><tbody>${d.clients.map(c => `<tr><td>${nice(c.name, c.email || c.industry || 'No contact email')}</td><td><span class="badge-outline">${esc(c.plan)}</span></td><td>${esc(money(c.monthly_quote))}</td><td>${esc(d.monitors.filter(m => m.client_id === c.id).length)}</td><td><div class="table-actions">${button('Add monitor', `monitor-for:${c.id}`)}${button('Remove', `del-client:${c.id}`, 'warning')}</div></td></tr>`).join('')}</tbody></table></div>` : empty('No clients onboarded', 'Add a client with a real service agreement, then attach an authorized website monitor.', button('Add first client', 'new-client', 'primary')));
}

function monitors() {
  const d = state.data;
  return heading(
    'AVAILABILITY MONITORING',
    'Website monitors',
    `Live HTTP checks every ${Math.round(d.check_interval_seconds / 60)} minutes; alerts open after ${d.failure_threshold} failed checks.`,
    button('Add monitor', 'new-monitor', 'primary') + button('Refresh', 'refresh')
  ) +
  `<div class="alert-notice">Checks originate from this server. Home-router NAT loopback can cause false outages for sites hosted on the same network. Use external cloud hosting for independent production monitoring.</div>` +
  (d.monitors.length ? `<div class="panel table-wrap"><table class="data-table"><caption class="sr-only">Website monitors</caption><thead><tr><th>Endpoint</th><th>State</th><th>Observed</th><th>Last check</th><th>Actions</th></tr></thead><tbody>${d.monitors.map(m => `<tr><td>${nice(m.name, m.client_name)}<div class="secondary-cell mono">${esc(m.url)}</div>${m.error ? `<div class="secondary-cell error-text">${esc(m.error)}</div>` : ''}</td><td>${statusLabel(m.enabled ? m.state : 'paused')}</td><td><b>${esc(m.http_code ?? '—')}</b><div class="secondary-cell">${m.latency_ms != null ? esc(m.latency_ms) + ' ms' : ''}${m.cert_days != null ? ` · TLS ${esc(m.cert_days)} days` : ''}</div></td><td>${esc(date(m.last_checked))}</td><td><div class="inline-actions">${button('Check now', `check:${m.id}`)}${button(m.enabled ? 'Pause' : 'Resume', `toggle:${m.id}:${m.enabled ? 0 : 1}`)}${button('Remove', `del-monitor:${m.id}`, 'warning')}</div></td></tr>`).join('')}</tbody></table></div>` : empty('No active monitors', 'Add a client, then provide an authorized public website URL.', button('Create a client', 'new-client', 'primary')));
}

function incidents() {
  const d = state.data;
  return heading(
    'INCIDENT MANAGEMENT',
    'Incident queue',
    'Incidents open after consecutive failures and close automatically when a service recovers.',
    button('Refresh', 'refresh')
  ) +
  (d.incidents.length ? `<div class="panel table-wrap"><table class="data-table"><caption class="sr-only">Incident queue</caption><thead><tr><th>Incident</th><th>State</th><th>Opened</th><th>Resolved</th><th>Action</th></tr></thead><tbody>${d.incidents.map(i => `<tr><td>${nice(i.title, i.client_name)}</td><td>${statusLabel(i.state)}</td><td>${esc(date(i.opened_at))}</td><td>${esc(date(i.resolved_at))}</td><td>${i.state === 'open' ? button('Acknowledge', `ack:${i.id}`) : '—'}</td></tr>`).join('')}</tbody></table></div>` : empty('No incidents recorded', 'New outages will appear here when real monitors detect repeated failures.'));
}

function reports() {
  const d = state.data;
  if (!d.clients.length) {
    return heading('SERVICE REPORTS', 'Client health reports', 'Observed check samples and incident history.') + empty('No clients to report on', 'Create a client and run website checks first.');
  }
  const chosen = state.client && d.clients.some(c => c.id === state.client) ? state.client : d.clients[0].id;
  state.client = chosen;
  return heading('CLIENT DELIVERABLES', 'Health reports', 'Generated from observed checks; never presented as a guaranteed uptime SLA.', button('Print report', 'print')) +
    `<div class="panel panel-pad"><div class="report-toolbar"><label>CLIENT<select id="report-select">${d.clients.map(c => `<option value="${esc(c.id)}" ${c.id === chosen ? 'selected' : ''}>${esc(c.name)}</option>`).join('')}</select></label>${button('Refresh report', 'refresh-report')}</div><div id="report-document"><div class="empty">Generating report...</div></div></div>`;
}

async function loadReport() {
  const targetClient = state.client;
  try {
    const d = await req('/api/report/' + encodeURIComponent(targetClient));
    if (state.view !== 'reports' || state.client !== targetClient) return;
    const checks = d.checks;
    const up = checks.filter(c => c.state === 'up').length;
    const html = `<div class="report-doc"><span class="eyebrow">NODEKEEP / CLIENT HEALTH REPORT</span><h2>${esc(d.client.name)}</h2><p>Generated ${esc(date(d.generated_at))}</p><div class="report-metrics"><div><small>Monitored endpoints</small><strong>${esc(d.monitors.length)}</strong></div><div><small>Observed samples</small><strong>${esc(checks.length)}</strong></div><div><small>Passing checks</small><strong>${esc(up)}/${esc(checks.length)}</strong></div></div><h3>Latest endpoint conditions</h3><div class="table-wrap"><table class="data-table"><caption class="sr-only">Endpoint conditions</caption><thead><tr><th>Endpoint</th><th>State</th><th>Last checked</th></tr></thead><tbody>${d.monitors.map(m => `<tr><td>${esc(m.name)}</td><td>${esc(m.state)}</td><td>${esc(date(m.last_checked))}</td></tr>`).join('') || '<tr><td colspan="3">No endpoints.</td></tr>'}</tbody></table></div><p><b>Incidents logged:</b> ${esc(d.incidents.length)} (all time, up to 100 returned). <b>Data note:</b> ${esc(d.note)}</p><p>Prepared for operator review before delivery to client. No guaranteed SLA or payment statement is implied.</p></div>`;
    $('report-document').innerHTML = html;
  } catch (e) {
    toast(e.message, true);
  }
}

function settings() {
  const d = state.data;
  return heading('SERVICE OPERATIONS', 'Setup & reliability', 'One private operator, continuous monitoring, optional email notifications.', button('Send test alert', 'test-email') + button('Refresh', 'refresh')) +
    `<div class="summary-grid"><div class="panel"><span class="eyebrow">CHECK ENGINE</span><strong>${esc(Math.round(d.check_interval_seconds / 60))} min</strong><small>Scheduled checks · public HTTP(S)</small></div><div class="panel"><span class="eyebrow">INCIDENT DETECTION</span><strong>${esc(d.failure_threshold)} failures</strong><small>Outage confirmed after threshold</small></div><div class="panel"><span class="eyebrow">EMAIL ALERTS</span><strong>${d.email_alerts ? 'Ready' : 'Not configured'}</strong><small>Configure SMTP in .env for incident emails</small></div></div>` +
    `<div class="panel panel-pad panel-spaced"><h2>Operational boundaries</h2><p class="section-description">Nodekeep is an authenticated single-owner monitoring service. It makes real availability checks, logs incidents, and can send SMTP notifications. It does not access customer systems, verify backups, patch servers, bill clients or guarantee uptime. Add contracts, liability coverage, incident response procedures, independent cloud monitoring, backups and an external TLS access gateway before selling broader managed IT services.</p></div>`;
}

function render() {
  if (!state.data) return;
  const openCount = state.data.incidents.filter(i => i.state !== 'resolved').length;
  $('nav-incidents').textContent = openCount || '';
  const map = { overview, clients, monitors, incidents, reports, settings };
  $('breadcrumb').textContent = state.view[0].toUpperCase() + state.view.slice(1);
  document.querySelectorAll('.nav-link').forEach(b => {
    const active = b.dataset.view === state.view;
    b.classList.toggle('active', active);
    if (active) b.setAttribute('aria-current', 'page');
    else b.removeAttribute('aria-current');
  });
  $('content').innerHTML = map[state.view]();
  if (state.view === 'reports') {
    const select = $('report-select');
    select.addEventListener('change', e => {
      state.client = Number(e.target.value);
      loadReport();
    });
    loadReport();
  }
}

function go(view) {
  state.view = view;
  $('sidebar').classList.remove('open');
  $('toggle-menu').setAttribute('aria-expanded', 'false');
  render();
  window.scrollTo({ top: 0, behavior: 'smooth' });
}

function openModal(name, clientId) {
  if (name === 'client') {
    $('client-dialog').showModal();
    return;
  }
  if (!state.data.clients.length) {
    toast('Create a client first.', true);
    return;
  }
  const select = $('monitor-client');
  select.innerHTML = state.data.clients.map(c => `<option value="${esc(c.id)}" ${c.id === clientId ? 'selected' : ''}>${esc(c.name)}</option>`).join('');
  $('monitor-dialog').showModal();
}

async function mutate(path, method = 'POST', message = 'Saved') {
  try {
    await req(path, { method });
    await sync(true);
    toast(message);
  } catch (e) {
    toast(e.message, true);
  }
}

async function action(a) {
  if (a === 'refresh') return sync();
  if (a === 'new-client') return openModal('client');
  if (a === 'new-monitor') return openModal('monitor');
  if (a === 'refresh-report') return loadReport();
  if (a === 'print') return window.print();
  if (a === 'test-email') return mutate('/api/alerts/test', 'POST', 'SMTP test sent');
  if (a.startsWith('go:')) return go(a.slice(3));
  const [act, id, arg] = a.split(':');
  if (act === 'monitor-for') return openModal('monitor', Number(id));
  if (act === 'check') return mutate(`/api/monitors/${encodeURIComponent(id)}/check`, 'POST', 'Real HTTP check completed');
  if (act === 'ack') return mutate(`/api/incidents/${encodeURIComponent(id)}/ack`, 'POST', 'Incident acknowledged');
  if (act === 'toggle') return mutate(`/api/monitors/${encodeURIComponent(id)}/enabled?enabled=${arg === '1'}`, 'PATCH', 'Monitor updated');
  if (act === 'del-monitor' || act === 'del-client') {
    if (!confirm('Permanently remove this record and its associated monitoring history?')) return;
    return mutate(act === 'del-monitor' ? `/api/monitors/${encodeURIComponent(id)}` : `/api/clients/${encodeURIComponent(id)}`, 'DELETE', 'Record removed');
  }
}

document.addEventListener('click', e => {
  const a = e.target.closest('[data-action]');
  if (a) action(a.dataset.action);
  const close = e.target.closest('[data-close]');
  if (close) $(close.dataset.close).close();
});

document.querySelectorAll('.nav-link').forEach(btn => btn.addEventListener('click', () => go(btn.dataset.view)));

$('toggle-menu').addEventListener('click', () => {
  const isOpen = $('sidebar').classList.toggle('open');
  $('toggle-menu').setAttribute('aria-expanded', String(isOpen));
});

$('client-form').addEventListener('submit', async e => {
  e.preventDefault();
  const x = Object.fromEntries(new FormData(e.target).entries());
  x.monthly_quote = Number(x.monthly_quote);
  try {
    await req('/api/clients', { method: 'POST', body: JSON.stringify(x) });
    $('client-dialog').close();
    e.target.reset();
    await sync(true);
    go('clients');
    toast('Customer record created. No payment was charged.');
  } catch (err) {
    toast(err.message, true);
  }
});

$('monitor-form').addEventListener('submit', async e => {
  e.preventDefault();
  const x = Object.fromEntries(new FormData(e.target).entries());
  x.client_id = Number(x.client_id);
  x.authorized = !!x.authorized;
  try {
    await req('/api/monitors', { method: 'POST', body: JSON.stringify(x) });
    $('monitor-dialog').close();
    e.target.reset();
    await sync(true);
    go('monitors');
    toast('Real monitor added. First check will start automatically.');
  } catch (err) {
    toast(err.message, true);
  }
});

$('today').textContent = new Date().toLocaleDateString(undefined, { weekday: 'short', month: 'short', day: 'numeric', year: 'numeric' });
sync(true);
setInterval(() => sync(true), 30000);
