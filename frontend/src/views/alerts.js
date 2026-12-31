import { api } from '../lib/api.js';
import { escHtml, openModal, priorityBadge, relativeTime, statusBadge, toast } from '../lib/ui.js';

export async function AlertsView(outlet) {
  let _alerts = [];
  let _filters = { status: '', severity: '' };

  outlet.innerHTML = `
    <div class="page-header">
      <div>
        <div class="page-title">Alerts</div>
        <div class="page-subtitle" id="alerts-count">Loading…</div>
      </div>
      <div class="page-actions">
        <button class="btn btn-ghost btn-sm" id="alerts-refresh">↻ Refresh</button>
      </div>
    </div>

    <div class="filter-bar">
      <select class="select" id="alerts-status" style="width:160px">
        <option value="">All status</option>
        <option>open</option>
        <option>acknowledged</option>
        <option>resolved</option>
        <option>suppressed</option>
      </select>
      <select class="select" id="alerts-severity" style="width:160px">
        <option value="">All severity</option>
        <option>high</option>
        <option>medium</option>
        <option>low</option>
      </select>
      <button class="btn btn-ghost btn-sm" id="alerts-apply">Filter</button>
    </div>

    <div class="card" style="padding:0">
      <div id="alerts-table"><div class="state-loading" style="padding:40px"><div class="spinner"></div></div></div>
    </div>`;

  document.getElementById('alerts-refresh')?.addEventListener('click', _load);
  document.getElementById('alerts-apply')?.addEventListener('click', () => {
    _filters = {
      status: document.getElementById('alerts-status')?.value || '',
      severity: document.getElementById('alerts-severity')?.value || '',
    };
    _load();
  });

  await _load();

  async function _load() {
    try {
      const data = await api.alerts.list(_filters);
      _alerts = data.alerts || [];
      document.getElementById('alerts-count').textContent = `${_alerts.length} alert(s)`;
      _render();
    } catch (e) {
      document.getElementById('alerts-table').innerHTML =
        `<div class="state-error"><div class="icon">⚠</div><div class="state-sub">${escHtml(e.message)}</div></div>`;
    }
  }

  function _render() {
    const el = document.getElementById('alerts-table');
    if (!_alerts.length) {
      el.innerHTML = `<div class="state-empty" style="padding:60px"><div class="icon">🚨</div><div class="state-label">No alerts match the current filters</div></div>`;
      return;
    }
    el.innerHTML = `
      <table class="data-table">
        <thead>
          <tr><th>ID</th><th>Severity</th><th>Status</th><th>Title</th><th>Source</th><th>Assigned</th><th>Created</th><th></th></tr>
        </thead>
        <tbody>
          ${_alerts.map(alert => `
            <tr>
              <td class="mono">#${alert.id}</td>
              <td>${priorityBadge(alert.severity || alert.priority)}</td>
              <td>${statusBadge(alert.status)}</td>
              <td style="max-width:320px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="${escHtml(alert.description || alert.title)}">
                ${escHtml(alert.title || 'Untitled alert')}
                ${alert.finding_id ? `<div style="font-size:10px;color:var(--color-text-3)">Finding #${alert.finding_id}</div>` : ''}
              </td>
              <td style="max-width:200px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" class="mono">${escHtml(alert.source_url || '—')}</td>
              <td style="font-size:11px;color:var(--color-text-3)">${escHtml(alert.assigned_to || 'unassigned')}</td>
              <td style="font-size:11px;color:var(--color-text-3)">${relativeTime(alert.created_at)}</td>
              <td><button class="btn btn-ghost btn-sm alert-open" data-id="${alert.id}">Inspect</button></td>
            </tr>`).join('')}
        </tbody>
      </table>`;

    el.querySelectorAll('.alert-open').forEach(btn => {
      btn.addEventListener('click', () => _openAlert(btn.dataset.id));
    });
  }

  async function _openAlert(alertId) {
    try {
      const alert = await api.alerts.get(alertId);
      const events = alert.events || [];
      const { close, backdrop } = openModal({
        title: `Alert #${alert.id}`,
        width: '880px',
        body: `
          <div style="display:flex;gap:8px;flex-wrap:wrap;margin-bottom:14px">
            ${priorityBadge(alert.severity || alert.priority)}
            ${statusBadge(alert.status)}
            ${alert.finding_id ? `<span class="badge badge-info">finding #${alert.finding_id}</span>` : ''}
            ${alert.assigned_to ? `<span class="badge badge-none">assigned: ${escHtml(alert.assigned_to)}</span>` : ''}
          </div>
          <div class="card" style="margin-bottom:14px">
            <div class="card-title" style="margin-bottom:8px">Summary</div>
            <div style="font-size:13px;color:var(--color-text-2);line-height:1.6">${escHtml(alert.description || alert.title)}</div>
            <div style="font-size:11px;color:var(--color-text-3);margin-top:8px">Source: <span class="mono">${escHtml(alert.source_url || '—')}</span></div>
          </div>
          <div class="card" style="margin-bottom:14px">
            <div class="card-title" style="margin-bottom:8px">Lifecycle</div>
            <div class="kv-grid">
              <div>Status</div><div>${statusBadge(alert.status)}</div>
              <div>Assigned</div><div>${escHtml(alert.assigned_to || 'unassigned')}</div>
              <div>Created</div><div>${escHtml(alert.created_at || '—')}</div>
              <div>Updated</div><div>${escHtml(alert.updated_at || '—')}</div>
              <div>Acknowledged</div><div>${escHtml(alert.acknowledged_at || '—')}</div>
              <div>Resolved</div><div>${escHtml(alert.resolved_at || '—')}</div>
            </div>
          </div>
          <div class="card">
            <div class="card-title" style="margin-bottom:8px">Event History</div>
            ${events.length ? `
              <table class="data-table">
                <thead><tr><th>When</th><th>Event</th><th>Actor</th><th>Note</th></tr></thead>
                <tbody>
                  ${events.map(event => `
                    <tr>
                      <td style="font-size:11px;color:var(--color-text-3)">${relativeTime(event.created_at)}</td>
                      <td>${statusBadge(event.event_type)}</td>
                      <td style="font-size:11px">${escHtml(event.actor || 'system')}</td>
                      <td style="font-size:11px;color:var(--color-text-3)">${escHtml(event.note || '—')}</td>
                    </tr>`).join('')}
                </tbody>
              </table>` :
              `<div style="font-size:12px;color:var(--color-text-3)">No alert events recorded.</div>`}
          </div>`,
        footer: `
          <input class="input" id="alert-assignee" placeholder="Assign to analyst" style="min-width:180px">
          <button class="btn btn-ghost btn-sm" id="alert-ack">Acknowledge</button>
          <button class="btn btn-ghost btn-sm" id="alert-resolve">Resolve</button>
          <button class="btn btn-danger btn-sm" id="alert-suppress">Suppress</button>
          <button class="btn btn-primary btn-sm" id="alert-assign">Assign</button>`,
      });

      backdrop.querySelector('#alert-ack')?.addEventListener('click', async () => {
        try { await api.alerts.acknowledge(alert.id); toast('Alert acknowledged', 'success'); close(); _load(); }
        catch (e) { toast(e.message, 'error'); }
      });
      backdrop.querySelector('#alert-resolve')?.addEventListener('click', async () => {
        try { await api.alerts.resolve(alert.id); toast('Alert resolved', 'success'); close(); _load(); }
        catch (e) { toast(e.message, 'error'); }
      });
      backdrop.querySelector('#alert-suppress')?.addEventListener('click', async () => {
        try { await api.alerts.suppress(alert.id); toast('Alert suppressed', 'info'); close(); _load(); }
        catch (e) { toast(e.message, 'error'); }
      });
      backdrop.querySelector('#alert-assign')?.addEventListener('click', async () => {
        const assignee = backdrop.querySelector('#alert-assignee')?.value.trim();
        if (!assignee) { toast('Assignee required', 'warning'); return; }
        try { await api.alerts.assign(alert.id, assignee); toast('Alert assigned', 'success'); close(); _load(); }
        catch (e) { toast(e.message, 'error'); }
      });
    } catch (e) {
      toast(e.message, 'error');
    }
  }
}
