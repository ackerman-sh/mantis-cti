import { api } from '../lib/api.js';
import { escHtml, fmtDateTime, relativeTime, toast } from '../lib/ui.js';

export async function AuditView(outlet) {
  let events = [];

  outlet.innerHTML = `
    <div class="page-header">
      <div>
        <div class="page-title">Audit Activity</div>
        <div class="page-subtitle" id="audit-count">Governance timeline for source, model, rule, finding, and case actions</div>
      </div>
      <div class="page-actions">
        <button class="btn btn-ghost btn-sm" id="audit-refresh">Refresh</button>
      </div>
    </div>

    <div class="filter-bar">
      <select class="select" id="audit-entity" style="width:180px">
        <option value="">All entities</option>
        <option value="source">Source</option>
        <option value="finding">Finding</option>
        <option value="attack_rule">ATT&CK Rule</option>
        <option value="model_registry">Model Registry</option>
        <option value="case">Case</option>
      </select>
      <input class="input" id="audit-entity-id" type="number" placeholder="Entity ID" style="width:130px">
      <input class="input" id="audit-limit" type="number" min="1" max="500" value="100" style="width:110px">
      <button class="btn btn-ghost btn-sm" id="audit-apply">Apply</button>
    </div>

    <div class="card" style="padding:0;overflow:hidden">
      <div id="audit-table"><div class="state-loading" style="padding:40px"><div class="spinner"></div></div></div>
    </div>`;

  async function load() {
    const params = {
      entity_type: document.getElementById('audit-entity')?.value || undefined,
      entity_id: document.getElementById('audit-entity-id')?.value || undefined,
      limit: Number(document.getElementById('audit-limit')?.value || 100),
    };
    try {
      const data = await api.audit(params);
      events = data.events || [];
      document.getElementById('audit-count').textContent = `${events.length} audit event${events.length === 1 ? '' : 's'} loaded`;
      render();
    } catch(e) {
      document.getElementById('audit-table').innerHTML =
        `<div class="state-error" style="padding:40px"><div class="icon">!</div><div class="state-sub">${escHtml(e.message)}</div></div>`;
    }
  }

  function render() {
    const el = document.getElementById('audit-table');
    if (!events.length) {
      el.innerHTML = `
        <div class="state-empty" style="padding:60px">
          <div class="state-label">No audit events match the current filters</div>
          <div class="state-sub">Model toggles, source changes, rule changes, finding workflow, and case actions will appear here.</div>
        </div>`;
      return;
    }
    el.innerHTML = `
      <table class="data-table">
        <thead>
          <tr><th>When</th><th>Actor</th><th>Action</th><th>Entity</th><th>Reason</th><th></th></tr>
        </thead>
        <tbody>
          ${events.map(ev => `
            <tr>
              <td style="font-size:11px;color:var(--color-text-3)" title="${escHtml(fmtDateTime(ev.occurred_at))}">${relativeTime(ev.occurred_at)}</td>
              <td style="font-size:12px">${escHtml(ev.actor || 'system')}</td>
              <td><span class="badge badge-info" style="font-size:10px">${escHtml(ev.action || '-')}</span></td>
              <td style="font-size:11px;color:var(--color-text-2)">${escHtml(ev.entity_type || '-')} ${ev.entity_id ? `#${ev.entity_id}` : ''}</td>
              <td style="font-size:11px;color:var(--color-text-3);max-width:280px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${escHtml(ev.reason || '-')}</td>
              <td><button class="btn btn-ghost btn-sm audit-detail" data-id="${ev.id}">Inspect</button></td>
            </tr>`).join('')}
        </tbody>
      </table>`;

    el.querySelectorAll('.audit-detail').forEach(btn => {
      btn.addEventListener('click', async () => {
        const ev = events.find(item => String(item.id) === String(btn.dataset.id));
        if (!ev) return;
        const { openModal } = await import('../lib/ui.js');
        openModal({
          title: `Audit Event #${ev.id}`,
          width: '820px',
          body: `
            <div style="display:grid;grid-template-columns:1fr 1fr;gap:10px;margin-bottom:14px;font-size:12px">
              <div><span style="color:var(--color-text-3)">Action</span><br>${escHtml(ev.action || '-')}</div>
              <div><span style="color:var(--color-text-3)">Actor</span><br>${escHtml(ev.actor || 'system')}</div>
              <div><span style="color:var(--color-text-3)">Entity</span><br>${escHtml(ev.entity_type || '-')} ${ev.entity_id ? `#${ev.entity_id}` : ''}</div>
              <div><span style="color:var(--color-text-3)">Occurred</span><br>${escHtml(fmtDateTime(ev.occurred_at))}</div>
            </div>
            ${ev.reason ? `<div style="font-size:12px;margin-bottom:12px;color:var(--color-text-2)">Reason: ${escHtml(ev.reason)}</div>` : ''}
            <div style="display:grid;grid-template-columns:1fr 1fr;gap:12px">
              <div>
                <div class="section-title" style="margin-bottom:8px">Before</div>
                <pre style="white-space:pre-wrap;word-break:break-word;background:var(--color-surface);border:1px solid var(--color-border);border-radius:8px;padding:10px;font-size:11px;max-height:320px;overflow:auto">${escHtml(JSON.stringify(ev.before_state || {}, null, 2))}</pre>
              </div>
              <div>
                <div class="section-title" style="margin-bottom:8px">After</div>
                <pre style="white-space:pre-wrap;word-break:break-word;background:var(--color-surface);border:1px solid var(--color-border);border-radius:8px;padding:10px;font-size:11px;max-height:320px;overflow:auto">${escHtml(JSON.stringify(ev.after_state || {}, null, 2))}</pre>
              </div>
            </div>`,
        });
      });
    });
  }

  document.getElementById('audit-refresh')?.addEventListener('click', load);
  document.getElementById('audit-apply')?.addEventListener('click', load);
  document.getElementById('audit-entity-id')?.addEventListener('keydown', e => {
    if (e.key === 'Enter') load();
  });
  await load();
}
