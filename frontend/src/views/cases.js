import { api } from '../lib/api.js';
import { escHtml, relativeTime, statusBadge, openModal, toast } from '../lib/ui.js';

export async function CasesView(outlet) {
  let _cases = [], _statusFilter = '';

  outlet.innerHTML = `
    <div class="page-header">
      <div><div class="page-title">Cases</div><div class="page-subtitle" id="cases-count">Loading…</div></div>
      <div class="page-actions">
        <button class="btn btn-ghost btn-sm" id="cases-refresh">↻ Refresh</button>
        <button class="btn btn-primary btn-sm" id="new-case-btn">+ New Case</button>
      </div>
    </div>
    <div class="filter-bar">
      <select class="select" id="case-status-filter" style="width:150px">
        <option value="">All status</option>
        <option>open</option><option>in_progress</option><option>resolved</option><option>closed</option>
      </select>
      <button class="btn btn-ghost btn-sm" id="apply-case-filter">Filter</button>
    </div>

    <!-- Kanban-style status lanes -->
    <div id="cases-board" style="display:grid;grid-template-columns:repeat(4,1fr);gap:16px;min-height:400px">
      <div class="state-loading" style="grid-column:1/-1"><div class="spinner"></div></div>
    </div>`;

  async function _load() {
    try {
      const data = await api.cases.list({ status: _statusFilter, limit: 50 });
      _cases = data.cases || [];
      document.getElementById('cases-count').textContent = `${_cases.length} case(s)`;
      _renderBoard();
    } catch(e) {
      document.getElementById('cases-board').innerHTML =
        `<div class="state-error" style="grid-column:1/-1"><div class="icon">⚠</div><div class="state-sub">${escHtml(e.message)}</div></div>`;
    }
  }

  function _renderBoard() {
    const LANES = [
      { key: 'open', label: '🔴 Open', color: 'var(--color-red)' },
      { key: 'in_progress', label: '🟡 In Progress', color: 'var(--color-amber)' },
      { key: 'resolved', label: '🟢 Resolved', color: 'var(--color-green)' },
      { key: 'closed', label: '⚫ Closed', color: 'var(--color-text-3)' },
    ];
    const el = document.getElementById('cases-board');
    el.innerHTML = LANES.map(({ key, label, color }) => {
      const lane = _cases.filter(c => (c.status || 'open') === key);
      return `
        <div style="background:var(--color-surface);border-radius:12px;padding:14px;border-top:3px solid ${color}">
          <div style="font-size:12px;font-weight:700;margin-bottom:12px;color:var(--color-text-2)">
            ${label} <span style="color:var(--color-text-3)">(${lane.length})</span>
          </div>
          <div style="display:flex;flex-direction:column;gap:8px">
            ${lane.length ? lane.map(c => `
              <div class="case-card" data-id="${c.id}" style="background:var(--color-bg-2);border:1px solid var(--color-border);border-radius:8px;padding:10px;cursor:pointer;transition:border-color 0.15s">
                <div style="font-size:13px;font-weight:600;margin-bottom:4px">${escHtml(c.title)}</div>
                <div style="display:flex;gap:6px;flex-wrap:wrap;margin-bottom:6px">
                  <span class="badge badge-${c.severity||'medium'}" style="font-size:10px">${c.severity||'medium'}</span>
                  ${c.tlp ? `<span style="font-size:10px;color:var(--color-amber)">${escHtml(c.tlp)}</span>` : ''}
                </div>
                <div style="font-size:11px;color:var(--color-text-3)">
                  ${c.owner ? `Assigned: ${escHtml(c.owner)} · ` : ''}${relativeTime(c.created_at)}
                </div>
              </div>`).join('') :
            `<div style="text-align:center;color:var(--color-text-3);font-size:12px;padding:20px">Empty</div>`}
          </div>
        </div>`;
    }).join('');

    el.querySelectorAll('.case-card').forEach(card => {
      card.addEventListener('mouseenter', () => { card.style.borderColor = 'var(--color-border-2)'; });
      card.addEventListener('mouseleave', () => { card.style.borderColor = 'var(--color-border)'; });
      card.addEventListener('click', () => _openCaseDetail(card.dataset.id));
    });
  }

  async function _openCaseDetail(caseId) {
    try {
      const c = await api.cases.get(caseId);
      const tasks = c.tasks || [];
      const findings = c.related_findings || [];
      openModal({
        title: `📂 Case #${caseId}: ${escHtml(c.title)}`,
        width: '900px',
        body: `
          <div style="display:flex;gap:10px;flex-wrap:wrap;margin-bottom:16px">
            ${statusBadge(c.status||'open')}
            <span class="badge badge-${c.severity||'medium'}">${c.severity||'medium'}</span>
            ${c.tlp ? `<span style="font-size:11px;color:var(--color-amber)">${escHtml(c.tlp)}</span>` : ''}
            ${c.owner ? `<span style="font-size:11px;color:var(--color-text-3)">Owner: ${escHtml(c.owner)}</span>` : ''}
          </div>
          ${c.description ? `<p style="font-size:13px;color:var(--color-text-2);margin-bottom:16px;line-height:1.6">${escHtml(c.description)}</p>` : ''}

          <div class="section-title">Tasks (${tasks.length})</div>
          <div style="margin-bottom:16px">
            ${tasks.length ? tasks.map(t => `
              <div style="padding:8px 0;border-bottom:1px solid var(--color-border);display:flex;align-items:center;gap:8px">
                <input type="checkbox" ${t.completed ? 'checked' : ''} disabled>
                <span style="font-size:13px">${escHtml(t.title)}</span>
                ${t.assignee ? `<span style="font-size:11px;color:var(--color-text-3)">→ ${escHtml(t.assignee)}</span>` : ''}
              </div>`).join('') :
            `<div style="font-size:12px;color:var(--color-text-3)">No tasks</div>`}

            <div style="display:flex;gap:8px;margin-top:10px">
              <input class="input" id="new-task-title" placeholder="New task…" style="flex:1">
              <button class="btn btn-ghost btn-sm" id="add-task-btn">Add</button>
            </div>
          </div>

          ${findings.length ? `
          <div class="section-title">Linked Findings (${findings.length})</div>
          <div style="display:flex;flex-direction:column;gap:4px">
            ${findings.slice(0,10).map(f => `
              <div style="display:flex;align-items:center;gap:8px;font-size:12px;padding:4px 0">
                <span class="badge badge-${f.priority||'none'}" style="font-size:10px">${f.priority||'—'}</span>
                <span style="flex:1;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${escHtml(f.summary||'—')}</span>
                <button class="btn btn-ghost btn-sm" onclick="location.hash='#finding?id=${f.id}'" style="font-size:10px">View</button>
              </div>`).join('')}
          </div>` : ''}

          <div class="section-title" style="margin-top:16px">Update Status</div>
          <div style="display:flex;gap:8px">
            <select class="select" id="case-status-update" style="width:160px">
              ${['open','in_progress','resolved','closed'].map(s=>
                `<option ${c.status===s?'selected':''}>${s}</option>`).join('')}
            </select>
            <button class="btn btn-primary btn-sm" id="update-case-status">Update</button>
          </div>`,
      });

      // Add task
      setTimeout(() => {
        document.getElementById('add-task-btn')?.addEventListener('click', async () => {
          const title = document.getElementById('new-task-title')?.value.trim();
          if (!title) return;
          try {
            await api.cases.addTask(caseId, { title });
            toast('Task added', 'success');
          } catch(e) { toast(e.message, 'error'); }
        });

        document.getElementById('update-case-status')?.addEventListener('click', async () => {
          const status = document.getElementById('case-status-update')?.value;
          try {
            await api.cases.update(caseId, { status });
            toast('Case updated', 'success'); _load();
          } catch(e) { toast(e.message, 'error'); }
        });
      }, 50);
    } catch(e) { toast(e.message, 'error'); }
  }

  document.getElementById('new-case-btn')?.addEventListener('click', () => {
    const { close, backdrop } = openModal({
      title: '+ New Case',
      body: `
        <div style="display:flex;flex-direction:column;gap:12px">
          <div><label style="font-size:12px;color:var(--color-text-2)">Title *</label>
          <input class="input" id="c-title" placeholder="Investigation title"></div>
          <div style="display:grid;grid-template-columns:1fr 1fr;gap:12px">
            <div><label style="font-size:12px;color:var(--color-text-2)">Severity</label>
            <select class="select" id="c-sev"><option>critical</option><option selected>high</option><option>medium</option><option>low</option></select></div>
            <div><label style="font-size:12px;color:var(--color-text-2)">TLP</label>
            <select class="select" id="c-tlp"><option>TLP:RED</option><option selected>TLP:AMBER</option><option>TLP:GREEN</option><option>TLP:CLEAR</option></select></div>
          </div>
          <div><label style="font-size:12px;color:var(--color-text-2)">Owner</label>
          <input class="input" id="c-owner" placeholder="Analyst username"></div>
          <div><label style="font-size:12px;color:var(--color-text-2)">Description</label>
          <textarea class="input" id="c-desc" rows="3" placeholder="Investigation context…"></textarea></div>
        </div>`,
      footer: `<button class="btn btn-ghost btn-sm" id="c-cancel">Cancel</button>
               <button class="btn btn-primary" id="c-submit">Create Case</button>`,
    });
    backdrop.querySelector('#c-cancel')?.addEventListener('click', close);
    backdrop.querySelector('#c-submit')?.addEventListener('click', async () => {
      const title = backdrop.querySelector('#c-title').value.trim();
      if (!title) { toast('Title required', 'warning'); return; }
      try {
        await api.cases.create({
          title,
          severity: backdrop.querySelector('#c-sev').value,
          tlp: backdrop.querySelector('#c-tlp').value,
          owner: backdrop.querySelector('#c-owner').value,
          description: backdrop.querySelector('#c-desc').value,
        });
        toast('Case created', 'success'); close(); _load();
      } catch(e) { toast(e.message, 'error'); }
    });
  });

  document.getElementById('cases-refresh')?.addEventListener('click', _load);
  document.getElementById('apply-case-filter')?.addEventListener('click', () => {
    _statusFilter = document.getElementById('case-status-filter').value;
    _load();
  });

  await _load();
}
