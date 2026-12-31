import { api } from '../lib/api.js';
import { relativeTime, priorityBadge, statusBadge, statusDot, escHtml, openModal, toast, fmtDateTime } from '../lib/ui.js';

export async function FindingsView(outlet) {
  let _findings = [], _total = 0, _offset = 0, _limit = 50;
  let _filters = { priority: '', acknowledged: '', suppressed: '', source_id: '' };
  let _selected = new Set();

  outlet.innerHTML = `
    <div class="page-header">
      <div>
        <div class="page-title">Findings</div>
        <div class="page-subtitle" id="findings-count">Loading…</div>
      </div>
      <div class="page-actions">
        <button class="btn btn-ghost btn-sm" id="findings-refresh">↻ Refresh</button>
        <button class="btn btn-ghost btn-sm" id="bulk-ack-btn" disabled>✓ Bulk Ack</button>
        <button class="btn btn-ghost btn-sm" id="bulk-suppress-btn" disabled>⊘ Suppress</button>
        <button class="btn btn-primary btn-sm" id="bulk-export-btn" disabled>↗ Export STIX</button>
      </div>
    </div>

    <div class="filter-bar">
      <input class="input" id="f-source" placeholder="Source ID" type="number" style="width:110px">
      <select class="select" id="f-priority" style="width:130px">
        <option value="">All priorities</option>
        <option>high</option><option>medium</option><option>low</option>
      </select>
      <select class="select" id="f-acked" style="width:130px">
        <option value="">All status</option>
        <option value="false">Unacknowledged</option>
        <option value="true">Acknowledged</option>
      </select>
      <select class="select" id="f-suppressed" style="width:130px">
        <option value="">All visibility</option>
        <option value="false">Active</option>
        <option value="true">Suppressed</option>
      </select>
      <button class="btn btn-ghost btn-sm" id="apply-filters">Filter</button>
    </div>

    <div class="card" style="padding:0">
      <div id="findings-table">
        <div class="state-loading" style="padding:40px"><div class="spinner"></div></div>
      </div>
    </div>`;

  async function _load() {
    const params = { limit: _limit, offset: _offset, ..._filters };
    Object.keys(params).forEach(k => { if (params[k] === '') delete params[k]; });
    try {
      const data = await api.findings.list(params);
      _findings = data.findings || [];
      _total = data.count || 0;
      document.getElementById('findings-count').textContent = `${_total} finding${_total !== 1 ? 's' : ''}`;
      _render();
    } catch(e) {
      document.getElementById('findings-table').innerHTML =
        `<div class="state-error"><div class="icon">⚠</div><div class="state-sub">${escHtml(e.message)}</div></div>`;
    }
  }

  function _render() {
    const el = document.getElementById('findings-table');
    if (!_findings.length) {
      el.innerHTML = `<div class="state-empty" style="padding:60px"><div class="icon">📭</div><div class="state-label">No findings match your filters</div></div>`;
      return;
    }

    el.innerHTML = `
      <table class="data-table">
        <thead>
          <tr>
            <th style="width:32px"><input type="checkbox" id="select-all" title="Select all"></th>
            <th>ID</th><th>Priority</th><th>Summary</th><th>Score</th>
            <th>Source</th><th>Status</th><th>TLP</th><th>Created</th><th></th>
          </tr>
        </thead>
        <tbody>
          ${_findings.map(f => `
            <tr data-id="${f.id}" class="${f.suppressed ? 'opacity:0.5' : ''}">
              <td><input type="checkbox" class="row-check" data-id="${f.id}" ${_selected.has(f.id) ? 'checked' : ''}></td>
              <td class="mono" style="color:var(--color-text-3)">#${f.id}</td>
              <td>${priorityBadge(f.priority)}</td>
              <td style="max-width:340px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">
                ${f.suppressed ? '<span style="color:var(--color-text-3);font-style:italic">[suppressed] </span>' : ''}
                ${escHtml(f.summary || '—')}
              </td>
              <td class="mono">${f.score || 0}</td>
              <td style="max-width:180px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;font-size:11px" class="mono">${escHtml(f.source_url || '—')}</td>
              <td>
                ${f.acknowledged ? '<span class="badge badge-ok">acked</span>' : '<span class="badge badge-none">new</span>'}
              </td>
              <td><span style="font-size:10px;color:var(--color-amber)">${escHtml(f.tlp || 'TLP:AMBER')}</span></td>
              <td style="font-size:11px;color:var(--color-text-3)">${relativeTime(f.created_at)}</td>
              <td>
                <button class="btn btn-ghost btn-sm view-btn" data-id="${f.id}" title="View detail">↗</button>
              </td>
            </tr>`).join('')}
        </tbody>
      </table>`;

    // Row checkbox events
    el.querySelectorAll('.row-check').forEach(cb => {
      cb.addEventListener('change', e => {
        const id = Number(e.target.dataset.id);
        e.target.checked ? _selected.add(id) : _selected.delete(id);
        _updateBulkBtns();
      });
    });

    el.querySelector('#select-all')?.addEventListener('change', e => {
      _selected = e.target.checked ? new Set(_findings.map(f => f.id)) : new Set();
      el.querySelectorAll('.row-check').forEach(cb => { cb.checked = e.target.checked; });
      _updateBulkBtns();
    });

    // Row click → detail
    el.querySelectorAll('.view-btn').forEach(btn => {
      btn.addEventListener('click', e => {
        e.stopPropagation();
        const id = btn.dataset.id;
        location.hash = `#finding?id=${id}`;
      });
    });

    el.querySelectorAll('tbody tr').forEach(tr => {
      tr.addEventListener('click', e => {
        if (e.target.type === 'checkbox' || e.target.closest('button')) return;
        const id = tr.dataset.id;
        if (id) location.hash = `#finding?id=${id}`;
      });
    });
  }

  function _updateBulkBtns() {
    const has = _selected.size > 0;
    document.getElementById('bulk-ack-btn').disabled = !has;
    document.getElementById('bulk-suppress-btn').disabled = !has;
    document.getElementById('bulk-export-btn').disabled = !has;
  }

  // Events
  document.getElementById('findings-refresh')?.addEventListener('click', _load);
  document.getElementById('apply-filters')?.addEventListener('click', () => {
    _filters = {
      source_id: document.getElementById('f-source')?.value,
      priority:  document.getElementById('f-priority')?.value,
      acknowledged: document.getElementById('f-acked')?.value,
      suppressed:   document.getElementById('f-suppressed')?.value,
    };
    _offset = 0;
    _load();
  });

  document.getElementById('bulk-ack-btn')?.addEventListener('click', async () => {
    try {
      await api.findings.bulk({ finding_ids: [..._selected], action: 'acknowledge' });
      toast(`Acknowledged ${_selected.size} finding(s)`, 'success');
      _selected.clear(); _updateBulkBtns(); _load();
    } catch(e) { toast(e.message, 'error'); }
  });

  document.getElementById('bulk-suppress-btn')?.addEventListener('click', async () => {
    try {
      await api.findings.bulk({ finding_ids: [..._selected], action: 'suppress' });
      toast(`Suppressed ${_selected.size} finding(s)`, 'success');
      _selected.clear(); _updateBulkBtns(); _load();
    } catch(e) { toast(e.message, 'error'); }
  });

  document.getElementById('bulk-export-btn')?.addEventListener('click', async () => {
    try {
      const bundle = await api.exportStix([..._selected].join(','));
      const blob = new Blob([JSON.stringify(bundle, null, 2)], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url; a.download = `stix-bundle-${Date.now()}.json`; a.click();
      URL.revokeObjectURL(url);
      toast('STIX bundle downloaded', 'success');
    } catch(e) { toast(e.message, 'error'); }
  });

  await _load();
}
