import { api } from '../lib/api.js';
import { relativeTime, statusDot, statusBadge, escHtml, openModal, toast } from '../lib/ui.js';

export async function SourcesView(outlet) {
  let _sources = [];

  outlet.innerHTML = `
    <div class="page-header">
      <div>
        <div class="page-title">Sources</div>
        <div class="page-subtitle" id="source-count">Loading…</div>
      </div>
      <div class="page-actions">
        <button class="btn btn-ghost btn-sm" id="bootstrap-btn">⚡ Bootstrap Trusted</button>
        <button class="btn btn-ghost btn-sm" id="refresh-btn">↻ Refresh</button>
        <button class="btn btn-primary btn-sm" id="add-source-btn">+ Add Source</button>
      </div>
    </div>
    <div class="card" style="padding:0;overflow:hidden">
      <div id="sources-table"><div class="state-loading" style="padding:40px"><div class="spinner"></div></div></div>
    </div>`;

  async function _load() {
    try {
      _sources = await api.sources.list();
      document.getElementById('source-count').textContent =
        `${_sources.length} source${_sources.length !== 1 ? 's' : ''} · ${_sources.filter(s=>s.enabled).length} enabled`;
      _render();
    } catch(e) {
      document.getElementById('sources-table').innerHTML =
        `<div class="state-error"><div class="icon">⚠</div><div class="state-sub">${escHtml(e.message)}</div></div>`;
    }
  }

  function _render() {
    const el = document.getElementById('sources-table');
    if (!_sources.length) {
      el.innerHTML = `<div class="state-empty" style="padding:60px"><div class="icon">📡</div><div class="state-label">No sources yet</div><div class="state-sub">Add a source or run bootstrap to get started.</div></div>`;
      return;
    }
    el.innerHTML = `
      <table class="data-table">
        <thead><tr><th>URL</th><th>Type</th><th>Mode</th><th>Status</th><th>Trusted</th><th>Tags</th><th>Last Run</th><th>Actions</th></tr></thead>
        <tbody>
          ${_sources.map(s => `
            <tr data-id="${s.id}">
              <td style="max-width:280px">
                <div class="mono" style="font-size:11px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="${escHtml(s.url)}">${escHtml(s.url)}</div>
                ${s.description ? `<div style="font-size:10px;color:var(--color-text-3);margin-top:2px">${escHtml(s.description)}</div>` : ''}
              </td>
              <td><span class="badge badge-info" style="font-size:10px">${escHtml(s.platform_type)}</span></td>
              <td style="font-size:11px;color:var(--color-text-3)">${escHtml(s.capture_method)}</td>
              <td>
                <div style="display:flex;align-items:center;gap:6px">
                  ${statusDot(s.enabled ? 'healthy' : 'unknown')}
                  <span style="font-size:12px">${s.enabled ? 'enabled' : 'disabled'}</span>
                  ${s.paused ? '<span class="badge badge-none" style="font-size:10px">paused</span>' : ''}
                </div>
              </td>
              <td>${s.trusted ? '<span style="color:var(--color-green);font-size:14px">✓</span>' : '<span style="color:var(--color-text-3);font-size:14px">—</span>'}</td>
              <td style="font-size:10px;color:var(--color-text-3)">${(s.tags||[]).join(', ') || '—'}</td>
              <td style="font-size:11px;color:var(--color-text-3)">
                ${relativeTime(s.last_run_at)}
                ${s.consecutive_failures ? `<div style="font-size:10px;color:var(--color-amber);margin-top:2px">${s.consecutive_failures} failure(s)</div>` : ''}
              </td>
              <td>
                <div style="display:flex;gap:4px">
                  <button class="btn btn-ghost btn-sm collect-btn" data-id="${s.id}" title="Collect now">▶</button>
                  <button class="btn btn-ghost btn-sm toggle-btn" data-id="${s.id}" data-enabled="${s.enabled}" title="${s.enabled ? 'Disable' : 'Enable'}">${s.enabled ? '⏸' : '▷'}</button>
                  <button class="btn btn-ghost btn-sm pause-btn" data-id="${s.id}" data-paused="${s.paused}" title="${s.paused ? 'Resume schedule' : 'Pause schedule'}">${s.paused ? '⏵' : '⏸⏸'}</button>
                  <button class="btn btn-ghost btn-sm edit-btn" data-id="${s.id}" title="Edit source">✎</button>
                  <button class="btn btn-ghost btn-sm health-btn" data-id="${s.id}" title="View health">❤</button>
                  <button class="btn btn-ghost btn-sm history-btn" data-id="${s.id}" title="Run history">📋</button>
                  <button class="btn btn-danger btn-sm delete-btn" data-id="${s.id}" title="Delete or archive">🗄</button>
                </div>
              </td>
            </tr>`).join('')}
        </tbody>
      </table>`;

    // Collect
    el.querySelectorAll('.collect-btn').forEach(btn => {
      btn.addEventListener('click', async e => {
        e.stopPropagation();
        const id = btn.dataset.id;
        btn.disabled = true; btn.textContent = '…';
        try {
          const res = await api.collect.source(id);
          toast(`Collection started (job #${res.job_id || '?'})`, 'success');
        } catch(err) { toast(err.message, 'error'); }
        btn.disabled = false; btn.textContent = '▶';
      });
    });

    // Toggle enable/disable
    el.querySelectorAll('.toggle-btn').forEach(btn => {
      btn.addEventListener('click', async e => {
        e.stopPropagation();
        const id = btn.dataset.id;
        const wasEnabled = btn.dataset.enabled === 'true';
        try {
          await api.sources.toggle(id, !wasEnabled);
          toast(`Source ${!wasEnabled ? 'enabled' : 'disabled'}`, 'success');
          _load();
        } catch(err) { toast(err.message, 'error'); }
      });
    });

    el.querySelectorAll('.pause-btn').forEach(btn => {
      btn.addEventListener('click', async e => {
        e.stopPropagation();
        const id = btn.dataset.id;
        const paused = btn.dataset.paused === 'true';
        try {
          await api.sources.pause(id, !paused);
          toast(!paused ? 'Source paused' : 'Source resumed', 'success');
          _load();
        } catch(err) { toast(err.message, 'error'); }
      });
    });

    el.querySelectorAll('.edit-btn').forEach(btn => {
      btn.addEventListener('click', e => {
        e.stopPropagation();
        const src = _sources.find(s => s.id == btn.dataset.id);
        if (src) _openEditSourceModal(src);
      });
    });

    // Health
    el.querySelectorAll('.health-btn').forEach(btn => {
      btn.addEventListener('click', async e => {
        e.stopPropagation();
        const id = btn.dataset.id;
        const src = _sources.find(s => s.id == id);
        try {
          const h = await api.sources.health(id);
          openModal({
            title: `Source Health — ${escHtml(src?.url || id)}`,
            body: `<pre style="font-size:12px">${JSON.stringify(h, null, 2)}</pre>`,
          });
        } catch(err) { toast(err.message, 'error'); }
      });
    });

    // History
    el.querySelectorAll('.history-btn').forEach(btn => {
      btn.addEventListener('click', async e => {
        e.stopPropagation();
        const id = btn.dataset.id;
        const src = _sources.find(s => s.id == id);
        try {
          const h = await api.sources.history(id);
          const runs = h.runs || [];
          openModal({
            title: `Run History — ${escHtml(src?.url || id)}`,
            width: '900px',
            body: !runs.length ? `<div class="state-empty"><div class="icon">📋</div><div class="state-label">No runs yet</div></div>` :
              `<table class="data-table"><thead><tr><th>Job ID</th><th>Status</th><th>Mode</th><th>Started</th><th>Duration</th></tr></thead><tbody>
                ${runs.slice(0,20).map(r => `<tr>
                  <td class="mono">#${r.id}</td>
                  <td>${statusBadge(r.status)}</td>
                  <td style="font-size:11px">${escHtml(r.transport_mode||'—')}</td>
                  <td style="font-size:11px">${relativeTime(r.created_at)}</td>
                  <td style="font-size:11px">${r.duration_ms ? `${(r.duration_ms/1000).toFixed(1)}s` : '—'}</td>
                </tr>`).join('')}
              </tbody></table>`,
          });
        } catch(err) { toast(err.message, 'error'); }
      });
    });

    el.querySelectorAll('.delete-btn').forEach(btn => {
      btn.addEventListener('click', async e => {
        e.stopPropagation();
        const id = btn.dataset.id;
        const src = _sources.find(s => s.id == id);
        if (!confirm(`Delete or archive source ${src?.url || id}?`)) return;
        try {
          const res = await api.sources.delete(id);
          toast(res.mode === 'archived' ? 'Source archived because related records exist' : 'Source deleted', 'success');
          _load();
        } catch(err) { toast(err.message, 'error'); }
      });
    });
  }

  // Add source modal
  document.getElementById('add-source-btn')?.addEventListener('click', () => {
    const { close, backdrop } = openModal({
      title: '+ Add Source',
      body: `
        <div style="display:flex;flex-direction:column;gap:12px">
          <div><label style="font-size:12px;color:var(--color-text-2)">URL *</label>
          <input class="input" id="new-url" placeholder="https://… or http://xxx.onion/…"></div>
          <div style="font-size:11px;color:var(--color-text-3)">Public <code>http://</code> or <code>https://</code> URLs only. Onion sources must use <code>dark_web</code>.</div>
          <div style="display:grid;grid-template-columns:1fr 1fr;gap:12px">
            <div><label style="font-size:12px;color:var(--color-text-2)">Platform Type</label>
            <select class="select" id="new-type"><option>surface_web</option><option>dark_web</option><option>paste</option><option>forum</option></select></div>
            <div><label style="font-size:12px;color:var(--color-text-2)">Capture Method</label>
            <select class="select" id="new-method"><option>manual_seed</option><option>static_http</option><option>dynamic_browser</option></select></div>
          </div>
          <div><label style="font-size:12px;color:var(--color-text-2)">Tags (comma separated)</label>
          <input class="input" id="new-tags" placeholder="ctf, ransomware, tracking"></div>
          <div><label style="font-size:12px;color:var(--color-text-2)">Description</label>
          <input class="input" id="new-desc" placeholder="Optional notes"></div>
          <div style="display:flex;gap:16px">
            <label style="display:flex;gap:6px;align-items:center;font-size:12px">
              <input type="checkbox" id="new-enabled" checked> Enabled
            </label>
            <label style="display:flex;gap:6px;align-items:center;font-size:12px">
              <input type="checkbox" id="new-trusted"> Trusted
            </label>
          </div>
        </div>`,
      footer: `<button class="btn btn-ghost btn-sm" id="modal-cancel">Cancel</button>
               <button class="btn btn-primary" id="modal-submit">Add Source</button>`,
    });
    backdrop.querySelector('#modal-cancel')?.addEventListener('click', close);
    backdrop.querySelector('#modal-submit')?.addEventListener('click', async () => {
      const url = backdrop.querySelector('#new-url').value.trim();
      if (!url) { toast('URL required', 'warning'); return; }
      const type = backdrop.querySelector('#new-type').value;
      const validation = _validateSourceInput(url, type);
      if (validation) { toast(validation, 'warning'); return; }
      try {
        await api.sources.create({
          url,
          platform_type: type,
          capture_method: backdrop.querySelector('#new-method').value,
          tags: backdrop.querySelector('#new-tags').value.split(',').map(t=>t.trim()).filter(Boolean),
          description: backdrop.querySelector('#new-desc').value,
          enabled: backdrop.querySelector('#new-enabled').checked,
          trusted: backdrop.querySelector('#new-trusted').checked,
        });
        toast('Source added', 'success');
        close(); _load();
      } catch(e) { toast(e.message, 'error'); }
    });
  });

  document.getElementById('refresh-btn')?.addEventListener('click', _load);
  document.getElementById('bootstrap-btn')?.addEventListener('click', async () => {
    try {
      const r = await api.sources.bootstrap();
      toast(`Bootstrap complete — ${r.count} sources reconciled`, 'success');
      _load();
    } catch(e) { toast(e.message, 'error'); }
  });

  function _openEditSourceModal(source) {
    const { close, backdrop } = openModal({
      title: `Edit Source #${source.id}`,
      body: `
        <div style="display:flex;flex-direction:column;gap:12px">
          <div><label style="font-size:12px;color:var(--color-text-2)">URL *</label>
          <input class="input" id="edit-url" value="${escHtml(source.url)}"></div>
          <div style="display:grid;grid-template-columns:1fr 1fr;gap:12px">
            <div><label style="font-size:12px;color:var(--color-text-2)">Platform Type</label>
            <select class="select" id="edit-type">
              ${['surface_web','dark_web','paste','forum'].map(opt => `<option value="${opt}" ${source.platform_type===opt?'selected':''}>${opt}</option>`).join('')}
            </select></div>
            <div><label style="font-size:12px;color:var(--color-text-2)">Capture Method</label>
            <select class="select" id="edit-method">
              ${['manual_seed','static_http','dynamic_browser'].map(opt => `<option value="${opt}" ${source.capture_method===opt?'selected':''}>${opt}</option>`).join('')}
            </select></div>
          </div>
          <div><label style="font-size:12px;color:var(--color-text-2)">Tags</label>
          <input class="input" id="edit-tags" value="${escHtml((source.tags||[]).join(', '))}"></div>
          <div><label style="font-size:12px;color:var(--color-text-2)">Description</label>
          <input class="input" id="edit-desc" value="${escHtml(source.description || '')}"></div>
          <div style="display:grid;grid-template-columns:1fr 1fr;gap:12px">
            <label style="display:flex;gap:6px;align-items:center;font-size:12px"><input type="checkbox" id="edit-enabled" ${source.enabled ? 'checked' : ''}> Enabled</label>
            <label style="display:flex;gap:6px;align-items:center;font-size:12px"><input type="checkbox" id="edit-paused" ${source.paused ? 'checked' : ''}> Paused</label>
            <label style="display:flex;gap:6px;align-items:center;font-size:12px"><input type="checkbox" id="edit-trusted" ${source.trusted ? 'checked' : ''}> Trusted</label>
          </div>
        </div>`,
      footer: `<button class="btn btn-ghost btn-sm" id="edit-cancel">Cancel</button>
               <button class="btn btn-primary" id="edit-submit">Save</button>`,
    });
    backdrop.querySelector('#edit-cancel')?.addEventListener('click', close);
    backdrop.querySelector('#edit-submit')?.addEventListener('click', async () => {
      const url = backdrop.querySelector('#edit-url').value.trim();
      const platformType = backdrop.querySelector('#edit-type').value;
      const validation = _validateSourceInput(url, platformType);
      if (validation) { toast(validation, 'warning'); return; }
      try {
        await api.sources.update(source.id, {
          url,
          platform_type: platformType,
          capture_method: backdrop.querySelector('#edit-method').value,
          tags: backdrop.querySelector('#edit-tags').value.split(',').map(t => t.trim()).filter(Boolean),
          description: backdrop.querySelector('#edit-desc').value,
          enabled: backdrop.querySelector('#edit-enabled').checked,
          paused: backdrop.querySelector('#edit-paused').checked,
          trusted: backdrop.querySelector('#edit-trusted').checked,
        });
        toast('Source updated', 'success');
        close();
        _load();
      } catch(err) { toast(err.message, 'error'); }
    });
  }

  function _validateSourceInput(url, platformType) {
    try {
      const parsed = new URL(url);
      if (!['http:', 'https:'].includes(parsed.protocol)) return 'Only http:// and https:// URLs are allowed';
      if (parsed.hostname?.endsWith('.onion') && platformType !== 'dark_web') {
        return 'Onion URLs must use platform type dark_web';
      }
      return '';
    } catch {
      return 'Enter a valid absolute URL';
    }
  }

  await _load();
}
