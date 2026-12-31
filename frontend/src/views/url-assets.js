import { api } from '../lib/api.js';
import { escHtml, relativeTime, openModal, toast } from '../lib/ui.js';

export async function UrlAssetsView(outlet) {
  let _records = [], _total = 0, _offset = 0;
  const LIMIT = 50;

  outlet.innerHTML = `
    <div class="page-header">
      <div><div class="page-title">URL Assets</div><div class="page-subtitle" id="url-count">Loading…</div></div>
      <div class="page-actions"><button class="btn btn-ghost btn-sm" id="url-refresh">↻ Refresh</button></div>
    </div>
    <div class="filter-bar">
      <input class="input" id="f-domain" placeholder="Domain filter…" style="min-width:180px">
      <select class="select" id="f-onion" style="width:130px">
        <option value="">All</option><option value="true">Onion only</option><option value="false">Surface only</option>
      </select>
      <select class="select" id="f-asset-type" style="width:130px">
        <option value="">All types</option><option>url</option><option>onion</option><option>domain</option>
      </select>
      <button class="btn btn-ghost btn-sm" id="apply-url-filter">Filter</button>
    </div>
    <div class="card" style="padding:0"><div id="url-table"><div class="state-loading" style="padding:40px"><div class="spinner"></div></div></div></div>`;

  async function _load() {
    const isOnion = document.getElementById('f-onion')?.value;
    const params = {
      domain: document.getElementById('f-domain')?.value,
      is_onion: isOnion === '' ? undefined : isOnion === 'true',
      asset_type: document.getElementById('f-asset-type')?.value,
      limit: LIMIT, offset: _offset,
    };
    Object.keys(params).forEach(k => { if (params[k] === undefined || params[k] === '') delete params[k]; });
    try {
      const data = await api.urlIntel.list(params);
      _records = data.results || [];
      _total = data.total || 0;
      document.getElementById('url-count').textContent = `${_total.toLocaleString()} URL records`;
      _render();
    } catch(e) {
      document.getElementById('url-table').innerHTML =
        `<div class="state-error"><div class="icon">⚠</div><div class="state-sub">${escHtml(e.message)}</div></div>`;
    }
  }

  function _render() {
    const el = document.getElementById('url-table');
    if (!_records.length) {
      el.innerHTML = `<div class="state-empty" style="padding:60px"><div class="icon">🔗</div><div class="state-label">No URL records</div></div>`;
      return;
    }
    el.innerHTML = `
      <table class="data-table">
        <thead><tr><th>URL / Domain</th><th>Type</th><th>Reputation</th><th>Threat Categories</th><th>Sightings</th><th>Status</th><th>Last seen</th><th></th></tr></thead>
        <tbody>
          ${_records.map(r => `
            <tr>
              <td style="max-width:260px">
                <div class="mono" style="font-size:11px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="${escHtml(r.url)}">${escHtml(r.url)}</div>
                <div style="font-size:10px;color:var(--color-text-3)">${escHtml(r.domain||'')}</div>
              </td>
              <td>
                ${r.is_onion ? '<span class="badge badge-onion">🧅 onion</span>' : '<span class="badge badge-info">surface</span>'}
              </td>
              <td>
                <div style="display:flex;align-items:center;gap:6px">
                  <div class="progress" style="width:50px">
                    <div class="progress-bar" style="width:${Math.round((r.reputation_score||0)*100)}%;background:${(r.reputation_score||0) > 0.6 ? 'var(--color-red)' : 'var(--color-amber)'}"></div>
                  </div>
                  <span style="font-size:10px;color:var(--color-text-3)">${((r.reputation_score||0)*100).toFixed(0)}%</span>
                </div>
              </td>
              <td style="font-size:10px;max-width:160px">${(r.threat_categories||[]).slice(0,3).map(c=>`<span class="badge badge-high" style="font-size:9px;margin-right:2px">${escHtml(c)}</span>`).join('')}</td>
              <td class="mono">${r.sightings_count||1}</td>
              <td style="font-size:11px;color:var(--color-text-3)">${escHtml(r.analyst_status||r.status||'—')}</td>
              <td style="font-size:11px;color:var(--color-text-3)">${relativeTime(r.updated_at||r.created_at)}</td>
              <td><button class="btn btn-ghost btn-sm view-rec" data-id="${r.id}" style="font-size:10px">Details</button></td>
            </tr>`).join('')}
        </tbody>
      </table>`;

    el.querySelectorAll('.view-rec').forEach(btn => {
      btn.addEventListener('click', () => {
        const rec = _records.find(r => r.id == btn.dataset.id);
        if (!rec) return;
        openModal({
          title: `URL Record`,
          body: `<pre style="font-size:12px">${JSON.stringify(rec, null, 2)}</pre>`,
        });
      });
    });
  }

  document.getElementById('apply-url-filter')?.addEventListener('click', () => { _offset = 0; _load(); });
  document.getElementById('url-refresh')?.addEventListener('click', _load);
  await _load();
}
