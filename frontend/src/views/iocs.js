import { api } from '../lib/api.js';
import { escHtml, relativeTime, copyToClipboard, toast } from '../lib/ui.js';

export async function IoCsView(outlet) {
  outlet.innerHTML = `
    <div class="page-header">
      <div><div class="page-title">IOCs</div><div class="page-subtitle" id="ioc-count">Loading…</div></div>
      <div class="page-actions">
        <button class="btn btn-ghost btn-sm" id="ioc-refresh">↻ Refresh</button>
        <button class="btn btn-ghost btn-sm" id="ioc-export">↓ Export CSV</button>
      </div>
    </div>
    <div class="filter-bar">
      <input class="input" id="ioc-search" placeholder="Search IOC…" style="min-width:200px">
      <select class="select" id="ioc-type" style="width:140px">
        <option value="">All types</option>
        <option>ip</option><option>domain</option><option>onion</option><option>wallet</option><option>email</option><option>cve</option><option>hash</option>
      </select>
    </div>
    <div class="card" style="padding:0"><div id="ioc-table"><div class="state-loading" style="padding:40px"><div class="spinner"></div></div></div></div>`;

  let _iocs = [];

  async function _load() {
    try {
      const data = await api.iocs(2000);
      _iocs = data.iocs || [];
      document.getElementById('ioc-count').textContent = `${_iocs.length} IOC(s)`;
      _render(_iocs);
    } catch(e) {
      document.getElementById('ioc-table').innerHTML =
        `<div class="state-error"><div class="icon">⚠</div><div class="state-sub">${escHtml(e.message)}</div></div>`;
    }
  }

  function _render(iocs) {
    const el = document.getElementById('ioc-table');
    if (!iocs.length) {
      el.innerHTML = `<div class="state-empty" style="padding:60px"><div class="icon">🎯</div><div class="state-label">No IOCs yet</div></div>`;
      return;
    }
    el.innerHTML = `
      <table class="data-table">
        <thead><tr><th>Type</th><th>Value</th><th>Sightings</th><th>Sources</th><th>First Seen</th><th>Last Seen</th><th></th></tr></thead>
        <tbody>
          ${iocs.slice(0,200).map(ioc => `
            <tr>
              <td><span class="badge badge-info" style="font-size:10px">${escHtml(ioc.type||'—')}</span></td>
              <td>
                <span class="mono" style="font-size:11px" title="${escHtml(ioc.value)}">${escHtml((ioc.value||'').substring(0,60))}</span>
              </td>
              <td class="mono">${ioc.sightings || 1}</td>
              <td class="mono">${ioc.source_count || 1}</td>
              <td style="font-size:11px;color:var(--color-text-3)">${relativeTime(ioc.first_seen)}</td>
              <td style="font-size:11px;color:var(--color-text-3)">${relativeTime(ioc.last_seen)}</td>
              <td>
                <button class="btn btn-ghost btn-sm" onclick="navigator.clipboard.writeText('${escHtml(ioc.value||'')}')">copy</button>
              </td>
            </tr>`).join('')}
        </tbody>
      </table>`;
  }

  document.getElementById('ioc-search')?.addEventListener('input', e => {
    const q = e.target.value.toLowerCase();
    const type = document.getElementById('ioc-type').value;
    _render(_iocs.filter(i =>
      (!q || (i.value||'').toLowerCase().includes(q)) &&
      (!type || i.type === type)
    ));
  });
  document.getElementById('ioc-type')?.addEventListener('change', e => {
    const type = e.target.value;
    const q = document.getElementById('ioc-search').value.toLowerCase();
    _render(_iocs.filter(i => (!q || (i.value||'').toLowerCase().includes(q)) && (!type || i.type === type)));
  });
  document.getElementById('ioc-refresh')?.addEventListener('click', _load);
  document.getElementById('ioc-export')?.addEventListener('click', () => {
    const rows = _iocs.map(i => [i.type, i.value, i.sightings||1, i.first_seen, i.last_seen].join(','));
    const csv = ['type,value,sightings,first_seen,last_seen', ...rows].join('\n');
    const blob = new Blob([csv], { type: 'text/csv' });
    const a = document.createElement('a'); a.href = URL.createObjectURL(blob);
    a.download = `iocs-${Date.now()}.csv`; a.click();
    toast('IOCs exported', 'success');
  });

  await _load();
}
