import { api } from '../lib/api.js';
import { statusDot, escHtml, toast, fmtDateTime, relativeTime, openModal } from '../lib/ui.js';

let cachedDiagnostics = null;
let cachedAt = null;

export async function DiagnosticsView(outlet) {
  const cachedSubsystems = cachedDiagnostics?.subsystems || {};
  outlet.innerHTML = `
    <div class="page-header">
      <div><div class="page-title">Diagnostics</div><div class="page-subtitle">All subsystem health checks</div></div>
      <div class="page-actions">
        <button class="btn btn-ghost btn-sm" id="diag-refresh">Run Checks</button>
      </div>
    </div>
    <div id="diag-overall" style="margin-bottom:20px"></div>
    <div id="diag-grid" style="display:grid;grid-template-columns:repeat(auto-fill,minmax(340px,1fr));gap:16px">
      ${cachedDiagnostics
        ? ''
        : Array(6).fill(0).map(()=>
        `<div style="background:var(--color-surface-2);border-radius:12px;height:120px;animation:pulse 1.5s infinite"></div>`
      ).join('')}
    </div>`;

  if (cachedDiagnostics) {
    _renderOverall(cachedDiagnostics.overall, true);
    _renderSubsystems(cachedSubsystems);
  }

  async function _load() {
    const alive = () => Boolean(document.getElementById('diag-grid'));
    const btn = document.getElementById('diag-refresh');
    if (btn) {
      btn.textContent = 'Checking...';
      btn.disabled = true;
    }
    try {
      const diag = await api.diagnostics();
      if (!alive()) return;
      cachedDiagnostics = diag;
      cachedAt = new Date().toISOString();
      _renderOverall(diag.overall, false);
      _renderSubsystems(diag.subsystems || {});
    } catch(e) {
      const grid = document.getElementById('diag-grid');
      if (grid && !cachedDiagnostics) {
        grid.innerHTML =
          `<div class="state-error" style="grid-column:1/-1"><div class="icon">!</div><div class="state-sub">${escHtml(e.message)}</div></div>`;
      }
      toast(`Diagnostics refresh failed: ${e.message}`, 'error');
    } finally {
      const currentBtn = document.getElementById('diag-refresh');
      if (currentBtn) {
        currentBtn.textContent = 'Run Checks';
        currentBtn.disabled = false;
      }
    }
  }

  function _renderOverall(status, stale = false) {
    const el = document.getElementById('diag-overall');
    if (!el) return;
    const ok = status === 'healthy';
    el.innerHTML = `
      <div style="padding:14px 20px;border-radius:12px;border:1px solid ${ok ? 'rgba(74,222,128,0.3)' : 'rgba(251,191,36,0.3)'};
           background:${ok ? 'rgba(74,222,128,0.08)' : 'rgba(251,191,36,0.08)'};
           display:flex;align-items:center;gap:12px">
        <span style="font-size:24px">${ok ? 'OK' : '!'}</span>
        <div>
          <div style="font-size:15px;font-weight:700;color:${ok ? 'var(--color-green)' : 'var(--color-amber)'}">
            System ${ok ? 'Healthy' : 'Degraded'}${stale ? ' (cached)' : ''}
          </div>
          <div style="font-size:12px;color:var(--color-text-3)">Last checked: ${fmtDateTime(cachedAt || new Date().toISOString())}</div>
        </div>
      </div>`;
  }

  function _renderSubsystems(subsystems) {
    const ICONS = {
      api: '🌐', database: '🗄', tor: '🧅', scheduler: '⏱',
      model_registry: '🤖', storage: '💾', connectors: '🔌', network: '📡',
    };
    const el = document.getElementById('diag-grid');
    if (!el) return;
    const cards = Object.entries(subsystems).map(([key, data]) => {
      const status = (data.status || 'unknown').toLowerCase();
      const icon = ICONS[key] || '⚙';
      const details = _formatDetails(key, data);
      return `
        <div class="health-card ${status}">
          <div class="health-card-icon">${icon}</div>
          <div style="flex:1;min-width:0">
            <div class="health-card-title">${_label(key)}</div>
            <div class="health-card-status">
              ${statusDot(status)}
              <span style="font-size:12px;font-weight:500;color:${_statusColor(status)}">${status}</span>
            </div>
            ${data.reason ? `<div class="health-card-detail">${escHtml(data.reason)}</div>` : ''}
            ${details ? `<div class="health-card-detail" style="margin-top:4px">${details}</div>` : ''}
          </div>
          ${status === 'unhealthy' || status === 'degraded' ?
            `<button class="btn btn-ghost btn-sm diag-remediate" data-key="${escHtml(key)}" style="flex-shrink:0">Remediate</button>` : ''}
        </div>`;
    }).join('');

    el.innerHTML = cards || `<div class="state-empty"><div class="icon">OK</div><div class="state-label">All systems normal</div></div>`;
    el.querySelectorAll('.diag-remediate').forEach(btn => {
      btn.addEventListener('click', () => _openRemediation(btn.dataset.key, subsystems[btn.dataset.key] || {}));
    });
  }

  function _formatDetails(key, data) {
    if (key === 'scheduler') return `Interval: ${data.interval_secs}s · ${data.enabled ? 'running' : 'stopped'}`;
    if (key === 'model_registry') return `${data.total||0} models · ${data.enabled||0} enabled · ${data.warmed||0} warmed`;
    if (key === 'storage') return `Records: ${JSON.stringify(data.record_counts||{}).replace(/[{}"]/g,'').substring(0,60)}`;
    if (key === 'tor') {
      const parts = [];
      if (data.socks_proxy) parts.push(`SOCKS ${data.socks_proxy}`);
      if (data.socks_ready) parts.push('proxy ready');
      if (Number.isFinite(data.target_failures)) parts.push(`${data.target_failures} target failure${data.target_failures === 1 ? '' : 's'}`);
      return parts.join(' · ');
    }
    return '';
  }

  function _openRemediation(key, data) {
    const targetSummary = Array.isArray(data.targets) && data.targets.length
      ? data.targets.map(target => {
          const detail = target.error || target.final_url || target.status_code || 'n/a';
          return `
            <tr>
              <td style="padding:8px;border-top:1px solid var(--color-border)">${escHtml(target.label)}</td>
              <td style="padding:8px;border-top:1px solid var(--color-border)">${escHtml(target.status || 'unknown')}</td>
              <td style="padding:8px;border-top:1px solid var(--color-border)">${escHtml(String(detail))}</td>
            </tr>`;
        }).join('')
      : '';

    const bodyMap = {
      tor: `
        <div style="display:flex;flex-direction:column;gap:12px;font-size:12px;color:var(--color-text-2)">
          <div><strong>Local SOCKS proxy:</strong> ${escHtml(data.socks_proxy || 'not reported')} · ${data.socks_ready ? 'reachable' : 'unreachable'}</div>
          ${data.reason ? `<div><strong>Primary issue:</strong> ${escHtml(data.reason)}</div>` : ''}
          <div>Diagnostics now separate local Tor readiness from remote onion reachability. If the proxy is up but some onion targets fail, the page will show the failures instead of masking them as a generic Tor outage.</div>
          <div><strong>Checks:</strong></div>
          <pre style="margin:0;white-space:pre-wrap">systemctl status tor
curl --socks5-hostname ${escHtml(data.socks_proxy || '127.0.0.1:9050')} https://check.torproject.org/api/ip
ss -ltnp | grep 9050</pre>
          ${targetSummary ? `<table style="width:100%;border-collapse:collapse"><thead><tr><th style="text-align:left;padding:8px">Target</th><th style="text-align:left;padding:8px">Status</th><th style="text-align:left;padding:8px">Detail</th></tr></thead><tbody>${targetSummary}</tbody></table>` : ''}
        </div>`,
      database: `
        <div style="display:flex;flex-direction:column;gap:12px;font-size:12px;color:var(--color-text-2)">
          <div>Database diagnostics failed. Verify PostgreSQL is accepting connections with the configured DSN and that the schema has been initialized.</div>
          ${data.reason ? `<div><strong>Error:</strong> ${escHtml(data.reason)}</div>` : ''}
          <pre style="margin:0;white-space:pre-wrap">psql -h localhost -p 5434 -U postgres -d mantis_cti
.venv/bin/python -m mantis_cti.db_init</pre>
        </div>`,
      scheduler: `
        <div style="display:flex;flex-direction:column;gap:12px;font-size:12px;color:var(--color-text-2)">
          <div>Scheduler is currently ${data.enabled ? 'running but degraded' : 'paused'}.</div>
          <div>Use Settings or the monitoring config API to resume it, then verify that crawl jobs move through all stages.</div>
          <pre style="margin:0;white-space:pre-wrap">PATCH /api/config/monitoring
{"enabled": true, "interval_secs": ${Number(data.interval_secs) || 3600}}</pre>
        </div>`,
      model_registry: `
        <div style="display:flex;flex-direction:column;gap:12px;font-size:12px;color:var(--color-text-2)">
          <div>Model registry has unhealthy or missing models. Confirm the local project models directory is populated and that the registry flags were cleared after the loader refactor.</div>
          ${data.reason ? `<div><strong>Error:</strong> ${escHtml(data.reason)}</div>` : ''}
          <pre style="margin:0;white-space:pre-wrap">.venv/bin/python - <<'PY'
from mantis_cti.modules.models.registry import sync_model_registry
print(sync_model_registry())
PY</pre>
        </div>`,
      connectors: `
        <div style="display:flex;flex-direction:column;gap:12px;font-size:12px;color:var(--color-text-2)">
          <div>One or more connectors are disabled or misconfigured. Open the Connectors page and run a dry-run test after updating credentials/recipients.</div>
          ${data.reason ? `<div><strong>Error:</strong> ${escHtml(data.reason)}</div>` : ''}
        </div>`,
    };

    openModal({
      title: `${_label(key)} Remediation`,
      width: '760px',
      body: bodyMap[key] || `
        <div style="display:flex;flex-direction:column;gap:12px;font-size:12px;color:var(--color-text-2)">
          <div>No subsystem-specific remediation guide exists for this card yet.</div>
          ${data.reason ? `<div><strong>Error:</strong> ${escHtml(data.reason)}</div>` : ''}
          <div>Last checked ${relativeTime(cachedAt || new Date().toISOString())}.</div>
        </div>`,
    });
  }

  function _label(key) {
    const labels = {
      api: 'API Server', database: 'Database (PostgreSQL)', tor: 'Tor Network',
      scheduler: 'Collection Scheduler', model_registry: 'Model Registry',
      storage: 'Storage Layer', connectors: 'Connectors', network: 'Network',
    };
    return labels[key] || key.replace(/_/g, ' ').replace(/\b\w/g, c => c.toUpperCase());
  }

  function _statusColor(s) {
    return s === 'healthy' ? 'var(--color-green)' :
           s === 'degraded' || s === 'paused' ? 'var(--color-amber)' :
           s === 'unhealthy' ? 'var(--color-red)' : 'var(--color-text-3)';
  }

  document.getElementById('diag-refresh')?.addEventListener('click', _load);
  _load();
}
