import { api } from '../lib/api.js';
import {
  escHtml,
  fmtDuration,
  priorityBadge,
  relativeTime,
  statusBadge,
  statusDot,
  toast,
} from '../lib/ui.js';

const STAGES = ['init', 'fetch', 'safety', 'dedup', 'parse', 'analysis', 'url_intel', 'frontier', 'export'];

export async function DashboardView(outlet) {
  outlet.innerHTML = `
    <div class="page-header">
      <div>
        <div class="page-title">Dashboard</div>
        <div class="page-subtitle" id="dash-subtitle">Live threat intelligence overview</div>
      </div>
      <div class="page-actions">
        <button class="btn btn-ghost btn-sm" onclick="location.hash='#manual'">Manual Run</button>
        <button class="btn btn-ghost btn-sm" id="dash-refresh-btn">Refresh</button>
        <button class="btn btn-primary btn-sm" id="dash-collect-btn">Collect All</button>
      </div>
    </div>

    <div id="dash-readiness" style="margin-bottom:16px"></div>
    <div class="stat-grid" id="dash-stats">${_skeletonCards(9)}</div>

    <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(min(520px,100%),1fr));gap:20px;margin-bottom:20px">
      <div class="card">
        <div class="card-header">
          <div>
            <div class="card-title">Recent Findings</div>
            <div style="font-size:11px;color:var(--color-text-3);margin-top:2px">Newest active intelligence artifacts</div>
          </div>
          <button class="btn btn-ghost btn-sm" onclick="location.hash='#findings'">View all</button>
        </div>
        <div id="recent-findings">${_skeletonRows(6)}</div>
      </div>

      <div class="card">
        <div class="card-header">
          <div>
            <div class="card-title">Pipeline Monitor</div>
            <div style="font-size:11px;color:var(--color-text-3);margin-top:2px">Running and recently triggered crawl jobs</div>
          </div>
          <button class="btn btn-ghost btn-sm" onclick="location.hash='#jobs'">Crawl Jobs</button>
        </div>
        <div id="pipeline-monitor">${_skeletonRows(5)}</div>
      </div>
    </div>

    <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(min(360px,100%),1fr));gap:20px">
      <div class="card">
        <div class="card-header">
          <div class="card-title">ATT&CK Coverage</div>
          <button class="btn btn-ghost btn-sm" onclick="location.hash='#coverage'">Coverage</button>
        </div>
        <div id="attack-card">${_skeletonRows(4)}</div>
      </div>

      <div class="card">
        <div class="card-header">
          <div class="card-title">Model Gate</div>
          <button class="btn btn-ghost btn-sm" onclick="location.hash='#models'">Models</button>
        </div>
        <div id="model-card">${_skeletonRows(4)}</div>
      </div>

      <div class="card">
        <div class="card-header">
          <div class="card-title">Audit Activity</div>
          <button class="btn btn-ghost btn-sm" onclick="location.hash='#audit'">Audit</button>
        </div>
        <div id="audit-card">${_skeletonRows(4)}</div>
      </div>
    </div>`;

  document.getElementById('dash-refresh-btn')?.addEventListener('click', _load);
  document.getElementById('dash-collect-btn')?.addEventListener('click', async () => {
    const btn = document.getElementById('dash-collect-btn');
    btn.disabled = true;
    btn.textContent = 'Starting...';
    try {
      await api.collect.all();
      toast('Collection triggered. Watch Crawl Jobs for discovery and Job Process for analysis status.', 'success');
      await _load();
    } catch(e) {
      toast(e.message, 'error');
    } finally {
      btn.disabled = false;
      btn.textContent = 'Collect All';
    }
  });

  _load();

  async function _load() {
    const alive = () => Boolean(document.getElementById('dash-refresh-btn'));
    const refresh = document.getElementById('dash-refresh-btn');
    if (refresh) {
      refresh.disabled = true;
      refresh.textContent = 'Refreshing...';
    }
    try {
      const [
        dash,
        inventory,
        findings,
        runningJobs,
        recentJobs,
        coverage,
        models,
        audit,
        graph,
      ] = await Promise.all([
        api.dashboard(),
        api.inventory().catch(() => ({})),
        api.findings.list({ limit: 8, suppressed: false }).catch(() => ({ findings: [] })),
        api.jobs.list({ status: 'running', limit: 6 }).catch(() => ({ jobs: [] })),
        api.jobs.list({ limit: 6 }).catch(() => ({ jobs: [] })),
        api.coverage().catch(() => ({ coverage: [] })),
        api.models.list().catch(() => ({ models: [] })),
        api.audit({ limit: 5 }).catch(() => ({ events: [] })),
        api.graph({ limit: 60 }).catch(() => ({ stats: {} })),
      ]);

      if (!alive()) return;
      _renderReadiness(null, models.models || []);
      _renderStats({ dash, inventory, models: models.models || [], graph: graph.stats || {} });
      _renderFindings(findings.findings || dash.recent_findings || []);
      _renderJobs((runningJobs.jobs || []).length ? runningJobs.jobs : (recentJobs.jobs || []));
      _renderAttack(coverage.coverage || []);
      _renderModels(models.models || []);
      _renderAudit(audit.events || []);
      _setSubtitle(null);

      api.systemHealth().then(health => {
        if (!alive()) return;
        _renderReadiness(health, models.models || []);
        _setSubtitle(health);
      }).catch(() => {});
    } catch(e) {
      const recent = document.getElementById('recent-findings');
      if (recent) recent.innerHTML = _errorBox(e.message);
    } finally {
      if (alive() && refresh) {
        refresh.disabled = false;
        refresh.textContent = 'Refresh';
      }
    }
  }
}

function _setSubtitle(health) {
  const el = document.getElementById('dash-subtitle');
  if (!el) return;
  const status = health?.overall || 'unknown';
  el.textContent = `Live threat intelligence overview | system ${status}`;
}

function _renderReadiness(health, models) {
  const el = document.getElementById('dash-readiness');
  if (!el) return;
  const comps = health?.components || {};
  const items = [
    ['db', 'Database', comps.db?.status || 'unknown', comps.db?.reason || 'PostgreSQL schema/API'],
    ['tor', 'Tor', comps.tor?.status || 'unknown', comps.tor?.reason || 'Dark-web transport'],
    ['scheduler', 'Scheduler', comps.scheduler?.enabled ? 'healthy' : 'degraded', comps.scheduler?.enabled ? `${comps.scheduler.interval_secs}s interval` : 'disabled'],
    ['models', 'Models', _modelsStatus(models), `${models.filter(m => m.enabled).length}/${models.length} enabled`],
    ['connectors', 'Connectors', (comps.connectors?.enabled || 0) > 0 ? 'healthy' : 'unknown', `${comps.connectors?.enabled || 0}/${comps.connectors?.total || 0} enabled`],
  ];
  el.innerHTML = `
    <div class="card" style="padding:14px 16px">
      <div style="display:flex;align-items:center;justify-content:space-between;gap:16px;flex-wrap:wrap">
        <div>
          <div style="font-size:13px;font-weight:700;color:var(--color-text-1)">Demo Readiness</div>
          <div style="font-size:11px;color:var(--color-text-3)">Only live backend values are shown here. Degraded services are surfaced explicitly.</div>
        </div>
        <div style="display:flex;gap:10px;flex-wrap:wrap">
          ${items.map(([key, label, status, detail]) => `
            <button class="btn btn-ghost btn-sm" onclick="location.hash='${key === 'models' ? '#models' : key === 'tor' || key === 'db' || key === 'scheduler' ? '#diagnostics' : '#connectors'}'" style="height:auto;padding:7px 10px">
              ${statusDot(status)}
              <span style="font-size:11px;font-weight:700;margin-left:4px">${escHtml(label)}</span>
              <span style="font-size:10px;color:var(--color-text-3);margin-left:5px">${escHtml(detail)}</span>
            </button>`).join('')}
        </div>
      </div>
    </div>`;
}

function _renderStats({ dash, inventory, models, graph }) {
  const stats = [
    ['Findings', dash.findings_count ?? inventory.findings ?? 0, 'var(--color-red)', '#findings'],
    ['Open Alerts', dash.open_alerts ?? inventory.alerts ?? 0, 'var(--color-amber)', '#alerts'],
    ['Sources', dash.enabled_sources ?? inventory.sources ?? 0, 'var(--color-cyan)', '#sources'],
    ['Jobs Active', dash.active_jobs ?? 0, 'var(--color-amber)', '#jobs'],
    ['Documents', dash.documents_count ?? inventory.documents ?? 0, 'var(--color-green)', '#inventory'],
    ['URL Assets', dash.url_intel_count ?? inventory.url_assets ?? 0, 'var(--color-accent)', '#url-assets'],
    ['Models Enabled', models.filter(m => m.enabled).length, 'var(--color-cyan)', '#models'],
    ['Graph Nodes', graph.nodes ?? 0, 'var(--color-green)', '#graph'],
    ['Audit Events', inventory.audit_events ?? 0, 'var(--color-amber)', '#audit'],
  ];
  const el = document.getElementById('dash-stats');
  if (!el) return;
  el.innerHTML = stats.map(([label, value, color, route]) => `
    <button class="stat-card" onclick="location.hash='${route}'" style="--accent-color:${color};text-align:left;cursor:pointer">
      <div class="stat-label">${escHtml(label)}</div>
      <div class="stat-value">${Number(value || 0).toLocaleString()}</div>
    </button>`).join('');
}

function _renderFindings(findings) {
  const el = document.getElementById('recent-findings');
  if (!el) return;
  if (!findings.length) {
    el.innerHTML = _emptyBox('No findings yet', 'Run Manual Collection or Collect All to populate this feed.', '#manual');
    return;
  }
  el.innerHTML = `
    <table class="data-table">
      <thead><tr><th>Priority</th><th>Summary</th><th>Score</th><th>Source</th><th>When</th></tr></thead>
      <tbody>
        ${findings.map(f => `
          <tr onclick="location.hash='#finding?id=${f.id}'" title="Open finding detail" style="cursor:pointer">
            <td>${priorityBadge(f.priority)}</td>
            <td style="max-width:360px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${escHtml(f.summary || '-')}</td>
            <td class="mono">${f.score || 0}</td>
            <td style="max-width:190px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" class="mono">${escHtml(f.source_url || '-')}</td>
            <td style="color:var(--color-text-3);font-size:11px">${relativeTime(f.created_at)}</td>
          </tr>`).join('')}
      </tbody>
    </table>`;
}

function _renderJobs(jobs) {
  const el = document.getElementById('pipeline-monitor');
  if (!el) return;
  if (!jobs.length) {
    el.innerHTML = _emptyBox('No crawl jobs yet', 'Trigger a run to see the staged pipeline.', '#manual');
    return;
  }
  el.innerHTML = jobs.map(job => {
    const profile = job.profile?.name || job.profile?.analysis_depth || '-';
    return `
      <div onclick="location.hash='#jobs'" style="padding:10px 0;border-bottom:1px solid var(--color-border);cursor:pointer">
        <div style="display:flex;align-items:center;gap:8px;margin-bottom:7px">
          <span class="mono" style="font-size:11px;color:var(--color-text-3)">#${job.id}</span>
          ${statusBadge(job.status)}
          <span style="font-size:11px;color:var(--color-text-3);margin-left:auto">${fmtDuration(job.duration_ms)}</span>
        </div>
        <div style="font-size:11px;color:var(--color-text-2);overflow:hidden;text-overflow:ellipsis;white-space:nowrap" class="mono">${escHtml(job.source_url || '-')}</div>
        <div style="display:flex;align-items:center;gap:8px;margin-top:8px">
          ${_stepsBar(job.steps || [])}
          <span style="font-size:10px;color:var(--color-text-3);margin-left:auto">${escHtml(profile)}</span>
        </div>
      </div>`;
  }).join('');
}

function _renderAttack(coverage) {
  const el = document.getElementById('attack-card');
  if (!el) return;
  if (!coverage.length) {
    el.innerHTML = _emptyBox('No ATT&CK coverage yet', 'Create or publish rules to build technique coverage.', '#rules');
    return;
  }
  const byTactic = coverage.reduce((acc, item) => {
    const tactic = item.tactic || 'unknown';
    acc[tactic] = acc[tactic] || { count: 0, hits: 0 };
    acc[tactic].count += 1;
    acc[tactic].hits += item.hit_count || item.finding_count || 0;
    return acc;
  }, {});
  const rows = Object.entries(byTactic).sort((a, b) => b[1].count - a[1].count).slice(0, 6);
  const max = Math.max(...rows.map(([, v]) => v.count), 1);
  el.innerHTML = rows.map(([tactic, data]) => `
    <div style="margin-bottom:10px">
      <div style="display:flex;justify-content:space-between;font-size:11px;margin-bottom:4px">
        <span style="color:var(--color-text-2);text-transform:capitalize">${escHtml(tactic.replace(/-/g, ' '))}</span>
        <span style="color:var(--color-text-3)">${data.count} techniques</span>
      </div>
      <div class="progress"><div class="progress-bar" style="width:${Math.max(5, data.count / max * 100)}%"></div></div>
    </div>`).join('');
}

function _renderModels(models) {
  const el = document.getElementById('model-card');
  if (!el) return;
  if (!models.length) {
    el.innerHTML = _emptyBox('No registered models', 'Run admin bootstrap or sync the model registry.', '#models');
    return;
  }
  const failed = models.filter(m => m.failed);
  const warmed = models.filter(m => m.warmed);
  el.innerHTML = `
    <div style="display:grid;grid-template-columns:repeat(3,1fr);gap:8px;margin-bottom:12px">
      ${_miniMetric('enabled', models.filter(m => m.enabled).length)}
      ${_miniMetric('warmed', warmed.length)}
      ${_miniMetric('failed', failed.length)}
    </div>
    <div style="display:flex;flex-direction:column;gap:7px">
      ${models.slice(0, 5).map(m => `
        <div style="display:flex;align-items:center;gap:8px;font-size:12px">
          ${statusDot(m.failed ? 'unhealthy' : m.warmed ? 'healthy' : m.enabled ? 'degraded' : 'unknown')}
          <span style="flex:1;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${escHtml(m.model_name)}</span>
          <span style="font-size:10px;color:var(--color-text-3)">${m.failed ? 'failed' : m.warmed ? 'warmed' : m.enabled ? 'enabled' : 'disabled'}</span>
        </div>`).join('')}
    </div>`;
}

function _renderAudit(events) {
  const el = document.getElementById('audit-card');
  if (!el) return;
  if (!events.length) {
    el.innerHTML = _emptyBox('No audit events', 'Governance activity appears here after changes.', '#audit');
    return;
  }
  el.innerHTML = events.map(ev => `
    <div style="display:flex;gap:9px;padding:8px 0;border-bottom:1px solid var(--color-border)">
      <span class="status-dot healthy" style="margin-top:4px"></span>
      <div style="min-width:0;flex:1">
        <div style="font-size:12px;color:var(--color-text-2);overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${escHtml(ev.action)}</div>
        <div style="font-size:10px;color:var(--color-text-3)">${escHtml(ev.actor || 'system')} | ${escHtml(ev.entity_type || '-')} ${ev.entity_id ? `#${ev.entity_id}` : ''} | ${relativeTime(ev.occurred_at)}</div>
      </div>
    </div>`).join('');
}

function _modelsStatus(models) {
  if (!models.length) return 'unknown';
  if (models.some(m => m.failed)) return 'degraded';
  if (models.some(m => m.enabled)) return 'healthy';
  return 'unknown';
}

function _stepsBar(steps) {
  return `<div style="display:flex;gap:3px;align-items:center">${STAGES.map(stage => {
    const s = steps.find(item => item.stage === stage);
    const color = !s ? 'var(--color-surface-2)' :
      s.status === 'succeeded' ? 'var(--color-green)' :
      s.status === 'failed' ? 'var(--color-red)' :
      s.status === 'skipped' ? 'var(--color-text-3)' : 'var(--color-amber)';
    return `<span title="${stage}: ${s?.status || 'pending'}" style="width:9px;height:9px;border-radius:2px;background:${color};display:inline-block"></span>`;
  }).join('')}</div>`;
}

function _miniMetric(label, value) {
  return `
    <div style="padding:8px;border:1px solid var(--color-border);border-radius:8px;background:var(--color-surface-2)">
      <div style="font-size:18px;font-weight:800">${Number(value || 0).toLocaleString()}</div>
      <div style="font-size:9px;color:var(--color-text-3);text-transform:uppercase">${escHtml(label)}</div>
    </div>`;
}

function _emptyBox(label, sub, route) {
  return `
    <div class="state-empty" style="padding:24px">
      <div class="state-label">${escHtml(label)}</div>
      <div class="state-sub">${escHtml(sub)}</div>
      ${route ? `<button class="btn btn-ghost btn-sm" style="margin-top:10px" onclick="location.hash='${route}'">Open</button>` : ''}
    </div>`;
}

function _errorBox(message) {
  return `<div class="state-error"><div class="icon">!</div><div class="state-sub">${escHtml(message)}</div></div>`;
}

function _skeletonRows(n) {
  return Array(n).fill(0).map(() =>
    `<div style="background:var(--color-surface-2);border-radius:6px;height:28px;margin-bottom:8px;animation:pulse 1.5s infinite"></div>`
  ).join('');
}

function _skeletonCards(n) {
  return Array(n).fill(0).map(() =>
    `<div class="stat-card"><div style="height:12px;width:60%;background:var(--color-surface-2);border-radius:4px;margin-bottom:12px"></div><div style="height:28px;width:40%;background:var(--color-surface-2);border-radius:4px"></div></div>`
  ).join('');
}
