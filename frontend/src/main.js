import './styles/global.css';
import { router, VIEW_TITLES } from './lib/router.js';
import { connectSSE } from './lib/api.js';
import { toast } from './lib/ui.js';

// ── View imports ──────────────────────────────────────────────────────────────
import { DashboardView }     from './views/dashboard.js';
import { SourcesView }       from './views/sources.js';
import { FindingsView }      from './views/findings.js';
import { AlertsView }        from './views/alerts.js';
import { FindingDetailView } from './views/finding-detail.js';
import { JobsView, JobProcessView } from './views/jobs.js';
import { DiagnosticsView }   from './views/diagnostics.js';
import { ModelsView }        from './views/models.js';
import { RulesView }         from './views/rules.js';
import { CasesView }         from './views/cases.js';
import { LogsView }          from './views/logs.js';
import { IoCsView }          from './views/iocs.js';
import { UrlAssetsView }     from './views/url-assets.js';
import { CoverageView }      from './views/coverage.js';
import { ManualView }        from './views/manual.js';
import { ConnectorsView, SettingsView, InventoryView } from './views/connectors.js';
import { GraphView }         from './views/graph.js';
import { AuditView }         from './views/audit.js';

// ── Build shell ───────────────────────────────────────────────────────────────
document.querySelector('#app').innerHTML = `
  <!-- Sidebar -->
  <nav class="sidebar" id="sidebar">
    <div class="sidebar-logo">
      <div class="sidebar-logo-icon">🦟</div>
      <div class="sidebar-logo-text">MANTIS-CTI</div>
    </div>

    <div style="overflow-y:auto;flex:1;padding-bottom:8px">
      <div class="sidebar-section">Intelligence</div>
      ${nav('dashboard',  '🏠', 'Dashboard')}
      ${nav('findings',   '🔍', 'Findings')}
      ${nav('alerts',     '🚨', 'Alerts')}
      ${nav('iocs',       '🎯', 'IOCs')}
      ${nav('url-assets', '🔗', 'URL Assets')}
      ${nav('cases',      '📂', 'Cases')}

      <div class="sidebar-section">Collection</div>
      ${nav('sources',    '📡', 'Sources')}
      ${nav('manual',     '⚡', 'Manual Collect')}
      ${nav('jobs',       '🔄', 'Crawl Jobs')}
      ${nav('job-process','🧭', 'Job Process')}
      ${nav('logs',       '📋', 'Live Logs')}

      <div class="sidebar-section">Analysis</div>
      ${nav('rules',      '🎯', 'ATT&CK Rules')}
      ${nav('coverage',   '🗺',  'Coverage')}
      ${nav('models',     '🤖', 'Models')}

      <div class="sidebar-section">Platform</div>
      ${nav('connectors', '🔌', 'Connectors')}
      ${nav('inventory',  '📊', 'Inventory')}
      ${nav('graph',      '🕸',  'Graph')}
      ${nav('audit',      'A',   'Audit')}
      ${nav('diagnostics','⚙',  'Diagnostics')}
      ${nav('settings',   '⚙', 'Settings')}
    </div>

    <div class="sidebar-footer">
      <div>MANTIS-CTI v2.0</div>
      <div id="sidebar-status" style="margin-top:4px;display:flex;gap:4px;align-items:center">
        <span class="status-dot unknown" id="api-dot"></span>
        <span id="api-status-label">Checking…</span>
      </div>
    </div>
  </nav>

  <!-- Main area -->
  <div class="main-area">
    <header class="topbar">
      <div style="font-size:13px;font-weight:600;color:var(--color-text-2)" id="topbar-title">Dashboard</div>
      <div style="flex:1"></div>
      <div style="display:flex;gap:10px;align-items:center">
        <div id="topbar-live" style="display:flex;gap:6px;align-items:center;font-size:11px;color:var(--color-text-3)">
          <span class="status-dot unknown" id="sse-dot"></span>
          <span>stream</span>
        </div>
        <button class="btn btn-ghost btn-sm" id="global-collect" title="Collect all enabled sources" style="font-size:11px">▶ Collect All</button>
      </div>
    </header>

    <!-- View outlet -->
    <div class="page-content" id="view-outlet"></div>
  </div>`;

// ── Helper: nav item ──────────────────────────────────────────────────────────
function nav(route, icon, label) {
  return `<button class="nav-item" data-route="${route}" onclick="location.hash='#${route}'">${icon} <span class="nav-label">${label}</span></button>`;
}

// ── Register all routes ───────────────────────────────────────────────────────
const outlet = document.getElementById('view-outlet');
router.setOutlet(outlet);

router
  .register('dashboard',    () => DashboardView(outlet))
  .register('sources',      () => SourcesView(outlet))
  .register('findings',     () => FindingsView(outlet))
  .register('alerts',       () => AlertsView(outlet))
  .register('finding',      () => FindingDetailView(outlet))
  .register('jobs',         () => JobsView(outlet))
  .register('job-process',  () => JobProcessView(outlet))
  .register('logs',         () => LogsView(outlet))
  .register('diagnostics',  () => DiagnosticsView(outlet))
  .register('models',       () => ModelsView(outlet))
  .register('rules',        () => RulesView(outlet))
  .register('cases',        () => CasesView(outlet))
  .register('iocs',         () => IoCsView(outlet))
  .register('url-assets',   () => UrlAssetsView(outlet))
  .register('coverage',     () => CoverageView(outlet))
  .register('manual',       () => ManualView(outlet))
  .register('connectors',   () => ConnectorsView(outlet))
  .register('settings',     () => SettingsView(outlet))
  .register('inventory',    () => InventoryView(outlet))
  .register('graph',        () => GraphView(outlet))
  .register('audit',        () => AuditView(outlet));

router.start();

// ── Connect SSE ───────────────────────────────────────────────────────────────
connectSSE(false);

// ── Global collect button ─────────────────────────────────────────────────────
import { api } from './lib/api.js';
document.getElementById('global-collect')?.addEventListener('click', async () => {
  try {
    await api.collect.all();
    toast('Collection triggered', 'success');
  } catch(e) { toast(e.message, 'error'); }
});

// ── API health check ──────────────────────────────────────────────────────────
async function _checkHealth() {
  const dot = document.getElementById('api-dot');
  const label = document.getElementById('api-status-label');
  const sseDot = document.getElementById('sse-dot');
  try {
    await api.health();
    if (dot) { dot.className = 'status-dot healthy'; }
    if (label) label.textContent = 'API • ok';
    if (sseDot) sseDot.className = 'status-dot healthy';
  } catch {
    if (dot) dot.className = 'status-dot unhealthy';
    if (label) label.textContent = 'API • offline';
  }
}
_checkHealth();
setInterval(_checkHealth, 30000);
