import { connectSSE, onSSEEvent } from '../lib/api.js';
import { escHtml, fmtDateTime, toast } from '../lib/ui.js';

const LEVELS = ['ALL', 'DEBUG', 'INFO', 'WARNING', 'ERROR', 'CRITICAL'];
const MAX_LINES = 1000;
const BUFFER_KEY = 'mantis.liveLogs.buffer.v1';
const TABS_KEY = 'mantis.liveLogs.tabs.v1';

let sessionBuffer = _loadSessionJson(BUFFER_KEY, []);
let jobTabs = _loadSessionJson(TABS_KEY, []);
let selectedJob = 'all';

export async function LogsView(outlet) {
  let paused = false;
  let autoscroll = true;
  let unsub = null;

  outlet.innerHTML = `
    <div class="page-header">
      <div>
        <div class="page-title">Live Logs</div>
        <div class="page-subtitle" id="log-status">Connecting to backend event stream</div>
      </div>
      <div class="page-actions">
        <button class="btn btn-ghost btn-sm" id="log-download">&#8681; Download</button>
        <button class="btn btn-ghost btn-sm" id="log-pause">Pause</button>
        <button class="btn btn-ghost btn-sm" id="log-clear">Clear</button>
      </div>
    </div>

    <div class="card" style="margin-bottom:14px">
      <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px">
        ${_metric('Total', 'log-total')}
        ${_metric('Errors', 'log-errors')}
        ${_metric('Warnings', 'log-warnings')}
        ${_metric('Visible', 'log-visible')}
      </div>
      <div style="display:flex;gap:10px;flex-wrap:wrap;margin-top:14px">
        <input class="input" id="log-query" placeholder="Search message/module/job..." style="min-width:260px;flex:1">
        <select class="select" id="log-level" style="width:150px">${LEVELS.map(l => `<option>${l}</option>`).join('')}</select>
        <label style="display:flex;gap:7px;align-items:center;font-size:12px;color:var(--color-text-2)">
          <input type="checkbox" id="log-autoscroll" checked> Autoscroll
        </label>
      </div>
      <div id="log-job-tabs" style="display:flex;gap:6px;flex-wrap:wrap;margin-top:12px"></div>
    </div>

    <div class="card" style="padding:0;overflow:hidden">
      <div style="display:grid;grid-template-columns:150px 80px 170px 120px 1fr;border-bottom:1px solid var(--color-border);background:var(--color-surface-2);font-size:10px;text-transform:uppercase;letter-spacing:.08em;color:var(--color-text-3)">
        <div style="padding:8px 10px">Time</div>
        <div style="padding:8px 10px">Level</div>
        <div style="padding:8px 10px">Component</div>
        <div style="padding:8px 10px">Stage</div>
        <div style="padding:8px 10px">Message</div>
      </div>
      <div id="log-stream" style="font-family:var(--font-mono);font-size:11px;background:var(--color-bg);height:calc(100vh - 310px);min-height:360px;overflow-y:auto;line-height:1.55">
        <div style="padding:14px;color:var(--color-text-3)">Waiting for events. Trigger a collection to generate live logs.</div>
      </div>
    </div>`;

  const alive = () => Boolean(document.getElementById('log-stream'));
  const render = () => {
    if (!alive()) return;
    _renderJobTabs(render);
    const visible = _filtered(sessionBuffer);
    const stream = document.getElementById('log-stream');
    stream.innerHTML = visible.length
      ? visible.slice(-MAX_LINES).map(_lineHtml).join('')
      : `<div style="padding:14px;color:var(--color-text-3)">No logs match the current filters.</div>`;
    _updateMetrics(visible, sessionBuffer.length);
    if (autoscroll) stream.scrollTop = stream.scrollHeight;
  };
  render();

  connectSSE(true);
  unsub = onSSEEvent(event => {
    if (!alive()) return;
    const normalized = _normalizeEvent(event);
    sessionBuffer.push(normalized);
    if (sessionBuffer.length > MAX_LINES) sessionBuffer = sessionBuffer.slice(-MAX_LINES);
    if (normalized.jobId && !jobTabs.includes(String(normalized.jobId))) {
      jobTabs.push(String(normalized.jobId));
    }
    _persistLogs();
    document.getElementById('log-status').textContent = paused
      ? `Paused at ${sessionBuffer.length} buffered events`
      : `Streaming | ${sessionBuffer.length} buffered events`;
    if (!paused) render();
  });

  document.getElementById('log-query')?.addEventListener('input', render);
  document.getElementById('log-level')?.addEventListener('change', render);
  document.getElementById('log-autoscroll')?.addEventListener('change', e => {
    autoscroll = e.target.checked;
  });
  document.getElementById('log-pause')?.addEventListener('click', e => {
    paused = !paused;
    e.target.textContent = paused ? 'Resume' : 'Pause';
    const status = document.getElementById('log-status');
    if (status) status.textContent = paused ? `Paused | ${sessionBuffer.length} buffered events` : 'Streaming';
    if (!paused) render();
  });
  document.getElementById('log-clear')?.addEventListener('click', () => {
    if (selectedJob === 'all') {
      sessionBuffer = [];
      jobTabs = [];
    } else {
      sessionBuffer = sessionBuffer.filter(item => String(item.jobId) !== selectedJob);
      jobTabs = jobTabs.filter(job => job !== selectedJob);
      selectedJob = 'all';
    }
    _persistLogs();
    render();
    toast('Log buffer cleared', 'info');
  });
  document.getElementById('log-download')?.addEventListener('click', () => {
    const payload = JSON.stringify(_filtered(sessionBuffer), null, 2);
    const blob = new Blob([payload], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `mantis-live-logs-${Date.now()}.json`;
    a.click();
    URL.revokeObjectURL(url);
  });

  window.addEventListener('hashchange', () => {
    if (unsub) {
      unsub();
      unsub = null;
    }
  }, { once: true });
}

function _renderJobTabs(onChange) {
  const el = document.getElementById('log-job-tabs');
  if (!el) return;
  const allActive = selectedJob === 'all';
  el.innerHTML = `
    <button class="btn ${allActive ? 'btn-primary' : 'btn-ghost'} btn-sm" data-log-tab="all">All</button>
    ${jobTabs.map(jobId => `
      <button class="btn ${selectedJob === jobId ? 'btn-primary' : 'btn-ghost'} btn-sm" data-log-tab="${escHtml(jobId)}">
        Job #${escHtml(jobId)} <span data-close-job="${escHtml(jobId)}" style="font-weight:800;margin-left:4px">x</span>
      </button>`).join('')}`;
  el.querySelectorAll('[data-log-tab]').forEach(btn => {
    btn.addEventListener('click', e => {
      if (e.target.dataset.closeJob) return;
      selectedJob = btn.dataset.logTab || 'all';
      onChange();
    });
  });
  el.querySelectorAll('[data-close-job]').forEach(btn => {
    btn.addEventListener('click', e => {
      e.stopPropagation();
      const jobId = btn.dataset.closeJob;
      jobTabs = jobTabs.filter(id => id !== jobId);
      if (selectedJob === jobId) selectedJob = 'all';
      _persistLogs();
      onChange();
    });
  });
}

function _metric(label, id) {
  return `
    <div style="padding:10px;border:1px solid var(--color-border);border-radius:8px;background:var(--color-surface-2)">
      <div class="stat-value" id="${id}" style="font-size:22px">0</div>
      <div class="stat-label" style="margin:0">${label}</div>
    </div>`;
}

function _normalizeEvent(event) {
  const obj = typeof event === 'string' ? { message: event } : (event || {});
  const level = String(obj.level || obj.levelname || obj.severity || 'INFO').toUpperCase();
  return {
    timestamp: obj.timestamp || obj.time || new Date().toISOString(),
    level,
    logger: obj.component || obj.logger || obj.name || obj.module || obj.source || 'mantis',
    stage: obj.stage || obj.raw?.stage || '',
    status: obj.status || '',
    jobId: obj.extra?.job_id || obj.job_id || '',
    sourceUrl: obj.source_url || obj.extra?.source_url || '',
    message: obj.message || obj.msg || JSON.stringify(obj),
    raw: obj,
  };
}

function _filtered(buffer) {
  const query = (document.getElementById('log-query')?.value || '').toLowerCase();
  const level = document.getElementById('log-level')?.value || 'ALL';
  return buffer.filter(item => {
    if (selectedJob !== 'all' && String(item.jobId) !== selectedJob) return false;
    if (level !== 'ALL' && item.level !== level) return false;
    if (!query) return true;
    return `${item.level} ${item.logger} ${item.stage} ${item.status} ${item.jobId} ${item.sourceUrl} ${item.message}`.toLowerCase().includes(query);
  });
}

function _persistLogs() {
  try {
    sessionStorage.setItem(BUFFER_KEY, JSON.stringify(sessionBuffer.slice(-MAX_LINES)));
    sessionStorage.setItem(TABS_KEY, JSON.stringify(jobTabs.slice(-50)));
  } catch {}
}

function _loadSessionJson(key, fallback) {
  try {
    const raw = sessionStorage.getItem(key);
    return raw ? JSON.parse(raw) : fallback;
  } catch {
    return fallback;
  }
}

function _lineHtml(item) {
  const color = item.level === 'ERROR' || item.level === 'CRITICAL' ? 'var(--color-red)' :
    item.level === 'WARNING' ? 'var(--color-amber)' :
    item.level === 'DEBUG' ? 'var(--color-text-3)' : 'var(--color-text-2)';
  return `
    <div style="display:grid;grid-template-columns:150px 80px 170px 120px 1fr;border-bottom:1px solid rgba(148,163,184,.08)">
      <div style="padding:6px 10px;color:var(--color-text-3)">${escHtml(fmtDateTime(item.timestamp))}</div>
      <div style="padding:6px 10px;color:${color};font-weight:700">${escHtml(item.level)}</div>
      <div style="padding:6px 10px;color:var(--color-text-3);overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${escHtml(item.logger)}</div>
      <div style="padding:6px 10px;color:var(--color-text-3);overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${escHtml([item.jobId ? `#${item.jobId}` : '', item.stage, item.status].filter(Boolean).join(' '))}</div>
      <div style="padding:6px 10px;color:var(--color-text-2);white-space:pre-wrap;word-break:break-word">${escHtml(item.message)}</div>
    </div>`;
}

function _updateMetrics(visible, total) {
  const all = document.getElementById('log-total');
  const err = document.getElementById('log-errors');
  const warn = document.getElementById('log-warnings');
  const vis = document.getElementById('log-visible');
  if (!all) return;
  all.textContent = String(total || 0);
  err.textContent = String(visible.filter(i => i.level === 'ERROR' || i.level === 'CRITICAL').length);
  warn.textContent = String(visible.filter(i => i.level === 'WARNING').length);
  vis.textContent = String(visible.length);
}
