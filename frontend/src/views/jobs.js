import { api } from '../lib/api.js';
import { relativeTime, statusBadge, escHtml, toast, fmtDuration } from '../lib/ui.js';

const STAGES = ['init', 'fetch', 'safety', 'dedup', 'parse', 'analysis', 'url_intel', 'frontier', 'frontier_limit', 'export'];
const TERMINAL = new Set(['succeeded', 'failed', 'canceled']);

export async function JobsView(outlet) {
  const query = new URLSearchParams((window.location.hash.split('?')[1] || ''));
  return _renderCrawlJobs(outlet, query.get('id'));
}

export async function JobProcessView(outlet) {
  const query = new URLSearchParams((window.location.hash.split('?')[1] || ''));
  const jobId = query.get('id');
  if (jobId) {
    return _renderJobProcess(outlet, jobId);
  }
  return _renderJobList(outlet);
}

async function _renderCrawlJobs(outlet, initialJobId) {
  let alive = true;
  let poller = null;
  let jobs = [];
  let selectedJobId = initialJobId || '';
  let latestDetail = null;
  let decisionFilter = 'all';
  let urlStateFilter = 'all';
  const PAGE_SIZE = 100;

  const cleanup = () => { alive = false; if (poller) clearInterval(poller); };
  window.addEventListener('hashchange', cleanup, { once: true });

  outlet.innerHTML = `
    <div class="page-header">
      <div>
        <div class="page-title">Crawl Jobs</div>
        <div class="page-subtitle" id="crawl-job-count">Live crawl discovery, scope decisions, and URL frontier state</div>
      </div>
      <div class="page-actions">
        <button class="btn btn-ghost btn-sm" onclick="location.hash='#job-process'">Job Process</button>
        <button class="btn btn-ghost btn-sm" onclick="location.hash='#logs'">Live Logs</button>
        <button class="btn btn-ghost btn-sm" id="crawl-refresh">Refresh</button>
      </div>
    </div>

    <div class="filter-bar">
      <input class="input" id="crawl-search" placeholder="Search crawl by job ID, target URL, tag, scope..." style="min-width:min(520px,100%)">
      <select class="select" id="crawl-status-filter" style="width:150px">
        <option value="">All status</option>
        <option>running</option><option>succeeded</option><option>failed</option><option>queued</option>
      </select>
      <button class="btn btn-ghost btn-sm" id="crawl-apply-filter">Filter</button>
    </div>

    <div style="display:grid;grid-template-columns:1fr;gap:16px;align-items:start">
      <div class="card" style="padding:0;overflow:hidden;display:flex;flex-direction:column;max-height:min(420px,calc(100vh - 180px))">
        <div style="padding:12px;border-bottom:1px solid var(--color-border)">
          <div class="section-title">Recent Crawl Jobs</div>
          <div style="font-size:11px;color:var(--color-text-3);margin-top:4px">Select a job to inspect discovered child URLs and scope reasons.</div>
        </div>
        <div id="crawl-jobs-list" style="flex:1;min-height:0;overflow-y:auto;overflow-x:hidden;overscroll-behavior:contain;scrollbar-gutter:stable"><div class="state-loading" style="padding:34px"><div class="spinner"></div></div></div>
      </div>
      <div id="crawl-detail">
        <div class="state-empty" style="padding:60px"><div class="icon">...</div><div class="state-label">Select a crawl job</div></div>
      </div>
    </div>`;

  async function loadList() {
    if (!alive) return;
    try {
      const status = outlet.querySelector('#crawl-status-filter')?.value || '';
      const data = await api.jobs.list({ status, limit: PAGE_SIZE });
      jobs = data.jobs || [];
      if (!selectedJobId && jobs.length) selectedJobId = String(jobs[0].id);
      renderList();
      if (selectedJobId) await loadDetail(selectedJobId);
    } catch (e) {
      const list = outlet.querySelector('#crawl-jobs-list');
      if (list) list.innerHTML = `<div class="state-error"><div class="icon">!</div><div class="state-sub">${escHtml(e.message)}</div></div>`;
    }
  }

  async function loadDetail(jobId) {
    if (!alive || !jobId) return;
    try {
      const detail = await api.jobs.get(jobId);
      latestDetail = detail;
      selectedJobId = String(jobId);
      renderDetail(detail);
      renderList();
    } catch (e) {
      const detail = outlet.querySelector('#crawl-detail');
      if (detail) detail.innerHTML = `<div class="state-error"><div class="icon">!</div><div class="state-label">Failed to load crawl</div><div class="state-sub">${escHtml(e.message)}</div></div>`;
    }
  }

  function renderList() {
    const list = outlet.querySelector('#crawl-jobs-list');
    const count = outlet.querySelector('#crawl-job-count');
    if (!list || !count) return;
    const term = (outlet.querySelector('#crawl-search')?.value || '').trim().toLowerCase();
    const visible = term ? jobs.filter(job => _matchesJob(job, term)) : jobs;
    count.textContent = `${visible.length} shown / ${jobs.length} loaded`;
    if (!visible.length) {
      list.innerHTML = `<div class="state-empty" style="padding:34px"><div class="icon">...</div><div class="state-label">No crawl jobs found</div></div>`;
      return;
    }
    list.innerHTML = visible.map(job => {
      const totals = _crawlTotals(job);
      const selected = String(job.id) === String(selectedJobId);
      return `
        <div class="crawl-job-card" data-id="${job.id}" style="padding:12px;border-bottom:1px solid var(--color-border);cursor:pointer;background:${selected ? 'var(--color-surface-2)' : 'transparent'}">
          <div style="display:flex;justify-content:space-between;gap:8px;align-items:center">
            <span class="mono" style="font-weight:800;color:var(--color-cyan)">#${job.id}</span>
            ${statusBadge(job.status)}
          </div>
          <div class="mono" style="font-size:11px;color:var(--color-text-2);word-break:break-all;margin-top:7px">${escHtml(job.source_url || '-')}</div>
          <div style="display:flex;gap:5px;flex-wrap:wrap;margin-top:8px">
            <span class="badge badge-info" style="font-size:9px">${totals.urls_processed || 0} processed</span>
            <span class="badge badge-info" style="font-size:9px">${totals.child_urls_total || 0} child URLs</span>
            <span class="badge badge-ok" style="font-size:9px">${totals.child_urls_in_scope || 0} in scope</span>
            <span class="badge badge-paused" style="font-size:9px">${totals.child_urls_out_of_scope || 0} out scope</span>
          </div>
          <div style="font-size:10px;color:var(--color-text-3);margin-top:7px">${_crawlConfText(job.profile || job.result?.profile || {})} | ${relativeTime(job.created_at)}</div>
        </div>`;
    }).join('');
    list.querySelectorAll('.crawl-job-card').forEach(row => {
      row.addEventListener('click', () => {
        selectedJobId = row.dataset.id;
        history.replaceState(null, '', `#jobs?id=${selectedJobId}`);
        loadDetail(selectedJobId);
      });
    });
  }

  function renderDetail(detail) {
    const target = outlet.querySelector('#crawl-detail');
    if (!target) return;
    target.innerHTML = `
      ${_crawlHero(detail)}
      ${_crawlConfig(detail)}
      ${_unifiedResult(detail)}
      ${_crawlGroupsTable(detail)}
      ${_crawlTargetTable(detail, urlStateFilter)}
      ${_scopeDecisionTable(detail, decisionFilter)}`;
  }

  outlet.addEventListener('click', event => {
    const decisionBtn = event.target.closest('[data-decision-filter]');
    if (decisionBtn) {
      decisionFilter = decisionBtn.getAttribute('data-decision-filter') || 'all';
      if (latestDetail) renderDetail(latestDetail);
      return;
    }
    const stateBtn = event.target.closest('[data-url-state-filter]');
    if (stateBtn) {
      urlStateFilter = stateBtn.getAttribute('data-url-state-filter') || 'all';
      if (latestDetail) renderDetail(latestDetail);
    }
  });

  outlet.querySelector('#crawl-refresh')?.addEventListener('click', loadList);
  outlet.querySelector('#crawl-apply-filter')?.addEventListener('click', loadList);
  outlet.querySelector('#crawl-search')?.addEventListener('input', renderList);

  poller = setInterval(() => {
    if (!alive) return;
    loadList();
  }, 3500);
  await loadList();
}

async function _renderJobList(outlet) {
  let alive = true;
  let jobs = [];
  let poller = null;
  const PAGE_SIZE = 100;

  const cleanup = () => { alive = false; if (poller) clearInterval(poller); };
  window.addEventListener('hashchange', cleanup, { once: true });

  outlet.innerHTML = `
    <div class="page-header">
      <div>
        <div class="page-title">Job Process Center</div>
        <div class="page-subtitle" id="job-count">Loading crawl jobs...</div>
      </div>
      <div class="page-actions">
        <button class="btn btn-ghost btn-sm" onclick="location.hash='#jobs'">Crawl Jobs</button>
        <button class="btn btn-ghost btn-sm" onclick="location.hash='#logs'">Live Logs</button>
        <button class="btn btn-ghost btn-sm" id="jobs-refresh">Refresh</button>
      </div>
    </div>

    <div class="filter-bar">
      <input class="input" id="job-search" placeholder="Search job ID, URL, tag, profile, keyword, module..." style="min-width:min(520px,100%)">
      <select class="select" id="job-status-filter" style="width:150px">
        <option value="">All status</option>
        <option>running</option><option>succeeded</option><option>failed</option><option>queued</option>
      </select>
      <button class="btn btn-ghost btn-sm" id="apply-filter">Filter</button>
    </div>

    <div style="display:flex;gap:8px;flex-wrap:wrap;margin-bottom:16px">
      ${STAGES.map(s => `<span class="badge badge-info" style="font-size:10px">${s}</span>`).join('')}
    </div>

    <div class="card" style="padding:0">
      <div id="jobs-table"><div class="state-loading" style="padding:40px"><div class="spinner"></div></div></div>
    </div>`;

  async function load() {
    if (!alive) return;
    try {
      const status = outlet.querySelector('#job-status-filter')?.value || '';
      const data = await api.jobs.list({ status, limit: PAGE_SIZE });
      jobs = data.jobs || [];
      render();
    } catch (e) {
      const table = outlet.querySelector('#jobs-table');
      if (table) {
        table.innerHTML = `<div class="state-error"><div class="icon">!</div><div class="state-sub">${escHtml(e.message)}</div></div>`;
      }
    }
  }

  function render() {
    const table = outlet.querySelector('#jobs-table');
    const count = outlet.querySelector('#job-count');
    if (!table || !count) return;
    const term = (outlet.querySelector('#job-search')?.value || '').trim().toLowerCase();
    const visible = term ? jobs.filter(job => _matchesJob(job, term)) : jobs;
    count.textContent = `${visible.length} shown / ${jobs.length} loaded`;
    if (!visible.length) {
      table.innerHTML = `<div class="state-empty" style="padding:60px"><div class="icon">...</div><div class="state-label">No matching jobs</div></div>`;
      return;
    }
    table.innerHTML = `
      <table class="data-table">
        <thead>
          <tr>
            <th>Job</th><th>Run Conf</th><th>Target URL</th><th>Status</th>
            <th>Crawl Result</th><th>Analysis Modules</th><th>Steps</th><th>Created</th>
          </tr>
        </thead>
        <tbody>
          ${visible.map(job => `
            <tr class="job-row" data-id="${job.id}" style="cursor:pointer">
              <td class="mono" style="color:var(--color-cyan);font-weight:800">#${job.id}</td>
              <td style="font-size:11px;color:var(--color-text-3)">${_runConfMini(job)}</td>
              <td>
                <div class="mono" style="max-width:320px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;font-size:11px">${escHtml(job.source_url || '-')}</div>
                ${_tags(job.source_tags || [])}
              </td>
              <td>${statusBadge(job.status)}</td>
              <td style="font-size:11px;color:var(--color-text-3)">${_jobResultMini(job)}</td>
              <td>${_modulesMini(job.profile, job.result)}</td>
              <td>${_stepsBar(job.steps || [])}</td>
              <td style="font-size:11px;color:var(--color-text-3)">${relativeTime(job.created_at)}<br>${fmtDuration(job.duration_ms)}</td>
            </tr>`).join('')}
        </tbody>
      </table>`;
    table.querySelectorAll('.job-row').forEach(row => {
      row.addEventListener('click', () => { location.hash = `#job-process?id=${row.dataset.id}`; });
    });
  }

  outlet.querySelector('#jobs-refresh')?.addEventListener('click', load);
  outlet.querySelector('#apply-filter')?.addEventListener('click', load);
  outlet.querySelector('#job-search')?.addEventListener('input', render);

  poller = setInterval(load, 5000);
  await load();
}

async function _renderJobProcess(outlet, jobId) {
  let alive = true;
  let latestDetail = null;
  let poller = null;
  const bodyId = `job-process-body-${jobId}`;

  const cleanup = () => { alive = false; if (poller) clearInterval(poller); };
  window.addEventListener('hashchange', cleanup, { once: true });

  outlet.innerHTML = `
    <div class="page-header">
      <div>
        <button class="btn btn-ghost btn-sm" onclick="location.hash='#job-process'" style="margin-bottom:8px">&lt;- Job Process</button>
        <div class="page-title">Job Process #${escHtml(jobId)}</div>
        <div class="page-subtitle" id="job-process-subtitle">Loading live crawl process...</div>
      </div>
      <div class="page-actions">
        <button class="btn btn-ghost btn-sm" data-export-job>Export Job JSON</button>
        <button class="btn btn-ghost btn-sm" onclick="location.hash='#jobs?id=${jobId}'">Crawl Job</button>
        <button class="btn btn-ghost btn-sm" onclick="location.hash='#logs'">Live Logs</button>
        <button class="btn btn-ghost btn-sm" id="job-process-refresh">Refresh</button>
      </div>
    </div>
    <div id="${bodyId}"><div class="state-loading" style="padding:60px"><div class="spinner"></div></div></div>`;

  outlet.addEventListener('click', event => {
    const target = event.target.closest('[data-export-job], [data-export-run]');
    if (!target || !latestDetail) return;
    if (target.hasAttribute('data-export-job')) {
      _downloadJson(`mantis-job-${jobId}.json`, latestDetail);
      return;
    }
    const idx = Number(target.getAttribute('data-export-run'));
    const run = _processRows(latestDetail)[idx];
    if (run) _downloadJson(`mantis-job-${jobId}-url-${idx + 1}.json`, run);
  });

  async function load() {
    if (!alive) return;
    try {
      const detail = await api.jobs.get(jobId);
      latestDetail = detail;
      paint(detail);
      if (TERMINAL.has(detail.status)) clearInterval(poller);
    } catch (e) {
      toast(e.message, 'error');
      const body = outlet.querySelector(`#${bodyId}`);
      if (body) {
        body.innerHTML = `<div class="state-error"><div class="icon">!</div><div class="state-label">Failed to load job</div><div class="state-sub">${escHtml(e.message)}</div></div>`;
      }
    }
  }

  function paint(detail) {
    const subtitle = outlet.querySelector('#job-process-subtitle');
    if (subtitle) {
      subtitle.textContent = `${detail.source_url || '-'} | ${detail.status} | updated ${new Date().toLocaleTimeString()}`;
    }
    const body = outlet.querySelector(`#${bodyId}`);
    if (!body) return;
    body.innerHTML = `
      ${_summaryHeader(detail)}
      ${_runConfig(detail)}
      ${_unifiedResult(detail)}
      ${_scopeDecisionTable(detail)}
      ${_processResultTable(detail)}
      ${_stageTimeline(detail.steps || [])}`;
  }

  outlet.querySelector('#job-process-refresh')?.addEventListener('click', load);

  poller = setInterval(load, 2500);
  await load();
}

function _summaryHeader(detail) {
  const result = detail.result || {};
  const totals = result.totals || {};
  return `
    <div style="display:flex;gap:12px;flex-wrap:wrap;margin-bottom:14px">
      ${statusBadge(detail.status)}
      <span style="font-size:12px;color:var(--color-text-3)">Mode: ${escHtml(detail.transport_mode || result.mode || detail.mode || '-')}</span>
      <span style="font-size:12px;color:var(--color-text-3)">Profile: ${escHtml(_profileName(detail.profile) || 'default')}</span>
      <span style="font-size:12px;color:var(--color-text-3)">URLs: ${totals.urls_processed ?? detail.runs?.length ?? 0}</span>
      <span style="font-size:12px;color:var(--color-text-3)">Findings: ${totals.findings_created ?? detail.findings?.length ?? 0}</span>
      <span style="font-size:12px;color:var(--color-text-3)">Duration: ${fmtDuration(detail.duration_ms)}</span>
      <span style="font-size:12px;color:var(--color-text-3)">Created: ${relativeTime(detail.created_at)}</span>
    </div>`;
}

function _crawlHero(detail) {
  const result = detail.result || {};
  const totals = _crawlTotals(detail);
  return `
    <div class="card" style="margin-bottom:14px;background:linear-gradient(135deg,var(--color-surface),var(--color-surface-2));border-left:3px solid var(--color-cyan)">
      <div style="display:flex;justify-content:space-between;gap:12px;align-items:flex-start;flex-wrap:wrap">
        <div style="min-width:0">
          <div class="section-title">Crawl Discovery View</div>
          <div class="mono" style="font-size:12px;color:var(--color-text-2);word-break:break-all;margin-top:8px">${escHtml(detail.source_url || '-')}</div>
          <div style="font-size:11px;color:var(--color-text-3);margin-top:6px">Job #${detail.id} | ${_crawlConfText(detail.profile || result.profile || {})}</div>
        </div>
        <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap">
          ${statusBadge(detail.status)}
          <button class="btn btn-ghost btn-sm" onclick="location.hash='#job-process?id=${detail.id}'">Open Job Process</button>
        </div>
      </div>
      <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(120px,1fr));gap:10px;margin-top:14px">
        ${_metric('Job ID', detail.id)}
        ${_metric('Processed URLs', totals.urls_processed || 0)}
        ${_metric('Child URLs', totals.child_urls_total || 0)}
        ${_metric('In Scope', totals.child_urls_in_scope || 0)}
        ${_metric('Out Of Scope', totals.child_urls_out_of_scope || 0)}
        ${_metric('Depth Blocked', totals.child_urls_depth_blocked || 0)}
        ${_metric('Duplicates', Number(totals.child_urls_duplicate || 0) + Number(totals.duplicate_urls || 0))}
        ${_metric('Max URLs', totals.max_total_urls || detail.profile?.max_total_urls || 1000)}
      </div>
    </div>`;
}

function _crawlTargetTable(detail, stateFilter = 'all') {
  const allRows = _processRows(detail);
  const rows = _filterProcessRows(allRows, stateFilter, detail.source_url);
  const rootUrl = detail.source_url;
  const counts = {
    all: allRows.length,
    target: allRows.filter(row => (row.source_url || row.url) === rootUrl).length,
    child: allRows.filter(row => (row.source_url || row.url) !== rootUrl).length,
    queued: allRows.filter(row => (row.process_state || row.status) === 'queued').length,
    processing: allRows.filter(row => (row.process_state || row.status) === 'processing').length,
    processed: allRows.filter(row => (row.process_state || row.status) === 'processed').length,
    duplicate: allRows.filter(row => row.status === 'duplicate').length,
    failed: allRows.filter(row => ['failed', 'error', 'blocked_by_ethics'].includes(row.status)).length,
  };
  return `
    <div class="card" style="margin-bottom:14px;background:var(--color-surface)">
      <div class="section-title">Target And In-Scope Crawl Status</div>
      <div style="font-size:11px;color:var(--color-text-3);margin-top:4px">The target URL and every in-scope child URL appear here as queued, processing, processed, duplicate, or failed.</div>
      <div style="display:flex;gap:6px;flex-wrap:wrap;margin-top:10px">
        ${_filterChip('All', 'all', stateFilter, counts.all, 'data-url-state-filter')}
        ${_filterChip('Target', 'target', stateFilter, counts.target, 'data-url-state-filter')}
        ${_filterChip('Child', 'child', stateFilter, counts.child, 'data-url-state-filter')}
        ${_filterChip('Queued', 'queued', stateFilter, counts.queued, 'data-url-state-filter')}
        ${_filterChip('Processing', 'processing', stateFilter, counts.processing, 'data-url-state-filter')}
        ${_filterChip('Processed', 'processed', stateFilter, counts.processed, 'data-url-state-filter')}
        ${_filterChip('Duplicate', 'duplicate', stateFilter, counts.duplicate, 'data-url-state-filter')}
        ${_filterChip('Failed', 'failed', stateFilter, counts.failed, 'data-url-state-filter')}
      </div>
      ${rows.length ? `
        <div style="max-height:320px;overflow:auto;border:1px solid var(--color-border);border-radius:8px;margin-top:10px">
          <table class="data-table">
            <thead><tr><th>Sno</th><th>URL</th><th>Role</th><th>Status</th><th>Depth</th><th>Parent</th><th>Finding</th></tr></thead>
            <tbody>
              ${rows.map((row, idx) => `
                <tr>
                  <td class="mono" style="color:var(--color-text-3)">${idx + 1}</td>
                  <td class="mono" style="max-width:420px;word-break:break-all;font-size:11px">${escHtml(row.source_url || row.url || '-')}</td>
                  <td>${(row.source_url || row.url) === rootUrl ? '<span class="badge badge-info">target</span>' : '<span class="badge badge-ok">child</span>'}</td>
                  <td>${statusBadge(row.process_state || row.status || 'unknown')}</td>
                  <td style="font-size:11px;color:var(--color-text-3)">${row.depth ?? '-'}</td>
                  <td class="mono" style="max-width:240px;word-break:break-all;font-size:11px;color:var(--color-text-3)">${escHtml(row.discovered_from || '-')}</td>
                  <td>${row.finding_id ? `<button class="btn btn-ghost btn-sm" onclick="location.hash='#finding?id=${row.finding_id}'">Finding #${row.finding_id}</button>` : '-'}</td>
                </tr>`).join('')}
            </tbody>
          </table>
        </div>` : `<div class="state-empty" style="padding:28px"><div class="icon">...</div><div class="state-label">Waiting for crawl URL state</div></div>`}
    </div>`;
}

function _runConfig(detail) {
  const profile = detail.profile || detail.result?.profile || {};
  const modules = _enabledModules(profile, detail.result);
  return `
    <div class="card" style="margin-bottom:14px;background:var(--color-surface)">
      <div class="section-title">Run Configuration</div>
      <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:10px;margin-top:10px">
        ${_kv('Job ID', `#${detail.id}`)}
        ${_kv('Submitted URL', detail.source_url || '-')}
        ${_kv('Depth', profile.max_depth ?? 0)}
        ${_kv('Scope', _scopeLabel(profile.scope || '-'))}
        ${_kv('Max URLs', profile.max_total_urls ?? 1000)}
        ${_kv('Triggered by', detail.triggered_by || '-')}
        ${_kv('Tags', (detail.source_tags || []).join(', ') || '-')}
      </div>
      <div style="display:flex;gap:6px;flex-wrap:wrap;margin-top:12px">
        ${modules.length ? modules.map(m => `<span class="badge badge-ok" style="font-size:10px">${escHtml(_moduleLabel(m))}</span>`).join('') : '<span style="font-size:11px;color:var(--color-text-3)">No modules enabled in profile.</span>'}
      </div>
    </div>`;
}

function _crawlConfig(detail) {
  const profile = detail.profile || detail.result?.profile || {};
  return `
    <div class="card" style="margin-bottom:14px;background:var(--color-surface)">
      <div class="section-title">Crawl Configuration</div>
      <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:10px;margin-top:10px">
        ${_kv('Job ID', `#${detail.id}`)}
        ${_kv('Target URL', detail.source_url || '-')}
        ${_kv('Depth', profile.max_depth ?? 0)}
        ${_kv('Scope', _scopeLabel(profile.scope || '-'))}
        ${_kv('Max URLs', profile.max_total_urls ?? 1000)}
        ${_kv('Triggered by', detail.triggered_by || '-')}
        ${_kv('Tags', (detail.source_tags || []).join(', ') || '-')}
      </div>
    </div>`;
}

function _unifiedResult(detail) {
  const result = detail.result || {};
  const totals = _crawlTotals(detail);
  const summary = result.unified_summary || 'Live crawl summary is waiting for the first discovered child URL.';
  const duplicateTotal = Number(totals.child_urls_duplicate || 0) + Number(totals.duplicate_urls || 0);
  return `
    <div class="card" style="margin-bottom:14px;background:linear-gradient(135deg,var(--color-surface),var(--color-surface-2))">
      <div class="section-title">Unified Result</div>
      <div style="font-size:13px;color:var(--color-text-1);line-height:1.6;margin-top:8px">${escHtml(summary)}</div>
      <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(120px,1fr));gap:10px;margin-top:12px">
        ${_metric('Job ID', detail.id)}
        ${_metric('Processed', totals.urls_processed || 0)}
        ${_metric('Child URLs', totals.child_urls_total || 0)}
        ${_metric('In Scope', totals.child_urls_in_scope || 0)}
        ${_metric('Out Of Scope', totals.child_urls_out_of_scope || 0)}
        ${_metric('Duplicates', duplicateTotal)}
        ${_metric('Depth Blocked', totals.child_urls_depth_blocked || 0)}
        ${_metric('Limit Blocked', totals.child_urls_limit_blocked || 0)}
        ${_metric('Queued For Processing', totals.child_urls_queued || 0)}
      </div>
    </div>`;
}

function _scopeDecisionTable(detail, filter = 'all') {
  const allDecisions = _allDecisions(detail);
  const decisions = _filterDecisions(allDecisions, filter);
  const counts = {
    all: allDecisions.length,
    in_scope: allDecisions.filter(item => (item.in_scope ?? (item.status !== 'out_of_scope'))).length,
    out_of_scope: allDecisions.filter(item => !(item.in_scope ?? (item.status !== 'out_of_scope'))).length,
    queued: allDecisions.filter(item => item.status === 'queued').length,
    depth_blocked: allDecisions.filter(item => item.status === 'depth_blocked').length,
    duplicate: allDecisions.filter(item => item.status === 'duplicate').length,
    limit_blocked: allDecisions.filter(item => item.status === 'limit_blocked').length,
  };
  return `
    <div class="card" style="margin-bottom:14px;background:var(--color-surface)">
      <div class="section-title">Crawl Scope Decisions</div>
      <div style="font-size:11px;color:var(--color-text-3);margin-top:4px">
        Shows every discovered child URL, whether it is in scope, and why it was accepted or rejected.
      </div>
      <div style="display:flex;gap:6px;flex-wrap:wrap;margin-top:10px">
        ${_filterChip('All', 'all', filter, counts.all, 'data-decision-filter')}
        ${_filterChip('In Scope', 'in_scope', filter, counts.in_scope, 'data-decision-filter')}
        ${_filterChip('Out Scope', 'out_of_scope', filter, counts.out_of_scope, 'data-decision-filter')}
        ${_filterChip('Queued', 'queued', filter, counts.queued, 'data-decision-filter')}
        ${_filterChip('Depth Blocked', 'depth_blocked', filter, counts.depth_blocked, 'data-decision-filter')}
        ${_filterChip('Duplicate', 'duplicate', filter, counts.duplicate, 'data-decision-filter')}
        ${_filterChip('Limit Blocked', 'limit_blocked', filter, counts.limit_blocked, 'data-decision-filter')}
      </div>
      ${decisions.length ? `
        <div style="max-height:360px;overflow:auto;border:1px solid var(--color-border);border-radius:8px;margin-top:10px">
          <table class="data-table">
            <thead><tr><th>Sno</th><th>Parent URL</th><th>Child URL</th><th>Scope</th><th>Status</th><th>Reason</th><th>Depth</th></tr></thead>
            <tbody>
              ${decisions.map((item, idx) => `
                <tr>
                  <td class="mono" style="color:var(--color-text-3)">${idx + 1}</td>
                  <td class="mono" style="max-width:260px;word-break:break-all;font-size:11px">${escHtml(item.parent_url || '-')}</td>
                  <td class="mono" style="max-width:360px;word-break:break-all;font-size:11px">${escHtml(item.url || '-')}</td>
                  <td>${((item.in_scope ?? (item.status !== 'out_of_scope'))) ? '<span class="badge badge-ok">in scope</span>' : '<span class="badge badge-paused">out of scope</span>'}</td>
                  <td>${statusBadge(item.status || 'unknown')}</td>
                  <td style="font-size:11px;color:var(--color-text-3)">${escHtml(item.reason || '-')}</td>
                  <td style="font-size:11px;color:var(--color-text-3)">${item.current_depth ?? '-'} -> ${item.next_depth ?? '-'}</td>
                </tr>`).join('')}
            </tbody>
          </table>
        </div>` : `<div class="state-empty" style="padding:28px"><div class="icon">...</div><div class="state-label">No child URLs discovered yet</div></div>`}
    </div>`;
}

function _crawlGroupsTable(detail) {
  const groups = _groupDiscoveredUrls(_allDecisions(detail));
  return `
    <div class="card" style="margin-bottom:14px;background:var(--color-surface)">
      <div class="section-title">Grouped Child URLs</div>
      <div style="font-size:11px;color:var(--color-text-3);margin-top:4px">Grouped by host and top path segment to make large crawls easier to scan.</div>
      ${groups.length ? `
        <div style="max-height:260px;overflow:auto;border:1px solid var(--color-border);border-radius:8px;margin-top:10px">
          <table class="data-table">
            <thead><tr><th>Group</th><th>Total</th><th>In Scope</th><th>Out Scope</th><th>Queued</th><th>Sample URL</th></tr></thead>
            <tbody>
              ${groups.map(group => `
                <tr>
                  <td class="mono" style="font-size:11px">${escHtml(group.label)}</td>
                  <td>${group.total}</td>
                  <td>${group.in_scope}</td>
                  <td>${group.out_of_scope}</td>
                  <td>${group.queued}</td>
                  <td class="mono" style="max-width:360px;word-break:break-all;font-size:11px;color:var(--color-text-3)">${escHtml(group.sample_url)}</td>
                </tr>`).join('')}
            </tbody>
          </table>
        </div>` : `<div class="state-empty" style="padding:28px"><div class="icon">...</div><div class="state-label">No child URL groups yet</div></div>`}
    </div>`;
}

function _processResultTable(detail) {
  const rows = _processRows(detail);
  const modules = _enabledModules(detail.profile || detail.result?.profile || {}, detail.result);
  return `
    <div class="card" style="margin-bottom:14px;background:var(--color-surface)">
      <div style="display:flex;justify-content:space-between;gap:10px;align-items:center;flex-wrap:wrap">
        <div>
          <div class="section-title">In-Scope URL Processing Results</div>
          <div style="font-size:11px;color:var(--color-text-3);margin-top:4px">Only in-scope queued, processing, and processed URLs are listed here.</div>
        </div>
      </div>
      ${rows.length ? `
        <div style="max-height:520px;overflow:auto;border:1px solid var(--color-border);border-radius:8px;margin-top:10px">
          <table class="data-table">
            <thead>
              <tr>
                <th>Sno</th><th>Child URL</th><th>State</th><th>Models</th><th>Keyword / Triage</th>
                <th>OCR / Assets</th><th>Hash Analysis</th><th>MITRE ATT&CK</th>
                <th>Semantic</th><th>Language</th><th>NLP / NER</th><th>Export</th>
              </tr>
            </thead>
            <tbody>
              ${rows.map((row, idx) => _processRow(row, idx, modules, detail)).join('')}
            </tbody>
          </table>
        </div>` : `<div class="state-empty" style="padding:28px"><div class="icon">...</div><div class="state-label">Waiting for in-scope URLs</div></div>`}
    </div>`;
}

function _processRow(row, idx, modules, detail) {
  const finding = row.finding || {};
  const outputs = finding.analysis_outputs || {};
  const artifacts = finding.artifact_counts || row.artifact_counts || {};
  const mappings = finding.mappings || [];
  const reasons = finding.reasons || [];
  return `
    <tr>
      <td class="mono" style="color:var(--color-text-3)">${idx + 1}</td>
      <td>
        <div class="mono" style="max-width:330px;word-break:break-all;font-size:11px">${escHtml(row.source_url || row.url || '-')}</div>
        <div style="font-size:10px;color:var(--color-text-3);margin-top:3px">depth ${row.depth ?? '-'}${row.discovered_from ? ` | from ${escHtml(row.discovered_from)}` : ''}</div>
      </td>
      <td>${statusBadge(row.process_state || row.status || 'unknown')}</td>
      <td>${_moduleChips(row, modules)}</td>
      <td style="font-size:11px;color:var(--color-text-2)">${_keywordCell(finding)}</td>
      <td style="font-size:11px;color:var(--color-text-2)">${_assetsCell(artifacts, outputs)}</td>
      <td style="font-size:11px;color:var(--color-text-2)">${artifacts.hashes ? `${artifacts.hashes} hash finding(s)` : _moduleEmpty(row, 'hash_analysis')}</td>
      <td style="font-size:11px;color:var(--color-text-2)">${mappings.length ? mappings.slice(0, 3).map(m => `${escHtml(m.technique_id || '-')}: ${escHtml(m.technique_name || '-')}`).join('<br>') : _moduleEmpty(row, 'attack_mapping')}</td>
      <td style="font-size:11px;color:var(--color-text-2)">${_semanticCell(reasons, row)}</td>
      <td style="font-size:11px;color:var(--color-text-2)">${_languageCell(row, detail)}</td>
      <td style="font-size:11px;color:var(--color-text-2)">${_nlpCell(outputs, row)}</td>
      <td><button class="btn btn-ghost btn-sm" data-export-run="${idx}">JSON</button></td>
    </tr>`;
}

function _processRows(detail) {
  const resultRuns = detail.result?.runs || [];
  const sourceRuns = detail.runs || [];
  const byUrl = new Map();

  resultRuns.forEach(run => {
    const key = run.source_url || run.url;
    if (!key) return;
    byUrl.set(key, { ...run, process_state: _runState(run.status), source_run: sourceRuns.find(sr => sr.source_url === key) || null });
  });

  sourceRuns.forEach(run => {
    const key = run.source_url;
    if (!key || byUrl.has(key)) return;
    byUrl.set(key, { ...run, process_state: run.status === 'running' ? 'processing' : _runState(run.status) });
  });

  _allDecisions(detail)
    .filter(item => item.status === 'queued')
    .forEach(item => {
      const key = item.url;
      if (!key || byUrl.has(key)) return;
      byUrl.set(key, {
        source_url: key,
        url: key,
        depth: item.next_depth,
        discovered_from: item.parent_url,
        process_state: 'queued',
        status: 'queued',
        link_decision: item,
      });
    });

  return [...byUrl.values()].sort((a, b) => (Number(a.depth || 0) - Number(b.depth || 0)) || String(a.source_url).localeCompare(String(b.source_url)));
}

function _allDecisions(detail) {
  const runs = detail.result?.runs || [];
  const out = [];
  runs.forEach(run => {
    (run.link_decisions || []).forEach(item => {
      out.push({ ...item, parent_url: run.source_url, parent_depth: run.depth });
    });
  });
  return out;
}

function _stageTimeline(steps) {
  if (!steps.length) {
    return `<div class="state-empty"><div class="icon">...</div><div class="state-label">No step events yet</div></div>`;
  }
  return `
    <div class="section-title" style="margin-bottom:8px">Stage Events</div>
    <div style="display:flex;flex-direction:column;gap:6px">
      ${steps.map(step => {
        const status = step.status || 'unknown';
        const color = status === 'succeeded' ? 'var(--color-green)' : status === 'failed' ? 'var(--color-red)' : status === 'skipped' ? 'var(--color-text-3)' : 'var(--color-amber)';
        const icon = status === 'succeeded' ? '✓' : status === 'failed' ? 'x' : status === 'skipped' ? '-' : '!';
        return `<details style="background:var(--color-surface);border-radius:8px;border-left:3px solid ${color};overflow:hidden">
          <summary style="display:flex;align-items:center;gap:10px;padding:9px 12px;cursor:pointer">
            <span style="font-size:13px;color:${color};font-weight:800">${icon}</span>
            <span class="mono" style="font-size:11px;min-width:90px;color:var(--color-text-2)">${escHtml(step.stage)}</span>
            ${statusBadge(status)}
            <span style="font-size:11px;color:var(--color-text-3)">${fmtDuration(step.duration_ms)}</span>
            ${step.evidence_count ? `<span style="font-size:11px;color:var(--color-cyan)">${step.evidence_count} evidence</span>` : ''}
            ${step.error_msg ? `<span style="font-size:11px;color:${status === 'failed' ? 'var(--color-red)' : 'var(--color-text-3)'};overflow:hidden;text-overflow:ellipsis">${escHtml(step.error_msg)}</span>` : ''}
          </summary>
          <div style="padding:0 12px 10px 123px">${_stepExtra(step.extra || {})}</div>
        </details>`;
      }).join('')}
    </div>`;
}

function _stepExtra(extra) {
  const compact = Object.entries(extra)
    .filter(([key]) => !['profile'].includes(key))
    .map(([key, value]) => `<div><span style="color:var(--color-text-3)">${escHtml(key)}:</span> ${escHtml(_short(value))}</div>`)
    .join('');
  return compact
    ? `<div style="font-size:11px;color:var(--color-text-2);display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:6px">${compact}</div>`
    : `<span style="font-size:11px;color:var(--color-text-3)">No stage output metadata.</span>`;
}

function _moduleChips(row, modules) {
  if (!modules.length) return '<span style="font-size:11px;color:var(--color-text-3)">No modules selected</span>';
  return `<div style="display:flex;gap:4px;flex-wrap:wrap;min-width:160px">
    ${modules.map(module => `<span class="badge ${_moduleBadgeClass(row, module)}" style="font-size:9px">${escHtml(_moduleLabel(module))}</span>`).join('')}
  </div>`;
}

function _moduleBadgeClass(row) {
  if (row.process_state === 'queued') return 'badge-paused';
  if (row.process_state === 'processing' || row.status === 'running') return 'badge-running';
  if (row.process_state === 'processed' || row.status === 'ok' || row.status === 'duplicate') return 'badge-ok';
  if (row.status === 'failed' || row.status === 'error') return 'badge-danger';
  return 'badge-info';
}

function _moduleEmpty(row, module) {
  if (row.process_state === 'queued') return 'queued';
  if (row.process_state === 'processing') return 'processing';
  if (row.status === 'duplicate') return 'duplicate skipped';
  return module ? '0 result' : '-';
}

function _keywordCell(finding) {
  const reasons = finding.reasons || [];
  const keyword = reasons.find(reason => String(reason).toLowerCase().startsWith('keyword hits:'));
  if (keyword) {
    const hits = keyword.replace(/^keyword hits:\s*/i, '').split(',').map(item => item.trim()).filter(Boolean);
    return `${hits.length} occurrence group(s)<br>${escHtml(hits.slice(0, 8).join(', '))}`;
  }
  if (finding.score !== undefined) return `score ${finding.score} / ${escHtml(finding.priority || '-')}`;
  return '-';
}

function _assetsCell(artifacts, outputs) {
  const bits = Object.entries(artifacts || {})
    .filter(([, value]) => Number(value) > 0)
    .map(([key, value]) => `${escHtml(key)} ${value}`);
  const ocr = outputs.visual_analysis?.ocr_text;
  if (ocr) bits.unshift(`OCR: ${escHtml(String(ocr).slice(0, 80))}`);
  return bits.length ? bits.slice(0, 8).join('<br>') : 'no assets';
}

function _semanticCell(reasons, row) {
  if (row.process_state === 'queued' || row.process_state === 'processing') return row.process_state;
  const semantic = (reasons || []).filter(reason => /sales intent|educational|defensive|length weighting|corroboration/i.test(String(reason)));
  return semantic.length ? semantic.map(escHtml).join('<br>') : 'no modifier';
}

function _languageCell(row, detail) {
  if (row.process_state === 'queued' || row.process_state === 'processing') return row.process_state;
  const documentId = row.document_id;
  const doc = (detail.documents || []).find(item => item.id === documentId || item.source_url === row.source_url);
  return escHtml(doc?.metadata?.detected_language || 'unknown');
}

function _nlpCell(outputs, row) {
  if (row.process_state === 'queued' || row.process_state === 'processing') return row.process_state;
  const parts = [];
  if (outputs.nlp_summary) parts.push(`summary ${outputs.nlp_summary.mode || 'unknown'} (${outputs.nlp_summary.confidence ?? '-'})`);
  if (outputs.ner_result) parts.push(`NER ${outputs.ner_result.entity_count ?? 0}`);
  if (outputs.intent_analysis) parts.push(`intent ${outputs.intent_analysis.primary_threat || 'unknown'}`);
  if (outputs.steganography) parts.push(`steg suspicious ${Boolean(outputs.steganography.is_suspicious)}`);
  if (outputs.visual_analysis) parts.push(`vision ${outputs.visual_analysis.method || 'enabled'}`);
  return parts.length ? parts.map(escHtml).join('<br>') : 'no model output';
}

function _stepsBar(steps) {
  if (!steps.length) return '<span style="color:var(--color-text-3);font-size:11px">-</span>';
  return `<div style="display:flex;gap:2px;align-items:center;flex-wrap:wrap">
    ${STAGES.map(stage => {
      const matches = steps.filter(s => s.stage === stage);
      const status = _aggregateStageStatus(matches);
      const color = !matches.length ? 'var(--color-surface-2)' :
        status === 'succeeded' ? 'var(--color-green)' :
        status === 'failed' ? 'var(--color-red)' :
        status === 'skipped' ? 'var(--color-text-3)' : 'var(--color-amber)';
      const title = matches.length
        ? `${stage}: ${matches.map(s => s.status).join(', ')}`
        : `${stage}: pending`;
      return `<div title="${escHtml(title)}" style="width:8px;height:8px;border-radius:2px;background:${color}"></div>`;
    }).join('')}
  </div>`;
}

function _aggregateStageStatus(matches) {
  if (!matches.length) return 'pending';
  if (matches.some(s => s.status === 'failed')) return 'failed';
  if (matches.some(s => s.status === 'running')) return 'running';
  if (matches.some(s => s.status === 'succeeded')) return 'succeeded';
  if (matches.every(s => s.status === 'skipped')) return 'skipped';
  return matches[matches.length - 1].status || 'unknown';
}

function _matchesJob(job, term) {
  const profile = job.profile || {};
  const result = job.result || {};
  const haystack = [
    job.id, job.source_url, job.status, job.triggered_by, job.mode,
    profile.name, profile.analysis_depth, profile.scope,
    ...(job.source_tags || []),
    ...(result.selected_modules || []),
    result.unified_summary,
  ].join(' ').toLowerCase();
  return haystack.includes(term);
}

function _runConfMini(job) {
  const profile = job.profile || job.result?.profile || {};
  return `
    <div>${escHtml(_profileName(profile) || job.mode || '-')}</div>
    <div>depth ${profile.max_depth ?? 0} | ${escHtml(_scopeLabel(profile.scope || '-'))}</div>
    <div>max ${Number(profile.max_total_urls || 1000).toLocaleString()} URLs</div>`;
}

function _runConfText(profile = {}) {
  return `${_profileName(profile) || 'default'} | depth ${profile.max_depth ?? 0} | ${_scopeLabel(profile.scope || '-')} | max ${Number(profile.max_total_urls || 1000).toLocaleString()} URLs`;
}

function _crawlConfText(profile = {}) {
  return `depth ${profile.max_depth ?? 0} | ${_scopeLabel(profile.scope || '-')} | max ${Number(profile.max_total_urls || 1000).toLocaleString()} URLs`;
}

function _crawlTotals(payload = {}) {
  const result = payload.result || {};
  const totals = result.totals || payload.totals || {};
  if (totals.child_urls_total !== undefined) return totals;
  const rolled = _rollupChildTotalsFromRuns(result.runs || []);
  return { ...totals, ...rolled };
}

function _rollupChildTotalsFromRuns(runs = []) {
  const byUrl = new Map();
  runs.forEach(run => {
    (run.link_decisions || []).forEach(item => {
      const url = String(item.url || '').trim();
      if (!url) return;
      const state = byUrl.get(url) || {
        in_scope: false,
        out_of_scope: false,
        queued: false,
        depth_blocked: false,
        limit_blocked: false,
        duplicate: false,
      };
      const inScope = item.in_scope ?? (item.status !== 'out_of_scope');
      if (inScope) state.in_scope = true;
      if (item.status === 'out_of_scope') state.out_of_scope = true;
      if (item.status === 'queued') state.queued = true;
      if (item.status === 'depth_blocked') state.depth_blocked = true;
      if (item.status === 'limit_blocked') state.limit_blocked = true;
      if (item.status === 'duplicate') state.duplicate = true;
      byUrl.set(url, state);
    });
  });
  const rows = [...byUrl.values()];
  return {
    child_urls_total: rows.length,
    child_urls_in_scope: rows.filter(item => item.in_scope).length,
    child_urls_out_of_scope: rows.filter(item => item.out_of_scope && !item.in_scope).length,
    child_urls_queued: rows.filter(item => item.queued).length,
    child_urls_depth_blocked: rows.filter(item => item.depth_blocked).length,
    child_urls_limit_blocked: rows.filter(item => item.limit_blocked).length,
    child_urls_duplicate: rows.filter(item => item.duplicate).length,
  };
}

function _filterDecisions(decisions = [], filter = 'all') {
  if (filter === 'all') return decisions;
  if (filter === 'in_scope') return decisions.filter(item => (item.in_scope ?? (item.status !== 'out_of_scope')));
  if (filter === 'out_of_scope') return decisions.filter(item => !(item.in_scope ?? (item.status !== 'out_of_scope')));
  return decisions.filter(item => item.status === filter);
}

function _filterProcessRows(rows = [], filter = 'all', rootUrl = '') {
  if (filter === 'all') return rows;
  if (filter === 'target') return rows.filter(row => (row.source_url || row.url) === rootUrl);
  if (filter === 'child') return rows.filter(row => (row.source_url || row.url) !== rootUrl);
  if (filter === 'failed') return rows.filter(row => ['failed', 'error', 'blocked_by_ethics'].includes(row.status));
  if (filter === 'duplicate') return rows.filter(row => row.status === 'duplicate');
  return rows.filter(row => (row.process_state || row.status) === filter);
}

function _groupDiscoveredUrls(decisions = []) {
  const groups = new Map();
  decisions.forEach(item => {
    const parsed = _safeParseUrl(item.url);
    const host = parsed?.hostname || item.host || '-';
    const path = parsed?.pathname || '/';
    const first = path.split('/').filter(Boolean)[0];
    const pathPattern = first ? `/${first}/*` : '/';
    const label = `${host}${pathPattern}`;
    const state = groups.get(label) || {
      label,
      sample_url: item.url,
      total: 0,
      in_scope: 0,
      out_of_scope: 0,
      queued: 0,
    };
    state.total += 1;
    if (item.in_scope ?? (item.status !== 'out_of_scope')) state.in_scope += 1;
    else state.out_of_scope += 1;
    if (item.status === 'queued') state.queued += 1;
    groups.set(label, state);
  });
  return [...groups.values()].sort((a, b) => b.total - a.total || a.label.localeCompare(b.label));
}

function _safeParseUrl(value) {
  try {
    return new URL(value);
  } catch {
    return null;
  }
}

function _jobResultMini(job) {
  const result = job.result || {};
  const totals = result.totals || {};
  if (totals.urls_processed || totals.links_extracted) {
    return `${totals.urls_processed || 0} processed, ${totals.links_extracted || 0} found, ${totals.links_queued || 0} queued, ${totals.findings_created || 0} finding(s)`;
  }
  const findingId = result.finding_id;
  return findingId ? `Finding #${findingId}` : '-';
}

function _modulesMini(profile = {}, result = {}) {
  const modules = _enabledModules(profile, result);
  if (!modules.length) return '<span style="font-size:11px;color:var(--color-text-3)">none</span>';
  return `<div style="display:flex;gap:4px;flex-wrap:wrap;max-width:250px">
    ${modules.slice(0, 8).map(item => `<span class="badge badge-info" style="font-size:9px">${escHtml(_moduleLabel(item))}</span>`).join('')}
    ${modules.length > 8 ? `<span class="badge badge-info" style="font-size:9px">+${modules.length - 8}</span>` : ''}
  </div>`;
}

function _enabledModules(profile = {}, result = {}) {
  if (Array.isArray(result.selected_modules) && result.selected_modules.length) return result.selected_modules;
  return Object.entries(profile.toggles || {}).filter(([, enabled]) => enabled).map(([key]) => key);
}

function _profileName(profile = {}) {
  return profile.name || profile.analysis_depth || '';
}

function _scopeLabel(scope) {
  if (scope === 'same_host') return 'same host';
  if (scope === 'same_domain') return 'same domain';
  if (scope === 'any') return 'any discovered URL';
  return scope || '-';
}

function _moduleLabel(module) {
  return ({
    hash_analysis: 'Hash',
    attack_mapping: 'ATT&CK',
    semantic_mods: 'Semantic',
    language_detect: 'Language',
    steganography: 'Steg',
    nlp_summary: 'Summary',
    ner: 'NER',
    react_agent: 'Intent',
    cnn_vision: 'Vision/OCR',
    url_embeddings: 'Embeddings',
  })[module] || module;
}

function _runState(status) {
  if (status === 'ok' || status === 'duplicate') return 'processed';
  if (status === 'running') return 'processing';
  if (status === 'queued') return 'queued';
  return status || 'unknown';
}

function _tags(tags) {
  if (!tags.length) return '';
  return `<div style="display:flex;gap:4px;flex-wrap:wrap;margin-top:4px">
    ${tags.slice(0, 4).map(tag => `<span class="badge badge-info" style="font-size:9px">${escHtml(tag)}</span>`).join('')}
    ${tags.length > 4 ? `<span class="badge badge-info" style="font-size:9px">+${tags.length - 4}</span>` : ''}
  </div>`;
}

function _kv(label, value) {
  return `<div><div style="font-size:10px;color:var(--color-text-3);text-transform:uppercase;letter-spacing:.06em">${label}</div><div style="font-size:12px;color:var(--color-text-1);margin-top:3px;word-break:break-word">${escHtml(value)}</div></div>`;
}

function _metric(label, value) {
  const rendered = typeof value === 'number' ? Number(value || 0).toLocaleString() : escHtml(value);
  return `<div style="border:1px solid var(--color-border);border-radius:8px;padding:9px;background:var(--color-surface-2)"><div style="font-size:20px;font-weight:800;color:var(--color-text-1)">${rendered}</div><div style="font-size:10px;color:var(--color-text-3);text-transform:uppercase">${label}</div></div>`;
}

function _filterChip(label, value, activeValue, count, attrName) {
  const active = value === activeValue;
  return `<button class="btn btn-ghost btn-sm" ${attrName}="${value}" style="font-size:10px;${active ? 'background:var(--color-surface-2);border-color:var(--color-cyan);color:var(--color-cyan);' : ''}">
    ${escHtml(label)} ${Number(count || 0).toLocaleString()}
  </button>`;
}

function _short(value) {
  if (Array.isArray(value)) return value.length > 6 ? `${value.slice(0, 6).join(', ')} +${value.length - 6}` : value.join(', ');
  if (value && typeof value === 'object') return JSON.stringify(value).slice(0, 300);
  return String(value ?? '');
}

function _downloadJson(filename, value) {
  const blob = new Blob([JSON.stringify(value, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  link.remove();
  URL.revokeObjectURL(url);
}
