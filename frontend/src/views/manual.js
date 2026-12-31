import { api } from '../lib/api.js';
import { escHtml, statusBadge, toast } from '../lib/ui.js';

const PROFILE_PRESETS = {
  'speed-watch': {
    label: 'Speed-Watch',
    note: 'Fast IOC, hash, keyword, and ATT&CK pass. No heavy AI.',
    toggles: {
      steganography: false,
      hash_analysis: true,
      attack_mapping: true,
      semantic_mods: true,
      language_detect: true,
      nlp_summary: false,
      ner: false,
      react_agent: false,
      cnn_vision: false,
      url_embeddings: false,
    },
  },
  'deep-dive': {
    label: 'Deep-Dive',
    note: 'Full NLP, NER, semantic, ReAct, and ATT&CK enrichment.',
    toggles: {
      steganography: true,
      hash_analysis: true,
      attack_mapping: true,
      semantic_mods: true,
      language_detect: true,
      nlp_summary: true,
      ner: true,
      react_agent: true,
      cnn_vision: false,
      url_embeddings: false,
    },
  },
  'media-aware': {
    label: 'Media-Aware',
    note: 'Image/OCR/stego-first profile for screenshot-heavy targets.',
    toggles: {
      steganography: true,
      hash_analysis: true,
      attack_mapping: true,
      semantic_mods: true,
      language_detect: true,
      nlp_summary: false,
      ner: false,
      react_agent: false,
      cnn_vision: true,
      url_embeddings: false,
    },
  },
  custom: {
    label: 'Custom',
    note: 'Choose exact modules for this run only.',
    toggles: {},
  },
};

const TOGGLES = [
  ['hash_analysis', 'Hash Analysis'],
  ['attack_mapping', 'MITRE ATT&CK Mapping'],
  ['semantic_mods', 'Semantic Modifiers'],
  ['language_detect', 'Language Detection'],
  ['steganography', 'Steganography'],
  ['nlp_summary', 'BART Summary'],
  ['ner', 'BERT NER'],
  ['react_agent', 'ReAct Intent'],
  ['cnn_vision', 'Vision/OCR'],
  ['url_embeddings', 'URL Embeddings'],
];

export async function ManualView(outlet) {
  outlet.innerHTML = `
    <div class="page-header">
      <div><div class="page-title">Manual Collection</div><div class="page-subtitle">Collect a URL with per-run depth, scope, and module gates</div></div>
    </div>
    <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(min(420px,100%),1fr));gap:20px">
      <div class="card">
        <div class="section-title">Collection Parameters</div>
        <div style="display:flex;flex-direction:column;gap:14px;margin-top:12px">
          <div>
            <label style="font-size:12px;color:var(--color-text-2);display:block;margin-bottom:4px">URL *</label>
            <input class="input" id="m-url" placeholder="https://... or http://xxx.onion/...">
            <div style="font-size:11px;color:var(--color-text-3);margin-top:4px">
              Public <code>http://</code> or <code>https://</code> targets only. Local/private targets are blocked. Onion targets must use <code>dark_web</code>.
            </div>
          </div>

          <div style="display:grid;grid-template-columns:1fr 1fr;gap:12px">
            <div>
              <label style="font-size:12px;color:var(--color-text-2);display:block;margin-bottom:4px">Platform Type</label>
              <select class="select" id="m-type">
                <option>surface_web</option><option>dark_web</option><option>paste</option><option>forum</option>
              </select>
            </div>
            <div>
              <label style="font-size:12px;color:var(--color-text-2);display:block;margin-bottom:4px">Capture Method</label>
              <select class="select" id="m-method">
                <option>static_http</option><option>dynamic_browser</option><option>manual_seed</option>
              </select>
            </div>
          </div>

          <div style="display:grid;grid-template-columns:repeat(4,1fr);gap:12px">
            <div>
              <label style="font-size:12px;color:var(--color-text-2);display:block;margin-bottom:4px">Analysis Profile</label>
              <select class="select" id="m-profile">
                ${Object.entries(PROFILE_PRESETS).map(([key, preset]) => `<option value="${key}">${preset.label}</option>`).join('')}
              </select>
            </div>
            <div>
              <label style="font-size:12px;color:var(--color-text-2);display:block;margin-bottom:4px">Manual Depth</label>
              <select class="select" id="m-depth">
                <option value="0">0 - Current URL only</option>
                <option value="1">1 - Queue discovered URLs</option>
                <option value="2">2 - Deep frontier queue</option>
                <option value="3">3 - Maximum guarded queue</option>
                <option value="4">4 - Extended crawl</option>
                <option value="5">5 - Full guarded depth</option>
              </select>
            </div>
            <div>
              <label style="font-size:12px;color:var(--color-text-2);display:block;margin-bottom:4px">Scope</label>
              <select class="select" id="m-scope">
                <option value="same_host">Same host</option>
                <option value="same_domain">Same domain</option>
                <option value="any">Any discovered URL</option>
              </select>
            </div>
            <div>
              <label style="font-size:12px;color:var(--color-text-2);display:block;margin-bottom:4px">Max URLs</label>
              <select class="select" id="m-max-urls">
                <option value="1000">1000 - Demo safety cap</option>
                <option value="500">500</option>
                <option value="250">250</option>
                <option value="100">100</option>
                <option value="50">50</option>
              </select>
            </div>
          </div>

          <div id="m-profile-card" style="padding:12px;border:1px solid var(--color-border);border-radius:10px;background:var(--color-surface)">
            <div id="m-profile-note" style="font-size:12px;color:var(--color-text-2)"></div>
            <div id="m-profile-toggles" style="display:flex;flex-wrap:wrap;gap:6px;margin-top:10px"></div>
          </div>

          <div id="m-custom" style="display:none;border:1px solid var(--color-border);border-radius:10px;padding:12px;background:var(--color-surface)">
            <div style="font-size:12px;font-weight:700;color:var(--color-text-2);margin-bottom:10px">Custom Module Toggles</div>
            <div style="display:grid;grid-template-columns:1fr 1fr;gap:8px">
              ${TOGGLES.map(([key, label]) => `
                <label style="display:flex;gap:8px;align-items:center;font-size:12px;color:var(--color-text-2)">
                  <input type="checkbox" class="m-toggle" data-key="${key}"> ${label}
                </label>`).join('')}
            </div>
          </div>

          <div>
            <label style="font-size:12px;color:var(--color-text-2);display:block;margin-bottom:4px">Tags</label>
            <input class="input" id="m-tags" placeholder="investigation, ransomware, ...">
          </div>
          <div style="display:flex;gap:16px">
            <label style="display:flex;gap:6px;align-items:center;font-size:12px;cursor:pointer">
              <input type="checkbox" id="m-persist" checked> Store as managed source
            </label>
          </div>
          <button class="btn btn-primary" id="m-submit" style="margin-top:4px">Collect Now</button>
        </div>
      </div>

      <div style="display:flex;flex-direction:column;gap:16px">
        <div class="card">
          <div class="section-title">Run Profile Preview</div>
          <pre id="m-preview" style="margin-top:12px;white-space:pre-wrap;word-break:break-word;background:var(--color-surface);border:1px solid var(--color-border);border-radius:8px;padding:12px;font-size:11px;color:var(--color-text-2);max-height:280px;overflow:auto"></pre>
        </div>
        <div class="card">
          <div class="section-title">Result</div>
          <div id="m-result" style="margin-top:12px">
            <div class="state-empty"><div class="icon">...</div><div class="state-label">Awaiting collection</div></div>
          </div>
        </div>
      </div>
    </div>`;

  let _jobId = null;
  let _poller = null;

  const updateProfile = () => {
    const profile = _buildProfile();
    const preset = PROFILE_PRESETS[profile.name] || PROFILE_PRESETS['speed-watch'];
    document.getElementById('m-profile-note').textContent = preset.note;
    document.getElementById('m-custom').style.display = profile.name === 'custom' ? '' : 'none';
    document.getElementById('m-profile-toggles').innerHTML = TOGGLES
      .filter(([key]) => profile.toggles[key])
      .map(([, label]) => `<span class="badge badge-ok" style="font-size:10px">${escHtml(label)}</span>`)
      .join('') || '<span style="font-size:11px;color:var(--color-text-3)">No modules selected.</span>';
    document.getElementById('m-preview').textContent = JSON.stringify(profile, null, 2);
  };

  document.getElementById('m-profile')?.addEventListener('change', () => {
    _syncCustomToggles();
    updateProfile();
  });
  document.getElementById('m-depth')?.addEventListener('change', updateProfile);
  document.getElementById('m-scope')?.addEventListener('change', updateProfile);
  document.getElementById('m-max-urls')?.addEventListener('change', updateProfile);
  document.querySelectorAll('.m-toggle').forEach(cb => cb.addEventListener('change', updateProfile));
  _syncCustomToggles();
  updateProfile();

  document.getElementById('m-submit')?.addEventListener('click', async () => {
    const url = document.getElementById('m-url').value.trim();
    if (!url) { toast('URL required', 'warning'); return; }
    const validation = _validateManualInput(url, document.getElementById('m-type').value);
    if (validation) { toast(validation, 'warning'); return; }

    const btn = document.getElementById('m-submit');
    btn.disabled = true; btn.textContent = 'Collecting...';

    const result = document.getElementById('m-result');
    result.innerHTML = `<div class="state-loading"><div class="spinner"></div><div class="state-label">Collection in progress...</div></div>`;

    try {
      const profile = _buildProfile();
      const res = await api.collect.manual({
        url,
        platform_type: document.getElementById('m-type').value,
        capture_method: document.getElementById('m-method').value,
        tags: document.getElementById('m-tags').value.split(',').map(t => t.trim()).filter(Boolean),
        persist: document.getElementById('m-persist').checked,
        depth: profile.max_depth,
        profile,
      });

      _jobId = res.job_id;
      result.innerHTML = `
        <div style="display:flex;flex-direction:column;gap:10px">
          <div style="display:flex;gap:8px;align-items:center">
            <span class="badge badge-running">running</span>
            <span style="font-size:12px">Job #${_jobId}</span>
          </div>
          <div style="font-size:12px;color:var(--color-text-3)">
            ${res.temporary ? 'Temporary manual run | no source record persisted' : `Source ID: ${res.source_id}`}
          </div>
          <div style="font-size:12px;color:var(--color-text-3)">Profile: ${escHtml(res.profile?.name || profile.name)} | depth ${res.profile?.max_depth ?? profile.max_depth}</div>
          <div id="m-job-status" style="font-size:12px;color:var(--color-text-2)">Polling for result...</div>
          <div id="m-job-steps" style="display:flex;gap:4px;margin-top:4px;flex-wrap:wrap"></div>
          <div style="display:flex;gap:8px;flex-wrap:wrap">
            <button class="btn btn-ghost btn-sm" onclick="location.hash='#jobs?id=${_jobId}'">View Crawl Job</button>
            <button class="btn btn-ghost btn-sm" onclick="location.hash='#job-process?id=${_jobId}'">View Job Process</button>
          </div>
        </div>`;

      _poller = setInterval(async () => {
        try {
          const job = await api.jobs.get(_jobId);
          _updateJobStatus(job);
          if (['succeeded', 'failed', 'canceled'].includes(job.status)) {
            clearInterval(_poller);
            btn.disabled = false; btn.textContent = 'Collect Now';
          }
        } catch {}
      }, 2000);
    } catch(e) {
      result.innerHTML = `<div class="state-error"><div class="icon">!</div><div class="state-label">Failed</div><div class="state-sub">${escHtml(e.message)}</div></div>`;
      btn.disabled = false; btn.textContent = 'Collect Now';
    }
  });

  function _buildProfile() {
    const name = document.getElementById('m-profile')?.value || 'speed-watch';
    const preset = PROFILE_PRESETS[name] || PROFILE_PRESETS['speed-watch'];
    const toggles = name === 'custom'
      ? Object.fromEntries([...document.querySelectorAll('.m-toggle')].map(cb => [cb.dataset.key, cb.checked]))
      : { ...preset.toggles };
    return {
      name,
      analysis_depth: name,
      max_depth: Number(document.getElementById('m-depth')?.value || 0),
      timeout_ms: 60000,
      scope: document.getElementById('m-scope')?.value || 'same_host',
      max_total_urls: Number(document.getElementById('m-max-urls')?.value || 1000),
      toggles,
    };
  }

  function _syncCustomToggles() {
    const name = document.getElementById('m-profile')?.value || 'speed-watch';
    const toggles = PROFILE_PRESETS[name]?.toggles || PROFILE_PRESETS['speed-watch'].toggles;
    document.querySelectorAll('.m-toggle').forEach(cb => {
      cb.checked = Boolean(toggles[cb.dataset.key]);
    });
  }

  function _updateJobStatus(job) {
    const statusEl = document.getElementById('m-job-status');
    const stepsEl = document.getElementById('m-job-steps');
    if (!statusEl) return;

    const result = job.result || {};
    const findingId = result.finding_id || job.finding_id;
    const totals = result.totals || {};
    statusEl.innerHTML = `
      <div style="display:flex;flex-direction:column;gap:8px">
        <div>Status: ${statusBadge(job.status)} ${findingId ? `Finding #${findingId} created` : ''}</div>
        ${result.unified_summary ? `<div style="font-size:12px;color:var(--color-text-2);line-height:1.5">${escHtml(result.unified_summary)}</div>` : ''}
        ${totals.urls_processed ? `<div style="display:flex;gap:6px;flex-wrap:wrap">
          <span class="badge badge-info" style="font-size:10px">${totals.urls_processed} URL(s)</span>
          <span class="badge badge-ok" style="font-size:10px">${totals.findings_created || 0} finding(s)</span>
          <span class="badge badge-info" style="font-size:10px">${totals.links_extracted || 0} extracted link(s)</span>
          <span class="badge badge-info" style="font-size:10px">${totals.links_queued || 0} queued link(s)</span>
          <span class="badge badge-info" style="font-size:10px">${totals.frontier_urls_discovered || 0} frontier URL(s)</span>
          ${totals.links_out_of_scope ? `<span class="badge badge-paused" style="font-size:10px">${totals.links_out_of_scope} out of scope</span>` : ''}
          ${totals.links_depth_blocked ? `<span class="badge badge-paused" style="font-size:10px">${totals.links_depth_blocked} depth blocked</span>` : ''}
          ${totals.links_limit_blocked ? `<span class="badge badge-paused" style="font-size:10px">${totals.links_limit_blocked} over limit</span>` : ''}
          ${totals.links_duplicate ? `<span class="badge badge-paused" style="font-size:10px">${totals.links_duplicate} duplicate link(s)</span>` : ''}
          ${totals.duplicate_urls ? `<span class="badge badge-paused" style="font-size:10px">${totals.duplicate_urls} duplicate</span>` : ''}
        </div>` : ''}
        <div style="display:flex;gap:8px;flex-wrap:wrap">
          <button class="btn btn-ghost btn-sm" onclick="location.hash='#jobs?id=${job.id}'">Open Crawl Job</button>
          <button class="btn btn-ghost btn-sm" onclick="location.hash='#job-process?id=${job.id}'">Open Job Process</button>
          <button class="btn btn-ghost btn-sm" onclick="location.hash='#logs'">Open Live Logs</button>
          ${findingId ? `<button class="btn btn-primary btn-sm" onclick="location.hash='#finding?id=${findingId}'">Open Finding</button>` : ''}
        </div>
      </div>`;

    const stages = ['init', 'fetch', 'safety', 'dedup', 'parse', 'analysis', 'url_intel', 'frontier', 'export'];
    const steps = job.steps || [];
    if (stepsEl) {
      stepsEl.innerHTML = stages.map(stage => {
        const s = steps.find(item => item.stage === stage);
        const color = !s ? 'var(--color-surface-2)' :
          s.status === 'succeeded' ? 'var(--color-green)' :
          s.status === 'failed' ? 'var(--color-red)' : 'var(--color-amber)';
        const title = `${stage}: ${s?.status || 'pending'}${s?.error_msg ? ` - ${s.error_msg}` : ''}`;
        return `<div title="${escHtml(title)}" style="display:flex;flex-direction:column;align-items:center;gap:2px">
          <div style="width:10px;height:10px;border-radius:2px;background:${color}"></div>
          <span style="font-size:8px;color:var(--color-text-3)">${stage.substring(0,4)}</span>
        </div>`;
      }).join('');
    }
  }

  function _validateManualInput(url, platformType) {
    try {
      const parsed = new URL(url);
      if (!['http:', 'https:'].includes(parsed.protocol)) {
        return 'Only http:// and https:// URLs are allowed';
      }
      if (parsed.hostname?.endsWith('.onion') && platformType !== 'dark_web') {
        return 'Onion URLs must use platform type dark_web';
      }
      return '';
    } catch {
      return 'Enter a valid absolute URL';
    }
  }

  window.addEventListener('hashchange', () => { if (_poller) clearInterval(_poller); }, { once: true });
}
