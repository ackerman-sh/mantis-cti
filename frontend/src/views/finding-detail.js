import { api } from '../lib/api.js';
import { relativeTime, fmtDateTime, priorityBadge, statusBadge, tlpBadge, escHtml, openModal, toast, copyToClipboard } from '../lib/ui.js';

export async function FindingDetailView(outlet) {
  // Get finding ID from hash query string
  const hash = window.location.hash; // e.g. #finding?id=42
  const id = new URLSearchParams(hash.split('?')[1] || '').get('id');

  if (!id) {
    outlet.innerHTML = `<div class="state-error"><div class="icon">⚠</div><div class="state-label">No finding ID specified</div>
      <button class="btn btn-ghost btn-sm" onclick="location.hash='#findings'">← Back to Findings</button></div>`;
    return;
  }

  outlet.innerHTML = `
    <div style="display:flex;align-items:center;gap:12px;margin-bottom:20px">
      <button class="btn btn-ghost btn-sm" onclick="location.hash='#findings'">← Findings</button>
      <div class="page-title">Finding #${escHtml(id)}</div>
      <div id="finding-tlp" style="margin-left:auto"></div>
    </div>

    <div id="finding-header" style="margin-bottom:20px"></div>

    <div class="tabs" id="detail-tabs">
      <button class="tab active" data-tab="overview">Overview</button>
      <button class="tab" data-tab="evidence">Evidence</button>
      <button class="tab" data-tab="artifacts">Artifacts</button>
      <button class="tab" data-tab="attack">ATT&CK</button>
      <button class="tab" data-tab="raw">Raw Document</button>
      <button class="tab" data-tab="analyst">Analyst Actions</button>
    </div>

    <div id="tab-content">
      <div class="state-loading"><div class="spinner"></div><div class="state-label">Loading finding…</div></div>
    </div>`;

  let _finding = null;

  // Load finding detail
  try {
    _finding = await api.findings.get(id);
  } catch(e) {
    document.getElementById('tab-content').innerHTML =
      `<div class="state-error"><div class="icon">⚠</div><div class="state-label">Finding not found</div><div class="state-sub">${escHtml(e.message)}</div></div>`;
    return;
  }

  // Render header
  document.getElementById('finding-header').innerHTML = `
    <div class="card">
      <div style="display:flex;gap:16px;align-items:flex-start;flex-wrap:wrap">
        <div style="flex:1;min-width:0">
          <div style="font-size:18px;font-weight:700;color:var(--color-text);margin-bottom:8px">
            ${escHtml(_finding.summary || 'Untitled Finding')}
          </div>
          <div style="display:flex;gap:8px;flex-wrap:wrap;margin-bottom:8px">
            ${priorityBadge(_finding.priority)}
            ${statusBadge(_finding.status || 'new')}
            ${tlpBadge(_finding.tlp)}
            ${_finding.acknowledged ? '<span class="badge badge-ok">acknowledged</span>' : ''}
            ${_finding.suppressed ? '<span class="badge badge-none">suppressed</span>' : ''}
          </div>
          <div style="font-size:12px;color:var(--color-text-3)">
            Score: <span class="mono" style="color:var(--color-cyan)">${_finding.score || 0}</span>
            &nbsp;·&nbsp; Source: <span class="mono">${escHtml(_finding.source_url || '—')}</span>
            &nbsp;·&nbsp; Mode: ${escHtml(_finding.analysis_mode || '—')}
            &nbsp;·&nbsp; Created: ${fmtDateTime(_finding.created_at)}
          </div>
        </div>
        <div style="display:flex;gap:8px;flex-wrap:wrap">
          <button class="btn btn-ghost btn-sm" id="btn-ack">✓ Acknowledge</button>
          <button class="btn btn-ghost btn-sm" id="btn-suppress">⊘ Suppress</button>
          <button class="btn btn-ghost btn-sm" id="btn-case">📂 Open Case</button>
          <button class="btn btn-primary btn-sm" id="btn-stix">↗ STIX</button>
        </div>
      </div>
    </div>`;
  document.getElementById('finding-tlp').innerHTML = tlpBadge(_finding.tlp);

  // Tab switching
  const tabContent = document.getElementById('tab-content');
  document.getElementById('detail-tabs').addEventListener('click', e => {
    const btn = e.target.closest('.tab');
    if (!btn) return;
    document.querySelectorAll('#detail-tabs .tab').forEach(t => t.classList.remove('active'));
    btn.classList.add('active');
    _renderTab(btn.dataset.tab);
  });

  // Quick actions
  document.getElementById('btn-ack')?.addEventListener('click', async () => {
    try {
      await api.findings.acknowledge(id);
      toast('Finding acknowledged', 'success');
      _finding.acknowledged = true;
      document.getElementById('btn-ack').textContent = '✓ Acknowledged';
      document.getElementById('btn-ack').disabled = true;
    } catch(e) { toast(e.message, 'error'); }
  });

  document.getElementById('btn-suppress')?.addEventListener('click', async () => {
    try {
      await api.findings.suppress(id, { suppressed: true, reason: 'Marked from UI' });
      toast('Finding suppressed', 'info');
    } catch(e) { toast(e.message, 'error'); }
  });

  document.getElementById('btn-case')?.addEventListener('click', () => _openCaseModal());
  document.getElementById('btn-stix')?.addEventListener('click', async () => {
    try {
      const bundle = await api.exportStix(id);
      const blob = new Blob([JSON.stringify(bundle, null, 2)], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a'); a.href = url; a.download = `stix-${id}.json`; a.click();
      URL.revokeObjectURL(url);
    } catch(e) { toast(e.message, 'error'); }
  });

  _renderTab('overview');

  function _renderTab(tab) {
    switch(tab) {
      case 'overview':   tabContent.innerHTML = _renderOverview(); break;
      case 'evidence':   tabContent.innerHTML = _renderEvidence(); break;
      case 'artifacts':  tabContent.innerHTML = _renderArtifacts(); break;
      case 'attack':     tabContent.innerHTML = _renderAttack(); break;
      case 'raw':        tabContent.innerHTML = _renderRaw(); break;
      case 'analyst':    _renderAnalyst(); break;
    }
  }

  function _renderOverview() {
    const f = _finding;
    return `
      <div style="display:grid;grid-template-columns:1fr 1fr;gap:16px">
        <div class="card">
          <div class="card-title" style="margin-bottom:12px">Provenance</div>
          <div class="kv-grid">
            ${_kv('Source URL', `<span class="mono">${escHtml(f.source_url)}</span>`)}
            ${_kv('Document ID', f.provenance?.document_id || f.document_id || '—')}
            ${_kv('Run ID', f.provenance?.run_id || f.provenance_run_id || '—')}
            ${_kv('Transport', f.document?.request_analysis?.transport || f.transport_mode || '—')}
            ${_kv('Analysis Mode', f.provenance?.analysis_mode || f.analysis_mode || 'heuristic')}
            ${_kv('Created', fmtDateTime(f.created_at))}
          </div>
        </div>
        <div class="card">
          <div class="card-title" style="margin-bottom:12px">Triage Assessment</div>
          <div class="kv-grid">
            ${_kv('Priority', priorityBadge(f.priority))}
            ${_kv('Score', `<span class="mono" style="color:var(--color-cyan)">${f.score || 0} / 10</span>`)}
            ${_kv('Status', statusBadge(f.status || 'new'))}
            ${_kv('Signals', (f.signals || []).join(', ') || '—')}
            ${_kv('ATT&CK Mappings', (f.mappings || []).length)}
            ${_kv('Observables', (f.observables || []).length)}
            ${_kv('Assigned to', f.assigned_to || 'unassigned')}
            ${_kv('TLP', tlpBadge(f.tlp))}
          </div>
        </div>
      </div>
      <div style="display:grid;grid-template-columns:1fr 1fr;gap:16px;margin-top:16px">
        <div class="card">
          <div class="card-title" style="margin-bottom:8px">Reasons</div>
          ${(f.reasons || []).length
            ? `<ul style="margin:0;padding-left:18px;font-size:12px;color:var(--color-text-2);line-height:1.6">${(f.reasons || []).map(reason => `<li>${escHtml(reason)}</li>`).join('')}</ul>`
            : `<div style="font-size:12px;color:var(--color-text-3)">No scoring reasons recorded.</div>`}
        </div>
        <div class="card">
          <div class="card-title" style="margin-bottom:8px">Document Context</div>
          ${f.document
            ? `<div class="kv-grid">
                ${_kv('Title', escHtml(f.document.title || '—'))}
                ${_kv('Final URL', `<span class="mono">${escHtml(f.document.final_url || '—')}</span>`)}
                ${_kv('Content Type', escHtml(f.document.content_type || '—'))}
                ${_kv('Observed', fmtDateTime(f.document.observed_at))}
              </div>`
            : `<div style="font-size:12px;color:var(--color-text-3)">No document metadata available.</div>`}
        </div>
      </div>
      ${f.summary ? `<div class="card" style="margin-top:16px"><div class="card-title" style="margin-bottom:8px">Summary</div><p style="font-size:13px;line-height:1.7;color:var(--color-text-2)">${escHtml(f.summary)}</p></div>` : ''}
      ${(f.comments||[]).length ? `
        <div class="card" style="margin-top:16px">
          <div class="card-title" style="margin-bottom:12px">Comments (${f.comments.length})</div>
          ${f.comments.map(c => `
            <div style="padding:10px 0;border-bottom:1px solid var(--color-border)">
              <div style="display:flex;gap:8px;align-items:center;margin-bottom:4px">
                <span style="font-size:12px;font-weight:600">${escHtml(c.author)}</span>
                <span style="font-size:11px;color:var(--color-text-3)">${relativeTime(c.created_at)}</span>
              </div>
              <div style="font-size:13px;color:var(--color-text-2)">${escHtml(c.body)}</div>
            </div>`).join('')}
        </div>` : ''}`;
  }

  function _renderEvidence() {
    const f = _finding;
    const evs = f.evidence || [];
    if (!evs.length) return `<div class="state-empty"><div class="icon">🔬</div><div class="state-label">No evidence available</div></div>`;
    return `
      <div class="card">
        <div class="card-title" style="margin-bottom:12px">Evidence Spans</div>
        <table class="data-table">
          <thead><tr><th>Type</th><th>Normalized Span</th><th>Confidence</th><th>Raw Context</th><th>Source</th></tr></thead>
          <tbody>
            ${evs.map(e => `
              <tr>
                <td>${statusBadge(e.type)}</td>
                <td class="mono" style="font-size:11px">${escHtml(e.span || '—')}</td>
                <td>${_confidenceBar(e.confidence)}</td>
                <td style="font-size:11px;color:var(--color-text-3);max-width:280px;overflow:hidden;text-overflow:ellipsis">${escHtml(e.raw_text || e.context || '')}</td>
                <td style="font-size:11px;color:var(--color-text-3)">${escHtml(e.source_ref || '—')}</td>
              </tr>`).join('')}
          </tbody>
        </table>
      </div>`;
  }

  function _renderArtifacts() {
    const a = _finding.artifacts || {};
    const sections = [
      { label: 'URLs', icon: '🔗', items: a.urls || [] },
      { label: 'Onion Links', icon: '🧅', items: a.onion_links || [] },
      { label: 'Domains', icon: '🌐', items: a.domains || [] },
      { label: 'IP Addresses', icon: '📡', items: a.ip_addresses || [] },
      { label: 'Crypto Wallets', icon: '₿', items: a.crypto_addresses || [] },
      { label: 'Emails', icon: '✉', items: a.emails || [] },
      { label: 'CVEs', icon: '⚠', items: a.cves || [] },
      { label: 'Hashes', icon: '#', items: a.hashes || [] },
    ];
    const observables = _finding.observables || [];
    if (!sections.some(s => s.items.length) && !observables.length) {
      return `<div class="state-empty"><div class="icon">🧾</div><div class="state-label">No observables extracted</div></div>`;
    }
    return `
      ${observables.length ? `
        <div class="card" style="margin-bottom:16px">
          <div class="card-title" style="margin-bottom:10px">Observable Index (${observables.length})</div>
          <div style="display:flex;flex-wrap:wrap;gap:6px">
            ${observables.slice(0, 50).map(item => `<span class="badge badge-info" style="font-size:10px">${escHtml(item.type)}: ${escHtml(String(item.value).slice(0, 48))}</span>`).join('')}
          </div>
        </div>` : ''}
      <div style="display:grid;grid-template-columns:repeat(auto-fill,minmax(320px,1fr));gap:16px">
        ${sections.map(s => s.items.length ? `
          <div class="card">
            <div class="card-title" style="margin-bottom:10px">${s.icon} ${s.label} <span style="color:var(--color-text-3);font-weight:400">(${s.items.length})</span></div>
            <div style="display:flex;flex-direction:column;gap:4px;max-height:200px;overflow-y:auto">
              ${s.items.slice(0,50).map(item => `
                <div style="display:flex;align-items:center;gap:6px">
                  <span class="mono" style="font-size:11px;flex:1;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="${escHtml(item)}">${escHtml(item)}</span>
                  <button class="btn btn-ghost btn-sm" style="padding:2px 6px;font-size:10px" onclick="navigator.clipboard.writeText('${escHtml(item)}')">copy</button>
                </div>`).join('')}
            </div>
          </div>` : '').join('')}
      </div>`;
  }

  function _renderAttack() {
    const mappings = _finding.mappings || [];
    if (!mappings.length) return `<div class="state-empty"><div class="icon">🎯</div><div class="state-label">No mappings available</div></div>`;
    return `
      <div class="card">
        <div class="card-title" style="margin-bottom:12px">ATT&CK Mappings (${mappings.length})</div>
        <table class="data-table">
          <thead><tr><th>Technique</th><th>Tactic</th><th>Sub-technique</th><th>Confidence</th><th>Method</th><th>Version</th></tr></thead>
          <tbody>
            ${mappings.map(m => `
              <tr>
                <td>
                  <span class="mono" style="color:var(--color-accent-2)">${escHtml(m.technique_id || '—')}</span>
                  <div style="font-size:11px;color:var(--color-text-3)">${escHtml(m.technique_name || '')}</div>
                </td>
                <td><span class="badge badge-info">${escHtml(m.tactic || '—')}</span></td>
                <td class="mono" style="font-size:11px">${escHtml(m.sub_technique_id || '—')}</td>
                <td>${_confidenceBar(m.confidence)}</td>
                <td style="font-size:11px;color:var(--color-text-3)">${escHtml(m.mapping_method || '—')}</td>
                <td style="font-size:11px;color:var(--color-text-3)">${escHtml(m.att_ck_version || '—')}</td>
              </tr>`).join('')}
          </tbody>
        </table>
      </div>`;
  }

  function _renderRaw() {
    const f = _finding;
    const rawText = f.raw_text || f.document?.body_excerpt || '';
    const normalizedText = f.normalized_text || '';
    return `
      <div style="display:grid;grid-template-columns:1fr 1fr;gap:16px">
        <div class="card">
          <div class="card-title" style="margin-bottom:8px">Raw Evidence / Document</div>
          <pre>${escHtml((rawText || 'No raw text available').substring(0, 8000))}</pre>
        </div>
        <div class="card">
          <div class="card-title" style="margin-bottom:8px">Normalized Text</div>
          <pre>${escHtml((normalizedText || 'No normalized text available').substring(0, 8000))}</pre>
        </div>
      </div>`;
  }

  function _renderAnalyst() {
    tabContent.innerHTML = `
      <div style="display:grid;grid-template-columns:1fr 1fr;gap:16px">
        <div class="card">
          <div class="card-title" style="margin-bottom:12px">Add Comment</div>
          <textarea class="input" id="comment-body" rows="4" placeholder="Enter your analysis notes…" style="resize:vertical"></textarea>
          <div style="margin-top:8px;display:flex;gap:8px;align-items:center">
            <input class="input" id="comment-author" placeholder="Your name" style="flex:1">
            <button class="btn btn-primary" id="submit-comment">Add Comment</button>
          </div>
        </div>
        <div class="card">
          <div class="card-title" style="margin-bottom:12px">Assign Finding</div>
          <input class="input" id="assign-to" placeholder="Analyst username" style="margin-bottom:8px">
          <button class="btn btn-ghost" id="submit-assign">Assign</button>
          <div style="margin-top:16px">
            <div class="card-title" style="margin-bottom:8px">Suppress / Unsuppress</div>
            <button class="btn btn-danger btn-sm" id="suppress-toggle">
              ${_finding.suppressed ? 'Unsuppress' : 'Suppress'} Finding
            </button>
          </div>
        </div>
      </div>`;

    document.getElementById('submit-comment')?.addEventListener('click', async () => {
      const body = document.getElementById('comment-body').value.trim();
      const author = document.getElementById('comment-author').value.trim() || 'analyst';
      if (!body) { toast('Comment body required', 'warning'); return; }
      try {
        await api.findings.comment(id, { body, author });
        toast('Comment added', 'success');
        document.getElementById('comment-body').value = '';
      } catch(e) { toast(e.message, 'error'); }
    });

    document.getElementById('submit-assign')?.addEventListener('click', async () => {
      const assignee = document.getElementById('assign-to').value.trim();
      if (!assignee) { toast('Assignee required', 'warning'); return; }
      try {
        await api.findings.assign(id, assignee);
        toast(`Assigned to ${assignee}`, 'success');
      } catch(e) { toast(e.message, 'error'); }
    });

    document.getElementById('suppress-toggle')?.addEventListener('click', async () => {
      try {
        const suppressed = !_finding.suppressed;
        await api.findings.suppress(id, { suppressed, reason: 'Analyst action from UI' });
        _finding.suppressed = suppressed;
        toast(suppressed ? 'Finding suppressed' : 'Finding unsuppressed', 'info');
        document.getElementById('suppress-toggle').textContent = suppressed ? 'Unsuppress Finding' : 'Suppress Finding';
      } catch(e) { toast(e.message, 'error'); }
    });
  }

  function _openCaseModal() {
    const { close, backdrop } = openModal({
      title: `📂 Open Case from Finding #${id}`,
      body: `
        <div style="display:flex;flex-direction:column;gap:12px">
          <label style="font-size:12px;color:var(--color-text-2)">Case Title *</label>
          <input class="input" id="case-title" placeholder="Title" value="Finding #${id}: ${escHtml((_finding.summary||'').substring(0,60))}">
          <label style="font-size:12px;color:var(--color-text-2)">Severity</label>
          <select class="select" id="case-sev"><option>critical</option><option selected>high</option><option>medium</option><option>low</option></select>
          <label style="font-size:12px;color:var(--color-text-2)">Description</label>
          <textarea class="input" id="case-desc" rows="3" placeholder="Case context…"></textarea>
        </div>`,
      footer: `<button class="btn btn-ghost btn-sm" id="modal-cancel">Cancel</button>
               <button class="btn btn-primary" id="modal-submit">Create Case</button>`,
    });

    backdrop.querySelector('#modal-cancel')?.addEventListener('click', close);
    backdrop.querySelector('#modal-submit')?.addEventListener('click', async () => {
      const title = backdrop.querySelector('#case-title').value.trim();
      if (!title) { toast('Title required', 'warning'); return; }
      try {
        await api.findings.openCase(id, {
          title,
          severity: backdrop.querySelector('#case-sev').value,
          description: backdrop.querySelector('#case-desc').value,
        });
        toast('Case opened', 'success');
        close();
      } catch(e) { toast(e.message, 'error'); }
    });
  }
}

function _kv(label, value) {
  return `<div style="display:flex;align-items:baseline;gap:8px;padding:6px 0;border-bottom:1px solid var(--color-border)">
    <span style="font-size:11px;color:var(--color-text-3);min-width:120px;flex-shrink:0">${label}</span>
    <span style="font-size:13px;overflow:hidden;text-overflow:ellipsis">${value}</span>
  </div>`;
}

function _confidenceBar(conf) {
  const pct = Math.round((conf || 0) * 100);
  const color = pct >= 70 ? 'var(--color-green)' : pct >= 40 ? 'var(--color-amber)' : 'var(--color-red)';
  return `<div style="display:flex;align-items:center;gap:6px">
    <div class="progress" style="width:60px"><div class="progress-bar" style="width:${pct}%;background:${color}"></div></div>
    <span style="font-size:10px;color:var(--color-text-3)">${pct}%</span>
  </div>`;
}
