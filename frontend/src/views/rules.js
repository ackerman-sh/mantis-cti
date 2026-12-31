import { api } from '../lib/api.js';
import { escHtml, statusBadge, openModal, toast, relativeTime } from '../lib/ui.js';

export async function RulesView(outlet) {
  let _rules = [];

  outlet.innerHTML = `
    <div class="page-header">
      <div><div class="page-title">ATT&CK Detection Rules</div><div class="page-subtitle" id="rules-count">Loading…</div></div>
      <div class="page-actions">
        <button class="btn btn-ghost btn-sm" id="rules-refresh">↻ Refresh</button>
        <button class="btn btn-primary btn-sm" id="add-rule-btn">+ New Rule</button>
      </div>
    </div>
    <div class="filter-bar">
      <input class="input" id="rule-search" placeholder="Search technique or keyword…" style="min-width:220px">
      <select class="select" id="rule-status" style="width:130px">
        <option value="">All</option><option value="true">Enabled</option><option value="false">Disabled</option>
      </select>
    </div>
    <div class="card" style="padding:0"><div id="rules-table"><div class="state-loading" style="padding:40px"><div class="spinner"></div></div></div></div>`;

  async function _load() {
    try {
      _rules = await api.rules.list();
      document.getElementById('rules-count').textContent = `${_rules.length} rule(s)`;
      _render(_rules);
    } catch(e) {
      document.getElementById('rules-table').innerHTML =
        `<div class="state-error"><div class="icon">⚠</div><div class="state-sub">${escHtml(e.message)}</div></div>`;
    }
  }

  function _render(rules) {
    const el = document.getElementById('rules-table');
    if (!rules.length) {
      el.innerHTML = `<div class="state-empty" style="padding:60px"><div class="icon">🎯</div><div class="state-label">No rules</div><div class="state-sub">Add your first detection rule to start mapping findings to ATT&CK.</div></div>`;
      return;
    }
    el.innerHTML = `
      <table class="data-table">
        <thead><tr><th>ID</th><th>Technique</th><th>Tactic</th><th>Type</th><th>Keywords</th><th>Status</th><th>Staged</th><th>Actions</th></tr></thead>
        <tbody>
          ${rules.map(r => `
            <tr data-id="${r.id}">
              <td class="mono" style="color:var(--color-text-3)">${r.id}</td>
              <td>
                <span class="mono" style="color:var(--color-accent-2)">${escHtml(r.technique_id)}</span>
                <div style="font-size:10px;color:var(--color-text-3)">${escHtml(r.technique_name||'')}</div>
              </td>
              <td><span class="badge badge-info" style="font-size:10px">${escHtml(r.tactic||'—')}</span></td>
              <td style="font-size:11px;color:var(--color-text-3)">${escHtml(r.rule_type||'keyword')}</td>
              <td style="font-size:11px;max-width:200px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${(r.keywords||[]).slice(0,4).map(k=>`<code>${escHtml(k)}</code>`).join(' ')}</td>
              <td>
                <label style="display:flex;align-items:center;gap:6px;cursor:pointer">
                  <input type="checkbox" class="rule-toggle" data-id="${r.id}" ${r.enabled ? 'checked' : ''}>
                  <span style="font-size:11px">${r.enabled ? 'enabled' : 'disabled'}</span>
                </label>
              </td>
              <td>${r.staged ? '<span class="badge badge-queued">staged</span>' : '—'}</td>
              <td>
                <div style="display:flex;gap:4px">
                  <button class="btn btn-ghost btn-sm edit-rule" data-id="${r.id}">Edit</button>
                  ${r.staged ? `<button class="btn btn-primary btn-sm publish-rule" data-id="${r.id}">Publish</button>` : ''}
                  <button class="btn btn-danger btn-sm del-rule" data-id="${r.id}">✕</button>
                </div>
              </td>
            </tr>`).join('')}
        </tbody>
      </table>`;

    // Toggles
    el.querySelectorAll('.rule-toggle').forEach(cb => {
      cb.addEventListener('change', async e => {
        try {
          await api.rules.update(cb.dataset.id, { enabled: cb.checked });
          toast(`Rule ${cb.checked ? 'enabled' : 'disabled'}`, 'info');
        } catch(err) { toast(err.message, 'error'); cb.checked = !cb.checked; }
      });
    });

    // Edit
    el.querySelectorAll('.edit-rule').forEach(btn => {
      btn.addEventListener('click', () => {
        const rule = _rules.find(r => r.id == btn.dataset.id);
        if (rule) _openRuleModal(rule);
      });
    });

    // Publish staged
    el.querySelectorAll('.publish-rule').forEach(btn => {
      btn.addEventListener('click', async () => {
        try {
          await api.rules.publish(btn.dataset.id);
          toast('Rule published', 'success'); _load();
        } catch(e) { toast(e.message, 'error'); }
      });
    });

    // Delete
    el.querySelectorAll('.del-rule').forEach(btn => {
      btn.addEventListener('click', async () => {
        if (!confirm('Delete this rule?')) return;
        try {
          await api.rules.delete(btn.dataset.id);
          toast('Rule deleted', 'info'); _load();
        } catch(e) { toast(e.message, 'error'); }
      });
    });
  }

  document.getElementById('rule-search')?.addEventListener('input', e => {
    const q = e.target.value.toLowerCase();
    _render(_rules.filter(r =>
      r.technique_id?.toLowerCase().includes(q) ||
      r.technique_name?.toLowerCase().includes(q) ||
      r.tactic?.toLowerCase().includes(q) ||
      (r.keywords||[]).some(k => k.toLowerCase().includes(q))
    ));
  });

  document.getElementById('rules-refresh')?.addEventListener('click', _load);
  document.getElementById('add-rule-btn')?.addEventListener('click', () => _openRuleModal(null));

  function _openRuleModal(existing) {
    const isEdit = !!existing;
    const r = existing || {};
    const { close, backdrop } = openModal({
      title: isEdit ? `Edit Rule #${r.id}` : 'New ATT&CK Detection Rule',
      width: '700px',
      body: `
        <div style="display:grid;grid-template-columns:1fr 1fr;gap:12px">
          <div><label style="font-size:12px;color:var(--color-text-2)">Technique ID *</label>
          <input class="input" id="r-tid" value="${escHtml(r.technique_id||'')}" placeholder="T1566.001"></div>
          <div><label style="font-size:12px;color:var(--color-text-2)">Tactic *</label>
          <input class="input" id="r-tactic" value="${escHtml(r.tactic||'')}" placeholder="initial-access"></div>
          <div style="grid-column:1/-1"><label style="font-size:12px;color:var(--color-text-2)">Technique Name *</label>
          <input class="input" id="r-name" value="${escHtml(r.technique_name||'')}" placeholder="Spearphishing Link"></div>
          <div><label style="font-size:12px;color:var(--color-text-2)">Rule Type</label>
          <select class="select" id="r-type">
            ${['keyword','regex','field_scoped','weighted'].map(t=>
              `<option ${r.rule_type===t?'selected':''}>${t}</option>`).join('')}
          </select></div>
          <div><label style="font-size:12px;color:var(--color-text-2)">ATT&CK Version</label>
          <input class="input" id="r-ver" value="${escHtml(r.att_ck_version||'v18.1')}" placeholder="v18.1"></div>
          <div style="grid-column:1/-1"><label style="font-size:12px;color:var(--color-text-2)">Keywords (one per line)</label>
          <textarea class="input" id="r-keywords" rows="4" placeholder="phishing\ncredential\nlogin">${(r.keywords||[]).join('\n')}</textarea></div>
          <div style="grid-column:1/-1"><label style="font-size:12px;color:var(--color-text-2)">Regex Pattern (optional)</label>
          <input class="input" id="r-regex" value="${escHtml(r.regex_pattern||'')}" placeholder="\\b(password|passwd|pwd)\\b"></div>
          <div style="grid-column:1/-1;display:flex;gap:16px">
            <label style="display:flex;gap:6px;align-items:center;font-size:12px"><input type="checkbox" id="r-enabled" ${r.enabled!==false?'checked':''}> Enabled</label>
            <label style="display:flex;gap:6px;align-items:center;font-size:12px"><input type="checkbox" id="r-staged" ${r.staged?'checked':''}> Staged (preview only)</label>
          </div>
        </div>`,
      footer: `<button class="btn btn-ghost btn-sm" id="rule-cancel">Cancel</button>
               <button class="btn btn-primary" id="rule-submit">${isEdit ? 'Save Changes' : 'Create Rule'}</button>`,
    });

    backdrop.querySelector('#rule-cancel')?.addEventListener('click', close);
    backdrop.querySelector('#rule-submit')?.addEventListener('click', async () => {
      const tid = backdrop.querySelector('#r-tid').value.trim();
      const tactic = backdrop.querySelector('#r-tactic').value.trim();
      const name = backdrop.querySelector('#r-name').value.trim();
      if (!tid || !tactic || !name) { toast('Technique ID, tactic, and name are required', 'warning'); return; }
      const body = {
        technique_id: tid, tactic, technique_name: name,
        rule_type: backdrop.querySelector('#r-type').value,
        att_ck_version: backdrop.querySelector('#r-ver').value,
        keywords: backdrop.querySelector('#r-keywords').value.split('\n').map(k=>k.trim()).filter(Boolean),
        regex_pattern: backdrop.querySelector('#r-regex').value,
        enabled: backdrop.querySelector('#r-enabled').checked,
        staged: backdrop.querySelector('#r-staged').checked,
      };
      try {
        if (isEdit) await api.rules.update(r.id, body);
        else await api.rules.create(body);
        toast(isEdit ? 'Rule updated' : 'Rule created', 'success');
        close(); _load();
      } catch(e) { toast(e.message, 'error'); }
    });
  }

  await _load();
}
