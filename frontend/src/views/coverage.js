import { api } from '../lib/api.js';
import { escHtml, toast } from '../lib/ui.js';

export async function CoverageView(outlet) {
  outlet.innerHTML = `
    <div class="page-header">
      <div><div class="page-title">ATT&CK Coverage</div><div class="page-subtitle">Heatmap of detection coverage by tactic and technique</div></div>
      <div class="page-actions"><button class="btn btn-ghost btn-sm" id="cov-refresh">↻ Refresh</button></div>
    </div>
    <div id="coverage-container" style="overflow-x:auto">
      <div class="state-loading" style="padding:60px"><div class="spinner"></div></div>
    </div>`;

  async function _load() {
    try {
      const data = await api.coverage();
      const coverage = data.coverage || [];
      _render(coverage);
    } catch(e) {
      document.getElementById('coverage-container').innerHTML =
        `<div class="state-error"><div class="icon">⚠</div><div class="state-sub">${escHtml(e.message)}</div></div>`;
    }
  }

  function _render(coverage) {
    const container = document.getElementById('coverage-container');

    if (!coverage.length) {
      container.innerHTML = `<div class="state-empty"><div class="icon">🎯</div><div class="state-label">No coverage data</div><div class="state-sub">Add ATT&CK detection rules to start building coverage.</div></div>`;
      return;
    }

    // Group by tactic
    const byTactic = {};
    coverage.forEach(item => {
      const tactic = item.tactic || 'unknown';
      if (!byTactic[tactic]) byTactic[tactic] = [];
      byTactic[tactic].push(item);
    });

    const maxHits = Math.max(...coverage.map(c => c.hit_count || 0), 1);

    container.innerHTML = `
      <div style="margin-bottom:16px;display:flex;gap:16px;align-items:center">
        <div style="display:flex;gap:6px;align-items:center;font-size:12px">
          <div style="width:16px;height:16px;border-radius:3px;background:rgba(59,130,246,0.15);border:1px solid rgba(59,130,246,0.3)"></div>
          <span style="color:var(--color-text-3)">Inactive</span>
        </div>
        <div style="display:flex;gap:6px;align-items:center;font-size:12px">
          <div style="width:16px;height:16px;border-radius:3px;background:rgba(59,130,246,0.6)"></div>
          <span style="color:var(--color-text-3)">Active</span>
        </div>
        <div style="display:flex;gap:6px;align-items:center;font-size:12px">
          <div style="width:16px;height:16px;border-radius:3px;background:rgba(59,130,246,1)"></div>
          <span style="color:var(--color-text-3)">High hits</span>
        </div>
      </div>
      <div style="display:flex;gap:16px;flex-wrap:wrap">
        ${Object.entries(byTactic).map(([tactic, items]) => `
          <div style="min-width:200px">
            <div style="font-size:11px;font-weight:700;text-transform:uppercase;letter-spacing:0.06em;color:var(--color-text-3);margin-bottom:8px;padding-bottom:4px;border-bottom:1px solid var(--color-border)">
              ${escHtml(tactic.replace(/-/g,' '))}
            </div>
            <div style="display:flex;flex-direction:column;gap:3px">
              ${items.map(item => {
                const intensity = Math.min(1, (item.hit_count || 0) / maxHits);
                const bg = `rgba(59,130,246,${0.1 + intensity * 0.85})`;
                const border = `rgba(59,130,246,${0.2 + intensity * 0.6})`;
                return `
                  <div title="${escHtml(item.technique_id)}: ${item.hit_count||0} hits"
                       style="padding:5px 8px;border-radius:5px;background:${bg};border:1px solid ${border};
                              cursor:pointer;transition:transform 0.1s ease"
                       onmouseover="this.style.transform='translateX(2px)'"
                       onmouseout="this.style.transform=''">
                    <div style="font-size:10px;font-family:var(--font-mono);color:var(--color-accent-2)">${escHtml(item.technique_id||'—')}</div>
                    <div style="font-size:9px;color:rgba(255,255,255,0.7);white-space:nowrap;overflow:hidden;text-overflow:ellipsis">${escHtml(item.technique_name||'')}</div>
                    <div style="font-size:9px;color:rgba(255,255,255,0.5)">${item.hit_count||0} hits · ${item.rule_count||0} rules</div>
                  </div>`;
              }).join('')}
            </div>
          </div>`).join('')}
      </div>`;
  }

  document.getElementById('cov-refresh')?.addEventListener('click', _load);
  await _load();
}
