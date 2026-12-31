import { api } from '../lib/api.js';
import { escHtml, statusBadge, toast, openModal, fmtBytes } from '../lib/ui.js';

export async function ModelsView(outlet) {
  let _models = [];

  outlet.innerHTML = `
    <div class="page-header">
      <div><div class="page-title">Model Management</div><div class="page-subtitle">AI analysis models — enable, warm, and monitor</div></div>
      <div class="page-actions"><button class="btn btn-ghost btn-sm" id="models-refresh">↻ Refresh</button></div>
    </div>
    <div id="models-grid" style="display:grid;grid-template-columns:repeat(auto-fill,minmax(360px,1fr));gap:16px">
      <div class="state-loading"><div class="spinner"></div></div>
    </div>`;

  async function _load() {
    try {
      const data = await api.models.list();
      _models = data.models || [];
      _render();
    } catch(e) {
      document.getElementById('models-grid').innerHTML =
        `<div class="state-error"><div class="icon">⚠</div><div class="state-sub">${escHtml(e.message)}</div></div>`;
    }
  }

  function _render() {
    const el = document.getElementById('models-grid');
    if (!_models.length) {
      el.innerHTML = `<div class="state-empty"><div class="icon">🤖</div><div class="state-label">No models registered</div><div class="state-sub">Place model files in the models/ directory and restart.</div></div>`;
      return;
    }

    el.innerHTML = _models.map(m => {
      const diskGb = m.disk_size_bytes ? (m.disk_size_bytes / 1e9).toFixed(2) : '—';
      const ramGb = m.estimated_ram_bytes ? (m.estimated_ram_bytes / 1e9).toFixed(1) : '—';
      const status = m.failed ? 'failed' : m.warmed ? 'warmed' : m.enabled ? 'enabled' : 'disabled';
      const statusColor = m.failed ? 'var(--color-red)' : m.warmed ? 'var(--color-green)' : m.enabled ? 'var(--color-cyan)' : 'var(--color-text-3)';
      return `
        <div class="card">
          <div style="display:flex;align-items:flex-start;justify-content:space-between;margin-bottom:12px">
            <div>
              <div style="font-size:15px;font-weight:700">${escHtml(m.model_name)}</div>
              <div style="font-size:11px;color:var(--color-text-3)">${escHtml(m.category||'—')}</div>
            </div>
            <span style="font-size:12px;font-weight:600;color:${statusColor}">${status}</span>
          </div>

          <div style="display:grid;grid-template-columns:1fr 1fr;gap:6px;margin-bottom:14px;font-size:11px;color:var(--color-text-3)">
            <div>Disk: <span style="color:var(--color-text-2)">${diskGb} GB</span></div>
            <div>RAM (est): <span style="color:var(--color-text-2)">${ramGb} GB</span></div>
            ${m.avg_latency_ms ? `<div>Avg latency: <span style="color:var(--color-text-2)">${m.avg_latency_ms}ms</span></div>` : ''}
            ${m.last_failure_msg ? `<div style="grid-column:1/-1;color:var(--color-red)">Last error: ${escHtml(m.last_failure_msg.substring(0,60))}</div>` : ''}
          </div>

          <!-- State progress bar -->
          <div style="display:flex;gap:4px;margin-bottom:14px">
            ${['registered','enabled','warmed','active'].map((s,i) => {
              const lit = (s==='registered') || (s==='enabled'&&m.enabled) || (s==='warmed'&&m.warmed) || (s==='active'&&m.active);
              return `<div style="flex:1;height:4px;border-radius:2px;background:${lit?'var(--color-accent)':'var(--color-surface-2)'}"></div>`;
            }).join('')}
          </div>

          <div style="display:flex;gap:8px;flex-wrap:wrap">
            ${!m.enabled ?
              `<button class="btn btn-primary btn-sm model-enable" data-name="${escHtml(m.model_name)}">Enable</button>` :
              `<button class="btn btn-ghost btn-sm model-disable" data-name="${escHtml(m.model_name)}">Disable</button>`}
            ${m.enabled && !m.warmed ?
              `<button class="btn btn-ghost btn-sm model-warm" data-name="${escHtml(m.model_name)}">${m.failed ? 'Retry Load' : 'Load into RAM'}</button>` : ''}
            ${m.warmed ?
              `<button class="btn btn-ghost btn-sm model-unload" data-name="${escHtml(m.model_name)}">Unload</button>
               <button class="btn btn-ghost btn-sm model-test" data-name="${escHtml(m.model_name)}">Self-Test</button>` : ''}
          </div>
        </div>`;
    }).join('');

    _bindActions();
  }

  function _bindActions() {
    const grid = document.getElementById('models-grid');
    const _act = (selector, fn) => {
      grid.querySelectorAll(selector).forEach(btn => {
        btn.addEventListener('click', async () => {
          const name = btn.dataset.name;
          btn.disabled = true; const orig = btn.textContent; btn.textContent = '…';
          try {
            const r = await fn(name);
            if (r.ok === false) throw new Error(r.reason || 'Action failed');
            toast(`${name}: ${r.status || 'done'}`, 'success');
            await _load();
          } catch(e) { toast(`${name}: ${e.message}`, 'error'); }
          btn.disabled = false; btn.textContent = orig;
        });
      });
    };
    _act('.model-enable', api.models.enable);
    _act('.model-disable', api.models.disable);
    _act('.model-warm', api.models.warm);
    _act('.model-unload', api.models.unload);
    _act('.model-test', async (name) => {
      const r = await api.models.test(name);
      openModal({
        title: `Self-Test: ${name}`,
        body: `<pre style="font-size:12px">${JSON.stringify(r, null, 2)}</pre>`,
      });
      return { ok: true, status: 'test_complete' };
    });
  }

  document.getElementById('models-refresh')?.addEventListener('click', _load);
  await _load();
}
