import { api } from '../lib/api.js';
import { escHtml, statusDot, toast } from '../lib/ui.js';

// ── Built-in connector metadata (static) ──────────────────────────────────────
const CONNECTOR_META = {
  siem: {
    label: 'SIEM Forwarder',
    icon: '🛡',
    note: 'Generic JSON POST — set SIEM_WEBHOOK_URL',
    envVar: 'SIEM_WEBHOOK_URL',
  },
  slack: {
    label: 'Slack Webhook',
    icon: '💬',
    note: 'Block-kit webhook — set ALERT_WEBHOOK_URL',
    envVar: 'ALERT_WEBHOOK_URL',
  },
  email: {
    label: 'Email Alerts (Google)',
    icon: '✉',
    note: 'Google Apps Script WebApp — manage recipients below',
    envVar: null,  // managed in UI, no env var needed
  },
  smtp_email: {
    label: 'SMTP Email (Direct)',
    icon: '📮',
    note: 'Direct SMTP relay — set MANTIS_SMTP_* env vars',
    envVar: 'MANTIS_SMTP_HOST',
  },
};

export async function ConnectorsView(outlet) {
  outlet.innerHTML = `
    <div class="page-header">
      <div><div class="page-title">Connectors</div><div class="page-subtitle">Outbound alert integrations</div></div>
      <div class="page-actions"><button class="btn btn-ghost btn-sm" id="conn-refresh">↻ Refresh</button></div>
    </div>

    <!-- Connector cards grid -->
    <div id="conn-grid" style="display:grid;grid-template-columns:repeat(auto-fill,minmax(340px,1fr));gap:16px;margin-bottom:28px">
      <div class="state-loading"><div class="spinner"></div></div>
    </div>

    <!-- Email recipient management panel -->
    <div class="card" id="email-panel" style="display:none">
      <div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:16px">
        <div>
          <div class="section-title" style="margin-bottom:2px">✉ Email Recipient List</div>
          <div style="font-size:11px;color:var(--color-text-3)">
            All HIGH/CRITICAL findings are emailed to these addresses via the Google Apps Script relay.
          </div>
        </div>
        <span class="badge badge-ok" style="font-size:10px">WebScript ● Live</span>
      </div>

      <!-- Current recipients -->
      <div id="recipient-list" style="display:flex;flex-direction:column;gap:6px;margin-bottom:16px">
        <div class="state-loading"><div class="spinner"></div></div>
      </div>

      <!-- Add recipient form -->
      <div style="display:flex;gap:8px;margin-bottom:16px">
        <input class="input" id="new-email-input" type="email"
               placeholder="analyst@example.com"
               style="flex:1"
               onkeydown="if(event.key==='Enter')document.getElementById('add-email-btn').click()">
        <button class="btn btn-primary btn-sm" id="add-email-btn">+ Add</button>
      </div>

      <!-- Test send section -->
      <div style="border-top:1px solid var(--color-border);padding-top:14px">
        <div style="font-size:12px;font-weight:600;margin-bottom:8px;color:var(--color-text-2)">Send Test Email</div>
        <div style="font-size:11px;color:var(--color-text-3);margin-bottom:10px">
          Sends a sample alert to verify the WebScript relay is working end-to-end.
        </div>
        <div style="display:flex;gap:8px">
          <input class="input" id="test-email-input" type="email"
                 placeholder="your@email.com" style="flex:1">
          <button class="btn btn-ghost btn-sm" id="send-test-btn">⚡ Send Test</button>
        </div>
        <div id="test-result" style="margin-top:8px;font-size:11px;display:none"></div>
      </div>
    </div>`;

  async function _load() {
    try {
      const data = await api.connectors.list();
      const conns = data.connectors || [];
      _renderConnectors(conns);

      // Show email panel if email connector exists
      if (conns.find(c => c.name === 'email')) {
        document.getElementById('email-panel').style.display = '';
        await _loadRecipients();
      }
    } catch(e) {
      document.getElementById('conn-grid').innerHTML =
        `<div class="state-error"><div class="icon">⚠</div><div class="state-sub">${escHtml(e.message)}</div></div>`;
    }
  }

  function _renderConnectors(conns) {
    const el = document.getElementById('conn-grid');

    // Merge live data with static meta
    const KNOWN = ['siem', 'slack', 'email', 'smtp_email'];
    const byName = Object.fromEntries(conns.map(c => [c.name, c]));

    el.innerHTML = KNOWN.map(key => {
      const live = byName[key] || {};
      const meta = CONNECTOR_META[key] || { label: key, icon: '⚙', note: '' };
      const configured = live.configured ?? false;
      const recipients = key === 'email' ? (live.recipients || []) : [];

      return `
        <div class="card" style="position:relative">
          <div style="display:flex;align-items:flex-start;justify-content:space-between;margin-bottom:12px">
            <div style="display:flex;gap:12px;align-items:center">
              <span style="font-size:26px">${meta.icon}</span>
              <div>
                <div style="font-size:14px;font-weight:700;color:var(--color-text-1)">${escHtml(meta.label)}</div>
                <div style="font-size:11px;color:var(--color-text-3);margin-top:2px">${escHtml(meta.note)}</div>
              </div>
            </div>
            <div style="display:flex;flex-direction:column;align-items:flex-end;gap:4px">
              ${statusDot(configured ? 'healthy' : 'unknown')}
              <span style="font-size:10px;color:${configured ? 'var(--color-green)' : 'var(--color-text-3)'}">
                ${configured ? 'active' : 'not configured'}
              </span>
            </div>
          </div>

          ${meta.envVar ? `
          <div style="margin-bottom:10px;padding:6px 10px;background:var(--color-surface);border-radius:6px;font-size:11px;color:var(--color-text-3)">
            <span style="color:var(--color-text-2)">Env var: </span>
            <code>${escHtml(meta.envVar)}</code>
          </div>` : ''}

          ${key === 'email' ? `
          <div style="margin-bottom:10px;padding:6px 10px;background:var(--color-surface);border-radius:6px;font-size:11px">
            <span style="color:var(--color-text-3)">Recipients: </span>
            <span style="font-weight:600;color:${recipients.length ? 'var(--color-green)' : 'var(--color-amber)'}">
              ${recipients.length ? recipients.length : 'none configured'}
            </span>
            ${recipients.length ? `<span style="color:var(--color-text-3)"> — ${recipients.slice(0,2).join(', ')}${recipients.length>2?'…':''}</span>` : ''}
          </div>` : ''}

          <div style="display:flex;gap:8px">
            <button class="btn btn-ghost btn-sm conn-test" data-name="${escHtml(key)}">
              Connectivity Test
            </button>
            ${key === 'email' ? `
            <button class="btn btn-ghost btn-sm" onclick="document.getElementById('email-panel').scrollIntoView({behavior:'smooth'})">
              Manage Recipients ↓
            </button>` : ''}
          </div>

          <div class="conn-test-result" data-for="${key}"
               style="margin-top:8px;font-size:11px;display:none"></div>
        </div>`;
    }).join('');

    el.querySelectorAll('.conn-test').forEach(btn => {
      btn.addEventListener('click', async () => {
        const name = btn.dataset.name;
        const resultEl = el.querySelector(`.conn-test-result[data-for="${name}"]`);
        btn.disabled = true; btn.textContent = '⟳ Testing…';
        if (resultEl) resultEl.style.display = 'none';
        try {
          const r = await api.connectors.test(name);
          const ok = r.ok !== false && r.result !== 'failed';
          if (resultEl) {
            resultEl.style.display = '';
            resultEl.style.color = ok ? 'var(--color-green)' : 'var(--color-amber)';
            resultEl.textContent = `${ok ? '✓' : '⚠'} ${r.result}: ${r.note || ''}`;
          }
          toast(`${name}: ${r.result}`, ok ? 'success' : 'warning');
        } catch(e) {
          if (resultEl) { resultEl.style.display=''; resultEl.style.color='var(--color-red)'; resultEl.textContent=`✕ ${e.message}`; }
          toast(e.message, 'error');
        }
        btn.disabled = false; btn.textContent = 'Connectivity Test';
      });
    });
  }

  async function _loadRecipients() {
    const listEl = document.getElementById('recipient-list');
    try {
      const data = await api.connectors.getRecipients();
      const recs = data.recipients || [];
      _renderRecipients(recs);
    } catch(e) {
      listEl.innerHTML = `<div style="font-size:12px;color:var(--color-text-3)">Could not load recipients — ${escHtml(e.message)}</div>`;
    }
  }

  function _renderRecipients(recs) {
    const listEl = document.getElementById('recipient-list');
    if (!recs.length) {
      listEl.innerHTML = `
        <div style="padding:14px;background:var(--color-surface);border-radius:8px;text-align:center">
          <div style="font-size:14px">📭</div>
          <div style="font-size:12px;color:var(--color-text-3);margin-top:4px">No recipients configured yet.</div>
        </div>`;
      return;
    }
    listEl.innerHTML = recs.map((r, idx) => `
      <div style="display:flex;align-items:center;gap:10px;padding:8px 12px;
                  background:var(--color-surface);border-radius:8px;
                  border:1px solid var(--color-border)">
        <span style="font-size:14px">✉</span>
        <span style="flex:1;font-size:13px;font-family:var(--font-mono)">${escHtml(r)}</span>
        <button class="btn btn-ghost btn-sm test-single-btn" data-email="${escHtml(r)}"
                style="font-size:10px;padding:2px 8px" title="Send test to this address">
          Test
        </button>
        <button class="btn btn-danger btn-sm del-recipient-btn" data-email="${escHtml(r)}"
                style="font-size:10px;padding:2px 8px">
          ✕
        </button>
      </div>`).join('');

    listEl.querySelectorAll('.del-recipient-btn').forEach(btn => {
      btn.addEventListener('click', async () => {
        const email = btn.dataset.email;
        if (!confirm(`Remove ${email} from alert recipients?`)) return;
        btn.disabled = true;
        try {
          const res = await api.connectors.removeRecipient(email);
          toast(`Removed ${email}`, 'info');
          _renderRecipients(res.recipients || []);
          // Refresh top cards
          await _load();
        } catch(e) { toast(e.message, 'error'); btn.disabled = false; }
      });
    });

    listEl.querySelectorAll('.test-single-btn').forEach(btn => {
      btn.addEventListener('click', async () => {
        const email = btn.dataset.email;
        btn.disabled = true; btn.textContent = '⟳';
        try {
          await api.connectors.testSend(email);
          toast(`Test email sent to ${email}`, 'success');
        } catch(e) { toast(e.message, 'error'); }
        btn.disabled = false; btn.textContent = 'Test';
      });
    });
  }

  // Add recipient
  document.getElementById('add-email-btn')?.addEventListener('click', async () => {
    const input = document.getElementById('new-email-input');
    const email = input.value.trim();
    if (!email || !email.includes('@')) { toast('Enter a valid email address', 'warning'); return; }
    const btn = document.getElementById('add-email-btn');
    btn.disabled = true; btn.textContent = '…';
    try {
      const res = await api.connectors.addRecipient(email);
      if (res.note === 'already_exists') { toast(`${email} is already in the list`, 'warning'); }
      else { toast(`${email} added`, 'success'); input.value = ''; }
      _renderRecipients(res.recipients || []);
      await _load();  // Refresh cards to show updated count
    } catch(e) { toast(e.message, 'error'); }
    btn.disabled = false; btn.textContent = '+ Add';
  });

  // Send test email
  document.getElementById('send-test-btn')?.addEventListener('click', async () => {
    const input = document.getElementById('test-email-input');
    const to = input.value.trim();
    if (!to || !to.includes('@')) { toast('Enter a valid email address', 'warning'); return; }
    const btn = document.getElementById('send-test-btn');
    const resultEl = document.getElementById('test-result');
    btn.disabled = true; btn.textContent = '⟳ Sending…';
    resultEl.style.display = 'none';
    try {
      const res = await api.connectors.testSend(to);
      toast(`Test email sent → ${to}`, 'success');
      resultEl.style.display = '';
      resultEl.style.color = 'var(--color-green)';
      resultEl.textContent = `✓ Delivered to ${res.sent_to} (status: ${res.status || 'ok'}, ${res.duration_ms || '?'}ms)`;
    } catch(e) {
      toast(e.message, 'error');
      resultEl.style.display = '';
      resultEl.style.color = 'var(--color-red)';
      resultEl.textContent = `✕ ${e.message}`;
    }
    btn.disabled = false; btn.textContent = '⚡ Send Test';
  });

  document.getElementById('conn-refresh')?.addEventListener('click', _load);
  await _load();
}

// ── Settings view (co-located) ────────────────────────────────────────────────
export async function SettingsView(outlet) {
  outlet.innerHTML = `
    <div class="page-header">
      <div><div class="page-title">Settings</div><div class="page-subtitle">Platform configuration</div></div>
    </div>
    <div style="display:grid;grid-template-columns:1fr 1fr;gap:20px">
      <div id="analysis-cfg" class="card">
        <div class="section-title">Analysis Modules</div>
        <div class="state-loading" style="padding:20px"><div class="spinner"></div></div>
      </div>
      <div id="monitoring-cfg" class="card">
        <div class="section-title">Scheduler</div>
        <div class="state-loading" style="padding:20px"><div class="spinner"></div></div>
      </div>
    </div>`;

  const [analysis, monitoring] = await Promise.all([
    api.config.getAnalysis().catch(() => null),
    api.config.getMonitoring().catch(() => null),
  ]);

  if (analysis) {
    const el = document.getElementById('analysis-cfg');
    const flags = Object.entries(analysis).filter(([k]) => k.startsWith('enable_'));
    el.innerHTML = `
      <div class="section-title">Analysis Modules</div>
      <div style="display:flex;flex-direction:column;gap:8px;margin-top:10px">
        ${flags.map(([k, v]) => `
          <label style="display:flex;align-items:center;justify-content:space-between;font-size:13px;padding:6px 0;border-bottom:1px solid var(--color-border);cursor:pointer">
            <span>${k.replace('enable_','').replace(/_/g,' ').replace(/\b\w/g,c=>c.toUpperCase())}</span>
            <input type="checkbox" data-key="${k}" ${v ? 'checked' : ''}>
          </label>`).join('')}
        <button class="btn btn-primary btn-sm" style="margin-top:8px" id="save-analysis">Save</button>
      </div>`;
    document.getElementById('save-analysis')?.addEventListener('click', async () => {
      const body = {};
      el.querySelectorAll('[data-key]').forEach(cb => { body[cb.dataset.key] = cb.checked; });
      try { await api.config.patchAnalysis(body); toast('Saved', 'success'); }
      catch(e) { toast(e.message, 'error'); }
    });
  }

  if (monitoring) {
    const el = document.getElementById('monitoring-cfg');
    el.innerHTML = `
      <div class="section-title">Scheduler</div>
      <div style="display:flex;flex-direction:column;gap:10px;margin-top:10px">
        <label style="display:flex;align-items:center;justify-content:space-between;font-size:13px;padding:6px 0;border-bottom:1px solid var(--color-border)">
          <span>Enabled</span><input type="checkbox" id="sch-enabled" ${monitoring.enabled?'checked':''}>
        </label>
        ${[
          ['Interval (seconds)', 'sch-interval', monitoring.interval_secs, 60],
          ['Max surface workers', 'sch-surface', monitoring.max_concurrent_surface||3, 1],
          ['Max darkweb workers', 'sch-darkweb', monitoring.max_concurrent_darkweb||1, 1],
        ].map(([label, id, val, min]) => `
          <div><label style="font-size:12px;color:var(--color-text-2);display:block;margin-bottom:4px">${label}</label>
          <input class="input" id="${id}" type="number" value="${val}" min="${min}"></div>`).join('')}
        <button class="btn btn-primary btn-sm" id="save-monitoring">Save</button>
      </div>`;
    document.getElementById('save-monitoring')?.addEventListener('click', async () => {
      try {
        await api.config.patchMonitoring({
          enabled: document.getElementById('sch-enabled').checked,
          interval_secs: Number(document.getElementById('sch-interval').value),
          max_concurrent_surface: Number(document.getElementById('sch-surface').value),
          max_concurrent_darkweb: Number(document.getElementById('sch-darkweb').value),
        });
        toast('Saved', 'success');
      } catch(e) { toast(e.message, 'error'); }
    });
  }
}

export async function InventoryView(outlet) {
  outlet.innerHTML = `
    <div class="page-header">
      <div><div class="page-title">Inventory</div><div class="page-subtitle">Entity counts across all platform tables</div></div>
      <div class="page-actions"><button class="btn btn-ghost btn-sm" id="inv-refresh">↻ Refresh</button></div>
    </div>
    <div id="inv-grid" class="stat-grid"></div>`;

  async function _load() {
    try {
      const data = await api.inventory();
      const el = document.getElementById('inv-grid');
      const ICONS = { sources:'📡', crawls:'🔄', documents:'📄', findings:'🔍', url_intel:'🔗', cases:'📂', rules:'🎯', models:'🤖', connectors:'🔌', audit_events:'📋' };
      el.innerHTML = Object.entries(data).map(([k,v]) => `
        <div class="stat-card">
          <div class="stat-label">${k.replace(/_/g,' ')}</div>
          <div class="stat-value">${typeof v === 'number' ? v.toLocaleString() : v}</div>
          <div class="stat-icon">${ICONS[k]||'📊'}</div>
        </div>`).join('');
    } catch(e) {
      document.getElementById('inv-grid').innerHTML =
        `<div class="state-error" style="grid-column:1/-1"><div class="icon">⚠</div><div class="state-sub">${escHtml(e.message)}</div></div>`;
    }
  }

  document.getElementById('inv-refresh')?.addEventListener('click', _load);
  await _load();
}

export async function GraphView(outlet) {
  outlet.innerHTML = `
    <div class="page-header">
      <div><div class="page-title">Visualization</div><div class="page-subtitle">Relationship graph — source → document → finding → IOC → technique</div></div>
    </div>
    <div class="card" style="height:500px;display:flex;align-items:center;justify-content:center;flex-direction:column;gap:12px;color:var(--color-text-3)">
      <div style="font-size:32px">🕸</div>
      <div style="font-size:14px;font-weight:600;color:var(--color-text-2)">Graph Visualization</div>
      <div style="font-size:12px;text-align:center;max-width:400px;line-height:1.6">
        Cytoscape.js entity graph renders here after live collection runs produce
        findings with IOC and technique relationships.
      </div>
      <button class="btn btn-ghost btn-sm" onclick="location.hash='#manual'">Run a collection first →</button>
    </div>`;
}
