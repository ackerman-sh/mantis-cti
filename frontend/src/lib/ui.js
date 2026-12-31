/**
 * MANTIS-CTI UI Utilities
 * Shared helpers: toast, modal, time formatting, badge generation, dom utils
 */

// ── Toast Notifications ──────────────────────────────────────────────────────

let _container = null;

function getContainer() {
  if (!_container) {
    _container = document.createElement('div');
    _container.id = 'toast-container';
    document.body.appendChild(_container);
  }
  return _container;
}

export function toast(message, type = 'info', duration = 4000) {
  const icons = { success: '✓', error: '✕', warning: '⚠', info: 'ℹ' };
  const el = document.createElement('div');
  el.className = `toast toast-${type}`;
  el.innerHTML = `
    <span style="font-size:16px;flex-shrink:0">${icons[type] || 'ℹ'}</span>
    <span>${escHtml(message)}</span>`;
  getContainer().appendChild(el);
  setTimeout(() => {
    el.style.opacity = '0';
    el.style.transition = 'opacity 0.3s ease';
    setTimeout(() => el.remove(), 300);
  }, duration);
}

// ── Modal ────────────────────────────────────────────────────────────────────

export function openModal({ title, body, footer = '', width = '860px', onClose }) {
  const backdrop = document.createElement('div');
  backdrop.className = 'modal-backdrop';

  const close = () => {
    backdrop.style.opacity = '0';
    backdrop.style.transition = 'opacity 0.2s ease';
    setTimeout(() => {
      backdrop.remove();
      onClose?.();
    }, 200);
  };

  backdrop.innerHTML = `
    <div class="modal" style="max-width:${width}">
      <div class="modal-header">
        <div class="modal-title">${title}</div>
        <button class="modal-close" id="modal-close-btn">✕</button>
      </div>
      <div class="modal-body">${body}</div>
      ${footer ? `<div class="modal-footer">${footer}</div>` : ''}
    </div>`;

  backdrop.addEventListener('click', e => { if (e.target === backdrop) close(); });
  backdrop.querySelector('#modal-close-btn')?.addEventListener('click', close);
  document.addEventListener('keydown', function onKey(e) {
    if (e.key === 'Escape') { close(); document.removeEventListener('keydown', onKey); }
  });

  document.body.appendChild(backdrop);
  return { close, backdrop };
}

// ── Time helpers ──────────────────────────────────────────────────────────────────

export function relativeTime(iso) {
  if (!iso) return '—';
  const now = Date.now();
  const then = new Date(iso).getTime();
  const diff = Math.floor((now - then) / 1000);
  if (diff < 5) return 'just now';
  if (diff < 60) return `${diff}s ago`;
  if (diff < 3600) return `${Math.floor(diff / 60)}m ago`;
  if (diff < 86400) return `${Math.floor(diff / 3600)}h ago`;
  if (diff < 2592000) return `${Math.floor(diff / 86400)}d ago`;
  return new Date(iso).toLocaleDateString();
}

export function fmtDateTime(iso) {
  if (!iso) return '—';
  return new Date(iso).toLocaleString(undefined, {
    month: 'short', day: 'numeric',
    hour: '2-digit', minute: '2-digit', second: '2-digit',
  });
}

export function fmtDuration(ms) {
  if (!ms) return '—';
  if (ms < 1000) return `${ms}ms`;
  if (ms < 60000) return `${(ms / 1000).toFixed(1)}s`;
  return `${(ms / 60000).toFixed(1)}m`;
}

export function fmtBytes(bytes) {
  if (!bytes) return '0 B';
  const u = ['B', 'KB', 'MB', 'GB'];
  let i = 0, v = bytes;
  while (v >= 1024 && i < u.length - 1) { v /= 1024; i++; }
  return `${v.toFixed(1)} ${u[i]}`;
}

// ── Badges ────────────────────────────────────────────────────────────────────

export function priorityBadge(priority) {
  const p = (priority || 'none').toLowerCase();
  return `<span class="badge badge-${p}">${p}</span>`;
}

export function statusBadge(status) {
  const s = (status || 'unknown').toLowerCase();
  return `<span class="badge badge-${s}">${s}</span>`;
}

export function tlpBadge(tlp) {
  const colors = {
    'TLP:RED': '#dc2626', 'TLP:AMBER': '#d97706',
    'TLP:GREEN': '#16a34a', 'TLP:CLEAR': '#2563eb',
  };
  const color = colors[tlp] || '#64748b';
  return `<span class="badge" style="background:${color}22;color:${color};border-color:${color}44">${tlp || 'TLP:AMBER'}</span>`;
}

export function statusDot(status) {
  const s = (status || 'unknown').toLowerCase();
  return `<span class="status-dot ${s}"></span>`;
}

// ── HTML escaping ─────────────────────────────────────────────────────────────

export function escHtml(str) {
  if (!str && str !== 0) return '';
  return String(str).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}

// ── Loading / state templates ─────────────────────────────────────────────────

export function loadingState(label = 'Loading…') {
  return `<div class="state-loading"><div class="spinner"></div><div class="state-label">${label}</div></div>`;
}

export function emptyState(icon = '📭', label = 'No data yet', sub = '') {
  return `<div class="state-empty"><div class="icon">${icon}</div><div class="state-label">${label}</div>${sub ? `<div class="state-sub">${sub}</div>` : ''}</div>`;
}

export function errorState(msg, onRetry) {
  const btn = onRetry ? `<button class="btn btn-ghost btn-sm" id="retry-btn">Retry</button>` : '';
  const html = `<div class="state-error"><div class="icon">⚠</div><div class="state-label">Error</div><div class="state-sub">${escHtml(msg)}</div>${btn}</div>`;
  if (onRetry) {
    setTimeout(() => document.getElementById('retry-btn')?.addEventListener('click', onRetry), 0);
  }
  return html;
}

// ── Data fetcher with built-in state management ───────────────────────────────

export async function loadSection(containerEl, fetchFn, renderFn, emptyLabel = 'No data') {
  containerEl.innerHTML = loadingState();
  try {
    const data = await fetchFn();
    if (!data || (Array.isArray(data) && data.length === 0)) {
      containerEl.innerHTML = emptyState('📭', emptyLabel);
    } else {
      containerEl.innerHTML = renderFn(data);
    }
  } catch (err) {
    containerEl.innerHTML = errorState(err.message, () => loadSection(containerEl, fetchFn, renderFn, emptyLabel));
  }
}

// ── Pagination helper ─────────────────────────────────────────────────────────

export function paginationBar(current, total, pageSize, onChange) {
  const pages = Math.ceil(total / pageSize);
  if (pages <= 1) return '';
  const from = Math.max(1, current - 2);
  const to = Math.min(pages, current + 2);
  let html = `<div class="pagination" style="display:flex;gap:4px;align-items:center;justify-content:center;margin-top:16px">`;
  if (current > 1) html += `<button class="btn btn-ghost btn-sm" data-page="${current-1}">‹</button>`;
  for (let i = from; i <= to; i++) {
    const active = i === current ? 'btn-primary' : 'btn-ghost';
    html += `<button class="btn ${active} btn-sm" data-page="${i}">${i}</button>`;
  }
  if (current < pages) html += `<button class="btn btn-ghost btn-sm" data-page="${current+1}">›</button>`;
  html += `</div>`;
  setTimeout(() => {
    document.querySelectorAll('[data-page]').forEach(btn => {
      btn.addEventListener('click', () => onChange(Number(btn.dataset.page)));
    });
  }, 0);
  return html;
}

// ── Clipboard ─────────────────────────────────────────────────────────────────

export function copyToClipboard(text) {
  navigator.clipboard.writeText(text).then(() => toast('Copied!', 'success', 1500));
}
