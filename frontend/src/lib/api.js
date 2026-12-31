/**
 * MANTIS-CTI API Layer
 * All backend calls go through here. Handles: base URL, errors, JSON,
 * stale-while-revalidate, freshness tracking, SSE connection.
 */

const BASE = import.meta.env.DEV ? '' : '';  // Proxy handles /api in dev

// ── Core fetch ────────────────────────────────────────────────────────────────

export async function apiFetch(path, options = {}) {
  const url = `${BASE}${path}`;
  const res = await fetch(url, {
    headers: { 'Content-Type': 'application/json', ...options.headers },
    ...options,
    body: options.body ? JSON.stringify(options.body) : undefined,
  });
  if (!res.ok) {
    let detail = `HTTP ${res.status}`;
    try { const data = await res.json(); detail = data.detail || detail; } catch {}
    throw new APIError(detail, res.status);
  }
  if (res.status === 204) return null;
  return res.json();
}

export class APIError extends Error {
  constructor(message, status) {
    super(message);
    this.status = status;
    this.name = 'APIError';
  }
}

// ── Named endpoints ───────────────────────────────────────────────────────────

export const api = {
  // Meta/health
  health:        ()             => apiFetch('/api/health'),
  systemHealth:  ()             => apiFetch('/api/system/health'),
  diagnostics:   ()             => apiFetch('/api/diagnostics'),
  inventory:     ()             => apiFetch('/api/inventory'),
  graph:         (params={})    => apiFetch(`/api/graph?${qs(params)}`),

  // Dashboard
  dashboard:     ()             => apiFetch('/api/dashboard'),

  // Sources
  sources: {
    list:        ()             => apiFetch('/api/sources'),
    get:         (id)           => apiFetch(`/api/sources/${id}`),
    create:      (body)         => apiFetch('/api/sources', { method: 'POST', body }),
    update:      (id, body)     => apiFetch(`/api/sources/${id}`, { method: 'PATCH', body }),
    delete:      (id)           => apiFetch(`/api/sources/${id}`, { method: 'DELETE' }),
    toggle:      (id, enabled)  => apiFetch(`/api/sources/${id}/toggle`, { method: 'PATCH', body: { enabled } }),
    pause:       (id, paused)   => apiFetch(`/api/sources/${id}/pause`, { method: 'PATCH', body: { paused } }),
    health:      (id)           => apiFetch(`/api/sources/${id}/health`),
    history:     (id, limit=20) => apiFetch(`/api/sources/${id}/history?limit=${limit}`),
    bootstrap:   ()             => apiFetch('/api/sources/bootstrap', { method: 'POST' }),
  },

  // Collection
  collect: {
    all:         ()             => apiFetch('/api/collect/enabled', { method: 'POST' }),
    source:      (id)           => apiFetch(`/api/collect/source/${id}`, { method: 'POST' }),
    manual:      (body)         => apiFetch('/api/collect/manual', { method: 'POST', body }),
  },

  // Jobs
  jobs: {
    list:        (params={})    => apiFetch(`/api/jobs?${qs(params)}`),
    get:         (id)           => apiFetch(`/api/jobs/${id}`),
  },

  // Findings
  findings: {
    list:        (params={})    => apiFetch(`/api/findings?${qs(params)}`),
    get:         (id)           => apiFetch(`/api/findings/${id}`),
    acknowledge: (id)           => apiFetch(`/api/findings/${id}/acknowledge`, { method: 'POST' }),
    suppress:    (id, body)     => apiFetch(`/api/findings/${id}/suppress`, { method: 'POST', body }),
    assign:      (id, assignee) => apiFetch(`/api/findings/${id}/assign`, { method: 'POST', body: { assignee } }),
    comment:     (id, body)     => apiFetch(`/api/findings/${id}/comment`, { method: 'POST', body }),
    openCase:    (id, body)     => apiFetch(`/api/findings/${id}/open-case`, { method: 'POST', body }),
    bulk:        (body)         => apiFetch('/api/findings/bulk', { method: 'POST', body }),
  },

  // Alerts
  alerts: {
    list:        (params={})    => apiFetch(`/api/alerts?${qs(params)}`),
    get:         (id)           => apiFetch(`/api/alerts/${id}`),
    acknowledge: (id)           => apiFetch(`/api/alerts/${id}/acknowledge`, { method: 'POST' }),
    resolve:     (id)           => apiFetch(`/api/alerts/${id}/resolve`, { method: 'POST' }),
    suppress:    (id)           => apiFetch(`/api/alerts/${id}/suppress`, { method: 'POST' }),
    assign:      (id, assignee) => apiFetch(`/api/alerts/${id}/assign`, { method: 'POST', body: { assignee } }),
  },

  // IOCs
  iocs:          (limit=1000)   => apiFetch(`/api/iocs?limit=${limit}`),

  // URL Intel
  urlIntel: {
    list:        (params={})    => apiFetch(`/api/url-intel?${qs(params)}`),
    lookup:      (url)          => apiFetch(`/api/url-intel/lookup?url=${encodeURIComponent(url)}`),
    delete:      (id)           => apiFetch(`/api/url-intel/${id}`, { method: 'DELETE' }),
  },

  // Cases
  cases: {
    list:        (params={})    => apiFetch(`/api/cases?${qs(params)}`),
    get:         (id)           => apiFetch(`/api/cases/${id}`),
    create:      (body)         => apiFetch('/api/cases', { method: 'POST', body }),
    update:      (id, body)     => apiFetch(`/api/cases/${id}`, { method: 'PATCH', body }),
    addTask:     (id, body)     => apiFetch(`/api/cases/${id}/tasks`, { method: 'POST', body }),
  },

  // Rules
  rules: {
    list:        ()             => apiFetch('/api/rules'),
    get:         (id)           => apiFetch(`/api/rules/${id}`),
    create:      (body)         => apiFetch('/api/rules', { method: 'POST', body }),
    update:      (id, body)     => apiFetch(`/api/rules/${id}`, { method: 'PATCH', body }),
    delete:      (id)           => apiFetch(`/api/rules/${id}`, { method: 'DELETE' }),
    publish:     (id)           => apiFetch(`/api/rules/${id}/publish`, { method: 'POST' }),
  },

  // Coverage
  coverage:      ()             => apiFetch('/api/coverage/attack'),

  // Models
  models: {
    list:        ()             => apiFetch('/api/models'),
    get:         (name)         => apiFetch(`/api/models/${name}`),
    enable:      (name)         => apiFetch(`/api/models/${name}/enable`, { method: 'POST' }),
    disable:     (name)         => apiFetch(`/api/models/${name}/disable`, { method: 'POST' }),
    warm:        (name)         => apiFetch(`/api/models/${name}/warm`, { method: 'POST' }),
    unload:      (name)         => apiFetch(`/api/models/${name}/unload`, { method: 'POST' }),
    test:        (name)         => apiFetch(`/api/models/${name}/test`, { method: 'POST' }),
  },

  // Connectors
  connectors: {
    list:           ()             => apiFetch('/api/connectors'),
    test:           (name)         => apiFetch(`/api/connectors/${name}/test`, { method: 'POST' }),
    getRecipients:  ()             => apiFetch('/api/connectors/email/recipients'),
    addRecipient:   (email)        => apiFetch('/api/connectors/email/recipients', { method: 'POST', body: { email } }),
    removeRecipient:(email)        => apiFetch(`/api/connectors/email/recipients/${encodeURIComponent(email)}`, { method: 'DELETE' }),
    testSend:       (to)           => apiFetch('/api/connectors/email/test-send', { method: 'POST', body: { to } }),
  },

  // Config
  config: {
    getAnalysis:    ()          => apiFetch('/api/config/analysis'),
    patchAnalysis:  (body)      => apiFetch('/api/config/analysis', { method: 'PATCH', body }),
    getMonitoring:  ()          => apiFetch('/api/config/monitoring'),
    patchMonitoring:(body)      => apiFetch('/api/config/monitoring', { method: 'PATCH', body }),
  },

  // Admin
  admin: {
    status:      ()             => apiFetch('/api/admin/bootstrap'),
    bootstrap:   ()             => apiFetch('/api/admin/bootstrap', { method: 'POST' }),
  },

  // Audit
  audit:         (params={})    => apiFetch(`/api/audit?${qs(params)}`),

  // Export
  exportStix: (idsCsv)          => apiFetch(`/api/export/stix?finding_ids=${idsCsv}`),
};

// ── Query string builder ──────────────────────────────────────────────────────

function qs(params) {
  return Object.entries(params)
    .filter(([, v]) => v !== undefined && v !== null && v !== '')
    .map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(v)}`)
    .join('&');
}

// ── SSE Stream ────────────────────────────────────────────────────────────────

let _sseSource = null;
const _sseHandlers = new Set();

export function connectSSE(includeHistory = true) {
  if (_sseSource) return;
  _sseSource = new EventSource(`/api/logs/stream?include_history=${includeHistory}`);
  _sseSource.onmessage = (evt) => {
    try {
      const data = JSON.parse(evt.data);
      _sseHandlers.forEach(fn => fn(data));
    } catch {}
  };
  _sseSource.onerror = () => {
    _sseSource?.close();
    _sseSource = null;
    // Reconnect after 5s
    setTimeout(() => connectSSE(false), 5000);
  };
}

export function onSSEEvent(fn) {
  _sseHandlers.add(fn);
  return () => _sseHandlers.delete(fn);
}

export function disconnectSSE() {
  _sseSource?.close();
  _sseSource = null;
}
