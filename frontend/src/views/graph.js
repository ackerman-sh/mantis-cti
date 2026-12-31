import { api } from '../lib/api.js';
import { escHtml, errorState, loadingState, toast } from '../lib/ui.js';

const TYPE_COLORS = {
  source: '#2563eb',
  finding: '#d97706',
  domain: '#16a34a',
  ip: '#0f766e',
  hash: '#64748b',
  cve: '#dc2626',
  email: '#7c3aed',
  onion: '#9333ea',
  url: '#0891b2',
  crypto: '#b45309',
  attack: '#be123c',
};

const TYPE_ORDER = ['source', 'finding', 'domain', 'url', 'onion', 'ip', 'hash', 'cve', 'email', 'crypto', 'attack'];

export async function GraphView(outlet) {
  let latestGraph = null;
  outlet.innerHTML = `
    <div class="page-header">
      <div>
        <div class="page-title">Graph Management</div>
        <div class="page-subtitle">Live relationship graph: sources, findings, IOCs, URL assets, and MITRE ATT&CK mappings</div>
      </div>
      <div class="page-actions">
        <button class="btn btn-ghost btn-sm" id="graph-download-image" title="Download relationship canvas image">&#8681; Image</button>
        <button class="btn btn-ghost btn-sm" id="graph-download" title="Download graph JSON">&#8681; JSON</button>
        <button class="btn btn-ghost btn-sm" id="graph-refresh">Refresh</button>
      </div>
    </div>

    <div class="card" style="margin-bottom:16px">
      <div style="display:grid;grid-template-columns:repeat(4,minmax(120px,1fr));gap:12px">
        <div>
          <label style="font-size:11px;color:var(--color-text-3);display:block;margin-bottom:4px">Finding ID</label>
          <input class="input" id="graph-finding" placeholder="optional">
        </div>
        <div>
          <label style="font-size:11px;color:var(--color-text-3);display:block;margin-bottom:4px">Source ID</label>
          <input class="input" id="graph-source" placeholder="optional">
        </div>
        <div>
          <label style="font-size:11px;color:var(--color-text-3);display:block;margin-bottom:4px">Limit</label>
          <input class="input" id="graph-limit" type="number" min="1" max="1000" value="200">
        </div>
        <div style="display:flex;align-items:end">
          <button class="btn btn-primary btn-sm" id="graph-apply" style="width:100%">Apply Filters</button>
        </div>
      </div>
    </div>

    <div id="graph-stats" class="stat-grid" style="margin-bottom:16px"></div>
    <div id="graph-content">${loadingState('Loading graph...')}</div>`;

  async function load() {
    const content = document.getElementById('graph-content');
    if (!content) return;
    const params = {
      limit: Number(document.getElementById('graph-limit')?.value || 200),
      source_id: document.getElementById('graph-source')?.value.trim() || undefined,
      finding_id: document.getElementById('graph-finding')?.value.trim() || undefined,
    };
    content.innerHTML = loadingState('Loading graph...');
    try {
      const data = await api.graph(params);
      if (!document.getElementById('graph-content')) return;
      latestGraph = data;
      renderStats(data);
      renderGraph(data);
    } catch (e) {
      const current = document.getElementById('graph-content');
      if (current) current.innerHTML = errorState(e.message, load);
    }
  }

  document.getElementById('graph-refresh')?.addEventListener('click', load);
  document.getElementById('graph-apply')?.addEventListener('click', load);
  document.getElementById('graph-download')?.addEventListener('click', () => {
    if (!latestGraph) {
      toast('Graph data is not loaded yet', 'warning');
      return;
    }
    const blob = new Blob([JSON.stringify(latestGraph, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `mantis-graph-${Date.now()}.json`;
    a.click();
    URL.revokeObjectURL(url);
  });
  document.getElementById('graph-download-image')?.addEventListener('click', () => {
    const svg = document.querySelector('#graph-content svg');
    if (!svg) {
      toast('Relationship canvas is not loaded yet', 'warning');
      return;
    }
    const xml = new XMLSerializer().serializeToString(svg);
    const blob = new Blob([xml], { type: 'image/svg+xml;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `mantis-relationship-canvas-${Date.now()}.svg`;
    a.click();
    URL.revokeObjectURL(url);
  });
  await load();
}

function renderStats(data) {
  const el = document.getElementById('graph-stats');
  if (!el) return;
  const stats = data.stats || {};
  const types = countByType(data.nodes || []);
  el.innerHTML = [
    ['Findings', stats.findings || 0],
    ['Nodes', stats.nodes || 0],
    ['Edges', stats.edges || 0],
    ['ATT&CK', types.attack || 0],
  ].map(([label, value]) => `
    <div class="stat-card">
      <div class="stat-label">${label}</div>
      <div class="stat-value">${Number(value).toLocaleString()}</div>
      <div class="stat-icon">*</div>
    </div>`).join('');
}

function renderGraph(data) {
  const nodes = data.nodes || [];
  const edges = data.edges || [];
  const content = document.getElementById('graph-content');
  if (!content) return;

  if (!nodes.length) {
    content.innerHTML = `
      <div class="card" style="height:420px;display:flex;align-items:center;justify-content:center;flex-direction:column;gap:10px;color:var(--color-text-3)">
        <div style="font-size:30px">0</div>
        <div style="font-size:14px;font-weight:700;color:var(--color-text-2)">No graph data yet</div>
        <div style="font-size:12px;max-width:420px;text-align:center;line-height:1.6">Run a manual collection or adjust filters. This page now calls the live graph API instead of showing static placeholder content.</div>
        <button class="btn btn-ghost btn-sm" onclick="location.hash='#manual'">Open Manual Collection -></button>
      </div>`;
    return;
  }

  const layout = layoutNodes(nodes);
  content.innerHTML = `
    <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(min(560px,100%),1fr));gap:16px">
      <div class="card">
        <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:12px">
          <div class="section-title">Relationship Canvas</div>
          <div style="display:flex;gap:6px;flex-wrap:wrap">${legendHtml(nodes)}</div>
        </div>
        <div style="height:560px;border:1px solid var(--color-border);border-radius:12px;background:radial-gradient(circle at 20% 20%, rgba(37,99,235,.10), transparent 24%),linear-gradient(135deg,var(--color-surface),var(--color-surface-2));overflow:hidden">
          ${svgGraph(layout, edges)}
        </div>
      </div>
      <div class="card">
        <div class="section-title">Node Inventory</div>
        <div style="font-size:11px;color:var(--color-text-3);margin-top:4px;margin-bottom:10px">Click a node in the graph to inspect it here.</div>
        <div id="graph-inspector" style="border:1px solid var(--color-border);border-radius:8px;padding:10px;background:var(--color-surface);font-size:12px;color:var(--color-text-2);margin-bottom:12px">No node selected.</div>
        <div style="max-height:430px;overflow:auto;display:flex;flex-direction:column;gap:6px">
          ${nodes.slice(0, 80).map(node => nodeRow(node)).join('')}
        </div>
      </div>
    </div>`;

  content.querySelectorAll('[data-node-id]').forEach(el => {
    el.addEventListener('click', () => inspectNode(nodes.find(n => n.id === el.dataset.nodeId)));
  });
}

function countByType(nodes) {
  return nodes.reduce((acc, node) => {
    acc[node.type] = (acc[node.type] || 0) + 1;
    return acc;
  }, {});
}

function legendHtml(nodes) {
  return Object.entries(countByType(nodes)).sort((a, b) => TYPE_ORDER.indexOf(a[0]) - TYPE_ORDER.indexOf(b[0]))
    .map(([type, count]) => `<span class="badge" style="font-size:10px;border-color:${TYPE_COLORS[type] || '#64748b'}66;color:${TYPE_COLORS[type] || '#64748b'}">${escHtml(type)} ${count}</span>`)
    .join('');
}

function layoutNodes(nodes) {
  const width = 1000;
  const height = 540;
  const groups = {};
  nodes.forEach(node => {
    const type = node.type || 'unknown';
    if (!groups[type]) groups[type] = [];
    groups[type].push(node);
  });
  const activeTypes = TYPE_ORDER.filter(type => groups[type]?.length);
  const fallbackTypes = Object.keys(groups).filter(type => !activeTypes.includes(type));
  const columns = [...activeTypes, ...fallbackTypes];
  const positions = {};

  columns.forEach((type, colIndex) => {
    const group = groups[type].slice(0, 60);
    const x = columns.length <= 1 ? width / 2 : 70 + colIndex * ((width - 140) / Math.max(1, columns.length - 1));
    group.forEach((node, rowIndex) => {
      const y = 45 + rowIndex * Math.min(58, (height - 90) / Math.max(1, group.length - 1 || 1));
      positions[node.id] = { ...node, x, y };
    });
  });

  return { width, height, positions };
}

function svgGraph(layout, edges) {
  const { width, height, positions } = layout;
  const edgeLines = edges
    .filter(edge => positions[edge.source] && positions[edge.target])
    .slice(0, 500)
    .map(edge => {
      const a = positions[edge.source];
      const b = positions[edge.target];
      const mid = (a.x + b.x) / 2;
      return `<path d="M ${a.x} ${a.y} C ${mid} ${a.y}, ${mid} ${b.y}, ${b.x} ${b.y}" stroke="rgba(148,163,184,.42)" stroke-width="${Math.min(4, 1 + (edge.weight || 1) * .4)}" fill="none"/>`;
    }).join('');

  const nodeEls = Object.values(positions).map(node => {
    const color = TYPE_COLORS[node.type] || '#64748b';
    const radius = Math.min(18, 7 + Math.sqrt(node.weight || 1) * 3);
    return `
      <g data-node-id="${escHtml(node.id)}" style="cursor:pointer">
        <circle cx="${node.x}" cy="${node.y}" r="${radius}" fill="${color}" opacity=".92"></circle>
        <circle cx="${node.x}" cy="${node.y}" r="${radius + 5}" fill="${color}" opacity=".12"></circle>
        <text x="${node.x + radius + 6}" y="${node.y + 4}" fill="var(--color-text-2)" font-size="11">${escHtml(shortLabel(node.label))}</text>
      </g>`;
  }).join('');

  return `<svg viewBox="0 0 ${width} ${height}" width="100%" height="100%" role="img" aria-label="MANTIS relationship graph">${edgeLines}${nodeEls}</svg>`;
}

function nodeRow(node) {
  const color = TYPE_COLORS[node.type] || '#64748b';
  return `
    <button class="btn btn-ghost btn-sm" data-node-id="${escHtml(node.id)}" style="justify-content:flex-start;text-align:left;height:auto;padding:8px">
      <span style="width:8px;height:8px;border-radius:99px;background:${color};display:inline-block;margin-right:8px"></span>
      <span style="display:flex;flex-direction:column;gap:2px;min-width:0">
        <span style="font-size:12px;color:var(--color-text-1);overflow:hidden;text-overflow:ellipsis">${escHtml(shortLabel(node.label, 48))}</span>
        <span style="font-size:10px;color:var(--color-text-3)">${escHtml(node.type)} | weight ${node.weight || 1}</span>
      </span>
    </button>`;
}

function inspectNode(node) {
  if (!node) return;
  const el = document.getElementById('graph-inspector');
  if (!el) return;
  el.innerHTML = `
    <div style="font-weight:700;color:var(--color-text-1);margin-bottom:4px">${escHtml(node.label)}</div>
    <div style="font-size:11px;color:var(--color-text-3);margin-bottom:8px">${escHtml(node.type)} | ${escHtml(node.id)}</div>
    <pre style="white-space:pre-wrap;word-break:break-word;margin:0;font-size:11px;color:var(--color-text-2)">${escHtml(JSON.stringify(node.metadata || {}, null, 2))}</pre>`;
  toast(`Selected ${node.type}: ${shortLabel(node.label, 28)}`, 'info', 1400);
}

function shortLabel(label, len = 34) {
  const text = String(label || '');
  return text.length > len ? `${text.slice(0, len - 1)}...` : text;
}
