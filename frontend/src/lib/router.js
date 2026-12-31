/**
 * MANTIS-CTI Client-side Router
 * Hash-based routing for 18 views. No page reloads.
 * Usage:
 *   router.register('dashboard', DashboardView)
 *   router.navigate('#dashboard')
 *   router.start()
 */

class Router {
  constructor() {
    this._routes = new Map();
    this._currentView = null;
    this._outlet = null;
    this._navItems = [];
    this._renderToken = 0;
  }

  /** Set the DOM element that views render into */
  setOutlet(el) {
    this._outlet = el;
  }

  /** Register a route name → view factory (async function returning HTMLElement|string) */
  register(name, viewFactory) {
    this._routes.set(name, viewFactory);
    return this;
  }

  /** Navigate to a route by name (or full hash like '#dashboard') */
  navigate(route, params = {}) {
    const name = route.replace(/^#/, '');
    window.location.hash = `#${name}`;
  }

  /** Start listening for hash changes */
  start() {
    window.addEventListener('hashchange', () => this._render());
    this._render();
  }

  async _render() {
    const hash = window.location.hash.replace('#', '') || 'dashboard';
    const [name, ...queryParts] = hash.split('?');
    const token = ++this._renderToken;

    // Update active nav items
    document.querySelectorAll('.nav-item[data-route]').forEach(el => {
      el.classList.toggle('active', el.dataset.route === name);
    });

    // Update page title in topbar
    const titleEl = document.getElementById('topbar-title');
    if (titleEl) {
      titleEl.textContent = VIEW_TITLES[name] || name.replace(/-/g, ' ').replace(/\b\w/g, c => c.toUpperCase());
    }

    const factory = this._routes.get(name);
    if (!factory || !this._outlet) return;

    // Keep the existing page visible on same-route refreshes; only replace it
    // when moving to a different view.
    if (this._currentRoute !== name) {
      this._outlet.innerHTML = `
        <div class="state-loading" style="margin-top:80px">
          <div class="spinner"></div>
          <div class="state-label">Loading ${VIEW_TITLES[name] || name}...</div>
        </div>`;
    }

    try {
      this._currentView = factory;
      this._currentRoute = name;
      const content = await factory(this._outlet);
      if (factory === this._currentView && token === this._renderToken) {
        // Still the current route (not navigated away)
        if (typeof content === 'string') {
          this._outlet.innerHTML = content;
        } else if (content instanceof HTMLElement) {
          this._outlet.innerHTML = '';
          this._outlet.appendChild(content);
        }
        // Initialize any view-specific logic
        this._outlet.dispatchEvent(new CustomEvent('view:mounted', { detail: { name } }));
      }
    } catch (err) {
      console.error(`[router] View "${name}" failed:`, err);
      if (factory !== this._currentView || token !== this._renderToken) return;
      this._outlet.innerHTML = `
        <div class="state-error">
          <div class="icon">!</div>
          <div class="state-label">Failed to load view</div>
          <div class="state-sub">${err.message}</div>
          <button class="btn btn-ghost btn-sm" onclick="location.reload()">Reload</button>
        </div>`;
    }
  }
}

export const router = new Router();

const VIEW_TITLES = {
  'dashboard':    'Dashboard',
  'sources':      'Sources',
  'manual':       'Manual Collection',
  'jobs':         'Crawl Jobs',
  'job-process':  'Job Process',
  'logs':         'Live Logs',
  'findings':     'Findings',
  'alerts':       'Alerts',
  'finding':      'Finding Detail',
  'iocs':         'IOCs',
  'url-assets':   'URL Assets',
  'rules':        'ATT&CK Rules',
  'coverage':     'ATT&CK Coverage',
  'models':       'Model Management',
  'diagnostics':  'Diagnostics',
  'inventory':    'Inventory',
  'graph':        'Visualization',
  'audit':        'Audit Activity',
  'cases':        'Cases',
  'connectors':   'Connectors',
  'settings':     'Settings',
};

export { VIEW_TITLES };
