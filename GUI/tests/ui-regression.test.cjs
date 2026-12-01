const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const staticDir = path.join(__dirname, '../static');
const data = JSON.parse(fs.readFileSync(path.join(staticDir, 'scenario-data.json'), 'utf8'));

class El {
  constructor(tag = 'div') {
    this.tagName = tag; this.children = []; this.attributes = {}; this.dataset = {};
    this.style = {}; this.value = ''; this.checked = false; this.hidden = false;
    this.disabled = false; this._text = ''; this.listeners = {};
    this.classes = new Set();
    this.classList = {
      add: (...xs) => xs.forEach(x => this.classes.add(x)),
      remove: (...xs) => xs.forEach(x => this.classes.delete(x)),
      contains: x => this.classes.has(x),
      toggle: (x, on) => { const v = on === undefined ? !this.classes.has(x) : on; if (v) this.classes.add(x); else this.classes.delete(x); return v; }
    };
  }
  get textContent() { return this._text + this.children.map(c => c.textContent || '').join(''); }
  set textContent(v) { this._text = String(v); this.children = []; }
  get firstChild() { return this.children[0]; }
  get childElementCount() { return this.children.length; }
  get options() { return this.children; }
  append(...xs) { this.children.push(...xs.map(x => typeof x === 'string' ? Object.assign(new El('#text'), { _text: x }) : x)); }
  prepend(...xs) { this.children.unshift(...xs.map(x => typeof x === 'string' ? Object.assign(new El('#text'), { _text: x }) : x)); }
  replaceChildren(...xs) { this.children = []; this.append(...xs); }
  after(...xs) { this._after = xs; }
  replaceWith(el) { this._replacedWith = el; return el; }
  setAttribute(k, v) { this.attributes[k] = String(v); }
  getAttribute(k) { return this.attributes[k]; }
  removeAttribute(k) { delete this.attributes[k]; }
  addEventListener(k, fn) { (this.listeners[k] ||= []).push(fn); }
  dispatchEvent(ev) { for (const fn of this.listeners[ev.type] || []) fn(ev); }
  querySelector(sel) { return this.querySelectorAll(sel)[0] || null; }
  querySelectorAll(sel) {
    const all = this.children.flatMap(c => [c, ...c.querySelectorAll('*')]);
    if (sel === '*') return all;
    if (sel === 'svg') return all.filter(c => c.tagName === 'svg');
    if (sel === 'input:checked') return all.filter(c => c.tagName === 'input' && c.checked);
    if (sel.startsWith('.')) return all.filter(c => c.classes.has(sel.slice(1)));
    const m = sel.match(/^\[data-node-id="([^"]+)"\]$/);
    if (m) return all.filter(c => c.dataset.nodeId === m[1]);
    return all.filter(c => c.tagName === sel);
  }
  getBoundingClientRect() { return { left: 0, top: 0, width: 100, height: 40 }; }
  focus() { this.focused = true; }
  scrollIntoView() {}
  reportValidity() { return true; }
  click() { if (this.onclick) return this.onclick(); }
  set className(v) { this.classes = new Set(String(v).split(/\s+/).filter(Boolean)); }
  get className() { return [...this.classes].join(' '); }
}

function makeEnv(htmlFile) {
  const elements = {};
  const html = fs.readFileSync(path.join(staticDir, htmlFile), 'utf8');
  for (const m of html.matchAll(/<([a-z][a-z0-9]*)\b([^>]*\bid="([^"]+)"[^>]*)>/g)) {
    const el = new El(m[1]);
    el.id = m[3];
    el.hidden = /\bhidden\b/.test(m[2]);
    const val = m[2].match(/\bvalue="([^"]*)"/);
    el.value = val ? val[1] : '';
    el.checked = /\bchecked\b/.test(m[2]);
    elements[m[3]] = el;
  }
  if (elements['start-button']) elements['start-button'].append('Bắt đầu khảo sát', new El('svg'));
  if (elements['reuse-status']) elements['reuse-status'].value = 'all';
  const scopeRadio = Object.assign(new El('input'), { value: 'endpoint', checked: true });
  const flowInspector = new El('div');
  const winListeners = {}, storage = new Map();
  let observerDisconnects = 0, roDisconnects = 0;
  class FakeMO { constructor(cb) { this.cb = cb; } observe() {} disconnect() { observerDisconnects++; } }
  class FakeRO { constructor(cb) { this.cb = cb; } observe() {} disconnect() { roDisconnects++; } }
  const ctx = {
    document: {
      getElementById: id => elements[id] || null,
      querySelector: sel => {
        if (sel === 'input[name=scope]:checked' || sel === 'input[name="scope"]:checked') return scopeRadio;
        if (sel === '.flow-inspector') return flowInspector;
        return null;
      },
      createElement: tag => new El(tag),
      createTextNode: text => Object.assign(new El('#text'), { _text: String(text) }),
      createElementNS: (_, tag) => new El(tag),
      addEventListener() {},
      querySelectorAll: sel => sel === '.agent-node' ? [] : [],
      body: new El('body'),
      activeElement: null
    },
    localStorage: {
      getItem: k => storage.get(k) ?? null,
      setItem: (k, v) => storage.set(k, String(v)),
      removeItem: k => storage.delete(k)
    },
    MutationObserver: FakeMO,
    ResizeObserver: FakeRO,
    EventSource: class { constructor(u) { this.url = u; } addEventListener() {} close() {} },
    location: { hash: '', search: '' },
    addEventListener: (k, fn) => { (winListeners[k] ||= []).push(fn); },
    removeEventListener: (k, fn) => { winListeners[k] = (winListeners[k] || []).filter(f => f !== fn); },
    scrollTo() {},
    matchMedia: () => ({ matches: false }),
    setTimeout, clearTimeout, URL, Blob,
    navigator: { clipboard: { writeText: async () => {} } },
    __obsCount: () => ({ observerDisconnects, roDisconnects, resizeLeft: (winListeners.resize || []).length })
  };
  ctx.window = ctx;
  return { ctx, elements, storage, winListeners };
}

test('app.js preserves start-button svg icon across submit and renders determinate progress & stage events', async () => {
  const { ctx, elements: e } = makeEnv('index.html');
  let jobCalls = 0;
  ctx.fetch = async (url, opts) => {
    if (url === '/api/meta') return { ok: true, json: async () => ({ token: 't', allowed_networks: [], caldera_url: 'x', active_job: null }) };
    if (url === '/api/preflight') return { ok: true, json: async () => ({ ready: true, checks: [{ name: 'CALDERA API', state: 'pass', detail: 'ok' }] }) };
    if (url === '/api/jobs' && opts?.method === 'POST') { jobCalls++; return { ok: true, json: async () => ({ id: 'a'.repeat(32) }) }; }
    if (url === '/api/jobs/' + 'a'.repeat(32)) {
      return { ok: true, json: async () => ({ id: 'a'.repeat(32), status: 'running', stage: 'tools', progress: 45, message: 'Đang kiểm tra', logs: [], warnings: [], files: [], events: [{ time: '2026-11-30T01:00:00Z', stage: 'tools', text: 'Read-only probe' }], request: { survey_scope: ['endpoint'] } }) };
    }
    return { ok: true, json: async () => [] };
  };
  vm.createContext(ctx);
  vm.runInContext(fs.readFileSync(path.join(staticDir, 'app.js'), 'utf8'), ctx);
  await new Promise(r => setImmediate(r));
  await e['check-button'].onclick();
  assert.equal(e['start-button'].querySelectorAll('svg').length, 1);
  await e['survey-form'].onsubmit({ preventDefault() {} });
  await new Promise(r => setImmediate(r));
  assert.equal(jobCalls, 1);
  assert.equal(e['start-button'].querySelectorAll('svg').length, 1);
  assert.equal(e['progress-number'].textContent, 'Đang chạy · 1 sự kiện');
  assert.equal(e['progress-fill'].className, 'activity-indicator running');
  assert.equal(e['event-count'].textContent, '1 sự kiện');
});

test('flow-live.js loads soc-last-* storage keys, handles mode toggle, and cleans up observers', async () => {
  const { ctx, elements: e, storage, winListeners } = makeEnv('index.html');
  const sId = 'a'.repeat(32), cId = 'b'.repeat(32), exId = 'c'.repeat(32);
  storage.set('soc-last-survey-id', sId);
  storage.set('soc-last-scenario-id', cId);
  const fetched = [];
  ctx.fetch = async url => {
    fetched.push(url);
    if (url === '/api/executions') return { ok: true, json: async () => ({ items: [{ id: exId, state: 'completed', target: { ip: '192.0.2.1' } }] }) };
    if (url === `/api/executions/${exId}/telemetry`) return { ok: true, json: async () => ({ execution_id: exId, execution_state: 'completed', collection: { status: 'complete' }, operations: {} }) };
    if (url === '/api/jobs') return { ok: true, json: async () => [{ id: sId, status: 'completed', request: { target_ip: '192.0.2.1' } }] };
    if (url === '/api/scenarios') return { ok: true, json: async () => ({ items: [{ id: cId, status: 'completed' }] }) };
    if (url === `/api/jobs/${sId}`) return { ok: true, json: async () => ({ id: sId, status: 'completed', request: { target_ip: '192.0.2.1' }, events: [{ stage: 'done', text: 'ok' }] }) };
    if (url === `/api/scenarios/${cId}`) return { ok: true, json: async () => ({ id: cId, status: 'completed', phase: 'done', events: [{ stage: 'plan', text: 'ok' }], result: { plan_sha256: 'e'.repeat(64) } }) };
    return { ok: true, json: async () => ({}) };
  };
  vm.createContext(ctx);
  vm.runInContext(fs.readFileSync(path.join(staticDir, 'flow-live.js'), 'utf8'), ctx);
  await new Promise(r => setImmediate(r));
  const arch = e['flow-view'].children[0]._after[0];
  const buttons = arch.querySelectorAll('.agent-mode-tabs').flatMap(t => t.children);
  await buttons[1].onclick();
  await new Promise(r => setImmediate(r));
  assert.ok(fetched.includes(`/api/jobs/${sId}`));
  assert.ok(fetched.includes(`/api/scenarios/${cId}`));
  for (const fn of winListeners.pagehide || []) fn();
  const c = ctx.__obsCount();
  assert.equal(c.observerDisconnects, 2);
  assert.equal(c.roDisconnects, 1);
  assert.equal(c.resizeLeft, 0);
});

test('legacy scenario reuse panel and asset are removed', () => {
  const { ctx, elements: e } = makeEnv('index.html');
  assert.equal(e['scenario-import-file'] || null, null);
  assert.equal(e['reuse-count'] || null, null);
  assert.equal(fs.readFileSync(path.join(staticDir, 'index.html'), 'utf8').includes('scenario-reuse.js'), false);
  assert.doesNotMatch(fs.readFileSync(path.join(staticDir, 'index.html'), 'utf8'), /api\/scenarios\/workspace/);
});

test('report-insights.js renders no_detection_observed and not_evaluable cleanly without fake 0% claims', () => {
  const { ctx, elements: e, winListeners } = makeEnv('report.html');
  vm.createContext(ctx);
  vm.runInContext(fs.readFileSync(path.join(staticDir, 'report-insights.js'), 'utf8'), ctx);
  for (const fn of winListeners['soc-report'] || []) {
    fn({
      detail: {
        execution_id: 'f'.repeat(32),
        behavior_tracking: {
          rows: [{ role: 'test', index: 1, name: 'Discovery', command_success: true, detection_status: 'no_detection_observed', detection_reason: 'insufficient_telemetry' }],
          evaluation: { summary: '1 bước đủ điều kiện, chưa thấy cảnh báo', eligible: 1, evaluated: 1, excluded_failed: 0, excluded_unrun: 0, distribution: { detected: 0, no_detection_observed: 1, not_evaluable: 0 }, improvements: [] }
        }
      }
    });
  }
  assert.match(e['verdict'].textContent, /Mục tiêu kiểm thử: 1 · Đã xác nhận: 0 \/ 1/);
  assert.match(e['verdict'].textContent, /Chờ người đánh giá xác nhận/);
  assert.match(e['evaluation-distribution'].textContent, /Chưa đủ dữ liệu nhất quán để vẽ phân bố/);
  assert.match(e['evaluation-distribution'].textContent, /Chưa đủ dữ liệu nhất quán để vẽ phân bố/);
  assert.equal(e['behavior-tracking'] || null, null);
});
