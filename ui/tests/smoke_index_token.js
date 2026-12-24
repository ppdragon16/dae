// index 新浏览器访问: 401 时直接弹 token 输入框 (ensureSession), 登录后自动继续
const path = require('path');
const fs = require('fs');
const UI = path.join(__dirname, '..');

function el(tag) {
  const n = {
    tagName: tag, children: [], attrs: {}, style: {}, textContent: '', className: '', id: '',
    _width: 800, _height: 150,
    setAttribute(k, v) { this.attrs[k] = v; }, getAttribute(k) { return this.attrs[k]; },
    appendChild(c) { this.children.push(c); return c; },
    removeChild(c) { this.children = this.children.filter(x => x !== c); },
    get clientWidth() { return this._width; }, get clientHeight() { return this._height; },
    get parentElement() { return { clientWidth: this._width }; },
    set innerHTML(v) { if (v === '') this.children = []; this._html = v; },
    get innerHTML() { return this._html || ''; },
    querySelector() { return this._q || (this._q = el('span')); },
    querySelectorAll: () => [],
    addEventListener() {},
    classList: {
      _s: new Set(), add(c) { this._s.add(c); }, remove(c) { this._s.delete(c); },
      toggle(c, on) { on ? this._s.add(c) : this._s.delete(c); }, contains(c) { return this._s.has(c); },
    },
  };
  return n;
}

const gid = {};
const doc = {
  hidden: false,
  _handlers: {},
  dispatchEvent(ev) { const fn = this._handlers[ev.type]; if (fn) fn(ev); return true; },
  addEventListener(type, fn) { this._handlers[type] = fn; },
  documentElement: { style: {}, setAttribute() {}, classList: { add() {}, remove() {} } },
  getElementById: id => (gid[id] = gid[id] || el('div')),
  createElement: el, createElementNS: (_, t) => el(t), createTextNode: t => ({ textContent: t }),
  body: el('body'),
  querySelector: () => null, querySelectorAll: () => [],
};
const store = {};
const localStorage = { getItem: k => (k in store ? store[k] : null), setItem: (k, v) => { store[k] = String(v); } };
const win = {
  document: doc,
  CustomEvent: class { constructor(type, init) { this.type = type; this.detail = init && init.detail; } },
  localStorage,
  location: { pathname: '/ui/', search: '', href: '', reload() {} },
  navigator: { languages: ['zh-CN'] }, matchMedia: () => ({ matches: false, addEventListener() {} }),
  history: { replaceState() {} }, URLSearchParams, URL, addEventListener() {},
};
win.window = win;
for (const f of ['theme.js', 'i18n.js', 'chart.js']) {
  new Function('window','document','navigator','localStorage','location','history','URL','URLSearchParams','matchMedia',
    fs.readFileSync(UI + '/' + f, 'utf8'))(
    win, doc, win.navigator, localStorage, win.location, win.history, URL, URLSearchParams, win.matchMedia);
}

const src = fs.readFileSync(UI + '/index.html', 'utf8');
const inline = [...src.matchAll(/<script(?![^>]*\bsrc=)[^>]*>([\s\S]*?)<\/script>/g)].map(m => m[1])[0];

let fail = 0;
const eq = (label, got, want) => {
  const ok = JSON.stringify(got) === JSON.stringify(want);
  if (!ok) fail++;
  console.log(`${ok ? 'ok  ' : 'FAIL'} ${label}: ${JSON.stringify(got)}${ok ? '' : ' want ' + JSON.stringify(want)}`);
};

const t = (k, v) => win.I18N.t(k, v);

// 每次"打开页面"都重新加载脚本; 页面只负责消费 nav.js 派发的事件
function loadPage() {
  const calls = { apiText: [], apiJSON: [] };
  const apiText = async url => { calls.apiText.push(String(url)); return ''; };
  const apiJSON = async url => { calls.apiJSON.push(String(url)); return {}; };
  const fn = new Function('document','window','t','I18N','apiText','api','apiJSON','fetch','ensureSession','NAV',
    'setInterval','clearInterval','console','setTimeout','clearTimeout','localStorage','HIST','CHART','RANGE','PROM',
    inline + `return { onStatus: (detail) => document.dispatchEvent(new window.CustomEvent('dae-status', { detail })) };`);
  const mod = fn(doc, win, (k, v) => win.I18N.t(k, v), win.I18N, apiText, async () => ({}), apiJSON,
    async () => ({ ok: false, status: 401 }), async () => {}, { setStartedAt() {} },
    () => 0, () => {}, console, () => {}, () => {}, localStorage, win.HIST, win.CHART, win.RANGE, win.PROM);
  return { mod, calls };
}
(async () => {
  // ---- 连上之后: 开始轮询 ----
  {
    const { mod, calls } = loadPage();
    mod.onStatus({ state: 'ok' });
    await new Promise(r => setTimeout(r, 10));
    eq('收到 ok 后开始拉实时数据', calls.apiJSON.indexOf('/api/realtime') >= 0, true);
    eq('历史图走一次合并的 /api/metrics/history', calls.apiText.some(u => u.indexOf('/api/metrics/history?window=') === 0), true);
    eq('不再每秒/每 30s 打 /api/metrics 当前值', calls.apiText.some(u => u.indexOf('/api/metrics?names=') === 0), false);
  }

  // ---- 连不上: 页脚给原因 ----
  {
    const { mod } = loadPage();
    mod.onStatus({ state: 'unreachable', error: 'Failed to fetch' });
    eq('页脚显示无法连接', gid['footer'].textContent, t('footer.apiUnreachable', { msg: 'Failed to fetch' }));
  }

  // ---- 未登录/接口错误: 不开始轮询, 也不写页脚 ----
  {
    gid['footer'].textContent = '';   // 上一块写过页脚
    const { mod, calls } = loadPage();
    mod.onStatus({ state: 'needToken' });
    mod.onStatus({ state: 'apiError', status: 500 });
    await new Promise(r => setTimeout(r, 10));
    eq('未登录时不拉数据', calls.apiText.length, 0);
    eq('页脚不误报', gid['footer'].textContent, '');
  }

  console.log(fail ? 'FAIL' : 'ok   全部通过');
  process.exit(fail ? 1 : 0);
})();
