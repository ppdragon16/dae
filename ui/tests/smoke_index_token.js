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
  documentElement: { style: {}, setAttribute() {}, classList: { add() {}, remove() {} } },
  getElementById: id => (gid[id] = gid[id] || el('div')),
  createElement: el, createElementNS: (_, t) => el(t), createTextNode: t => ({ textContent: t }),
  addEventListener() {}, body: el('body'),
  querySelector: () => null, querySelectorAll: () => [],
};
const store = {};
const localStorage = { getItem: k => (k in store ? store[k] : null), setItem: (k, v) => { store[k] = String(v); } };
const win = {
  document: doc, localStorage,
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

// 每次"打开页面"都重新加载脚本; status 依次返回 pending 里的状态码
function loadPage(statuses, opts) {
  opts = opts || {};
  const calls = { fetch: [], ensure: 0, apiText: [] };
  const status = statuses.slice();
  const fetchStub = async url => {
    calls.fetch.push(String(url));
    if (String(url) !== '/api/status') return { ok: true, status: 200, json: async () => ({}), text: async () => '' };
    const code = status.length > 1 ? status.shift() : status[0];
    if (code === 200) return { ok: true, status: 200, json: async () => ({ started_at: 111 }), text: async () => '' };
    return { ok: false, status: code, json: async () => ({}), text: async () => '' };
  };
  const ensureSession = async () => {
    calls.ensure++;
    if (opts.ensureFails) throw new Error('需要 API Token');
  };
  const apiText = async url => { calls.apiText.push(String(url)); return ''; };
  const nav = { started: [], setStartedAt(v) { this.started.push(v); } };
  const fn = new Function('document','window','t','I18N','apiText','api','apiJSON','fetch','ensureSession','NAV',
    'setInterval','clearInterval','console','setTimeout','clearTimeout','localStorage','HIST','CHART','RANGE','PROM',
    inline + `return { checkStatus };`);
  const mod = fn(doc, win, (k, v) => win.I18N.t(k, v), win.I18N, apiText, async () => ({}), async () => [],
    fetchStub, ensureSession, nav, () => 0, () => {}, console, () => {}, () => {}, localStorage,
    win.HIST, win.CHART, win.RANGE, win.PROM);
  return { mod, calls, nav };
}
const t = (k, v) => win.I18N.t(k, v);

(async () => {
  // ---- 新浏览器: 401 -> 弹框登录 -> 重新检查通过 ----
  {
    const { mod, calls, nav } = loadPage([401, 200]);
    await mod.checkStatus();
    eq('401 时弹了一次登录框', calls.ensure, 1);
    eq('/api/status 探了两次 (登录前/后)', calls.fetch.filter(u => u === '/api/status').length, 2);
    eq('登录后状态变已连接', gid['statusText'].textContent, t('status.connected'));
    eq('状态点变绿', gid['dot'].className, 'dot ok');
    // 401 时先把运行时长清掉 (隐藏), 登录成功后再回填
    eq('运行时长先清后回填', nav.started, [0, 111]);
    // 登录成功后 startLive 会开始取数 (至少一次 /api/metrics)
    eq('登录后开始拉数据', calls.apiText.some(u => u.indexOf('/api/metrics') === 0), true);
  }

  // ---- 用户取消输入: 保持"需要 Token", 不再重试 ----
  {
    const { mod, calls } = loadPage([401], { ensureFails: true });
    await mod.checkStatus();
    eq('取消后只弹一次', calls.ensure, 1);
    eq('取消后不再重探', calls.fetch.filter(u => u === '/api/status').length, 1);
    eq('提示仍然是需要 Token', gid['statusText'].textContent, t('status.needToken'));
    eq('状态点是灰/红, 不是绿', /dot ok/.test(gid['dot'].className), false);
  }

  // ---- 已有会话: 不弹框 ----
  {
    const { mod, calls } = loadPage([200]);
    await mod.checkStatus();
    eq('已登录时不弹框', calls.ensure, 0);
    eq('直接已连接', gid['statusText'].textContent, t('status.connected'));
  }

  // ---- 登录后仍然 401 (cookie 被拒): 只重试一次, 不无限递归 ----
  {
    const { mod, calls } = loadPage([401, 401]);
    await mod.checkStatus();
    eq('只弹一次框', calls.ensure, 1);
    eq('最多重探两次', calls.fetch.filter(u => u === '/api/status').length, 2);
    eq('仍然显示需要 Token', gid['statusText'].textContent, t('status.needToken'));
  }

  console.log(fail ? 'FAIL' : 'ok   全部通过');
  process.exit(fail ? 1 : 0);
})();
