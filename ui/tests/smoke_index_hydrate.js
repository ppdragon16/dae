// index.html 首屏快照缓存: 刷新/切页时同步恢复最近一次实时数据与历史图表, 避免骨架闪烁
const path = require('path');
const fs = require('fs');
const UI = path.join(__dirname, '..');

function el(tag) {
  const n = {
    tagName: tag, children: [], attrs: {}, style: {}, textContent: '', className: '', id: '', hidden: false,
    _width: 800, _height: 150,
    setAttribute(k, v) { this.attrs[k] = v; }, getAttribute(k) { return this.attrs[k]; },
    removeAttribute(k) { delete this.attrs[k]; },
    appendChild(c) { this.children.push(c); return c; },
    removeChild(c) { this.children = this.children.filter(x => x !== c); },
    get clientWidth() { return this._width; }, get clientHeight() { return this._height; },
    get parentElement() { return { clientWidth: this._width }; },
    set innerHTML(v) { if (v === '') this.children = []; this._html = v; },
    get innerHTML() { return this._html || ''; },
    querySelector() { return this._q || (this._q = el('span')); },
    querySelectorAll: () => [],
    addEventListener() {},
    closest: () => null,
    hasAttribute(k) { return k in this.attrs; },
    classList: {
      _s: new Set(), add(c) { this._s.add(c); }, remove(c) { this._s.delete(c); },
      toggle(c, on) { on ? this._s.add(c) : this._s.delete(c); }, contains(c) { return this._s.has(c); },
    },
  };
  Object.defineProperty(n, 'firstChild', { get() { return this.children[0] || null; } });
  return n;
}

const src = fs.readFileSync(UI + '/index.html', 'utf8');
const inline = [...src.matchAll(/<script(?![^>]*\bsrc=)[^>]*>([\s\S]*?)<\/script>/g)].map(m => m[1])[0];

const sampleRealtime = {
  time: Date.now(),
  total_connections: 166,
  memory: { rss_kb: 69632, heap_inuse_kb: 25600, mem_limit_bytes: 8 * 1024 * 1024 * 1024 },
  traffic: { up: 1024, down: 2048, up_total: 1000000, down_total: 2000000 },
  outbound: [
    { outbound: 'us', connection: 120, rtt: 163, dialer: 'ddo', network: 'tcp6', cover: 't64u64', alive: true, subtags: [{ subtag: 'ddo', connection: 120 }] },
    { outbound: 'mix', connection: 46, rtt: 251, dialer: 'evo', network: 'tcp6', cover: 't64u64', alive: true, subtags: [{ subtag: 'evo', connection: 46 }] },
  ],
};

const nowSec = Math.floor(Date.now() / 1000);
const sampleHistText = [
  '#schema 6',
  'dae_rss_kb',
  'dae_active_connections{outbound="us"}',
  'dae_traffic_up_bytes{outbound="us"}',
  'dae_traffic_down_bytes{outbound="us"}',
  'dae_traffic_bytes{outbound="us",subtag="ddo",network="tcp6"}',
  'dae_check_latency{outbound="us",subtag="ddo",dialer="ddo",network="tcp6"}',
  '#samples',
  `${nowSec - 60} 68000 160 1000 2000 3000 160`,
  `${nowSec - 30} 69632 166 2000 5000 6000 163`,
].join('\n');

function createInstance(sessionStore, localStore) {
  const gid = {};
  const docHandlers = {};
  const doc = {
    hidden: false,
    head: el('head'),
    body: el('body'),
    documentElement: { style: {}, setAttribute() {}, classList: { add() {}, remove() {} } },
    getElementById: id => (gid[id] = gid[id] || el('div')),
    createElement: el,
    createElementNS: (_, t) => el(t),
    createTextNode: t => ({ textContent: t }),
    addEventListener(type, fn) { (docHandlers[type] = docHandlers[type] || []).push(fn); },
    dispatchEvent(ev) { for (const fn of docHandlers[ev.type] || []) fn(ev); return true; },
    querySelector: () => null,
    querySelectorAll: () => [],
  };
  const localStorage = {
    getItem: k => (k in localStore ? localStore[k] : null),
    setItem: (k, v) => { localStore[k] = String(v); },
    removeItem: k => { delete localStore[k]; },
  };
  const sessionStorage = {
    getItem: k => (k in sessionStore ? sessionStore[k] : null),
    setItem: (k, v) => { sessionStore[k] = String(v); },
    removeItem: k => { delete sessionStore[k]; },
  };
  const win = {
    document: doc,
    CustomEvent: class { constructor(type, init) { this.type = type; this.detail = init && init.detail; } },
    localStorage,
    sessionStorage,
    location: { pathname: '/ui/index.html', search: '', href: '', reload() {} },
    navigator: { languages: ['zh-CN'] },
    matchMedia: () => ({ matches: false, addEventListener() {} }),
    history: { replaceState() {} },
    URLSearchParams, URL,
    addEventListener() {},
    removeEventListener() {},
  };
  win.window = win;
  for (const f of ['theme.js', 'i18n.js', 'chart.js']) {
    new Function('window','document','navigator','localStorage','location','history','URL','URLSearchParams','matchMedia',
      fs.readFileSync(UI + '/' + f, 'utf8'))(
      win, doc, win.navigator, localStorage, win.location, win.history, URL, URLSearchParams, win.matchMedia);
  }
  const calls = { apiJSON: 0, apiText: 0 };
  const apiJSON = async (url) => { calls.apiJSON++; return url === '/api/realtime' ? sampleRealtime : {}; };
  const apiText = async () => { calls.apiText++; return sampleHistText; };
  const fn = new Function('document','window','t','I18N','apiText','api','apiJSON','fetch','ensureSession','NAV',
    'setInterval','clearInterval','console','setTimeout','clearTimeout','localStorage','HIST','CHART','RANGE',
    inline + `return { pollLive, pollHistory, ensureRange };`);
  const mod = fn(doc, win, (k, v) => win.I18N.t(k, v), win.I18N, apiText, async () => ({}), apiJSON,
    async () => ({ ok: true }), async () => {}, { setStartedAt() {} },
    () => 0, () => {}, console, () => {}, () => {}, localStorage, win.HIST, win.CHART, win.RANGE);
  const fireReady = () => { for (const fn of docHandlers.DOMContentLoaded || []) fn(); };
  return { win, doc, gid, mod, calls, fireReady };
}

let fail = 0;
const eq = (label, got, want) => {
  const ok = JSON.stringify(got) === JSON.stringify(want);
  if (!ok) fail++;
  console.log(`${ok ? 'ok  ' : 'FAIL'} ${label}: ${JSON.stringify(got)}${ok ? '' : ' want ' + JSON.stringify(want)}`);
};

(async () => {
  const sessionStore = {};
  const localStore = { 'dae.rangeWindow': '30m' };

  // 1. 首次运行: pollLive + pollHistory 写入 sessionStorage
  const inst1 = createInstance(sessionStore, localStore);
  inst1.fireReady();
  await inst1.mod.pollLive();
  await inst1.mod.pollHistory();
  eq('pollLive 写入 dae.indexRealtime', 'dae.indexRealtime' in sessionStore, true);
  eq('pollHistory 写入 dae.indexHistory', 'dae.indexHistory' in sessionStore, true);

  // 2. 刷新页面: 在任何 API 请求和 dae-status 之前, 首屏即同步恢复数值、范围控件与折线图
  const inst2 = createInstance(sessionStore, localStore);
  inst2.fireReady();
  eq('未触发任何 API 请求', [inst2.calls.apiJSON, inst2.calls.apiText], [0, 0]);
  eq('首屏恢复内存与连接数', [inst2.gid['v-rss'].textContent, String(inst2.gid['v-conn'].textContent)], ['68.0 MiB', '166']);
  eq('首屏恢复出口 RTT', inst2.gid['v-outbounds'].children.map(c => c.children[1].textContent), ['163ms', '251ms']);
  eq('首屏初始化时间范围与副标题', [inst2.gid['rangeWindow'].children.length > 0, inst2.gid['trendRangeMem'].textContent], [true, inst2.win.I18N.t('range.label', { range: inst2.win.I18N.t('range.30m') })]);
  eq('首屏画出内存趋势折线图', !!(inst2.gid['spark-mem'] && inst2.gid['spark-mem'].children.length > 0), true);
  eq('首屏显示趋势卡 (未隐藏)', inst2.gid['trendMemCard'].hidden, false);

  // 3. 范围不匹配时忽略历史快照
  const inst3 = createInstance(sessionStore, { 'dae.rangeWindow': '1h' });
  inst3.fireReady();
  eq('range 不匹配时跳过历史快照恢复', inst3.gid['spark-mem'] ? inst3.gid['spark-mem'].children.length : 0, 0);

  // 4. 过期实时快照 (>60s) 与过期历史快照 (>120s) 被忽略
  const staleStore = {
    'dae.indexRealtime': JSON.stringify({ ts: Date.now() - 61000, rt: sampleRealtime, up: 1, down: 2 }),
    'dae.indexHistory': JSON.stringify({ ts: Date.now() - 121000, range: '30m', blocks: JSON.parse(sessionStore['dae.indexHistory']).blocks }),
  };
  const inst4 = createInstance(staleStore, { 'dae.rangeWindow': '30m' });
  inst4.fireReady();
  eq('过期实时快照被忽略', [inst4.gid['v-rss'] ? inst4.gid['v-rss'].textContent : '', inst4.gid['v-conn'] ? inst4.gid['v-conn'].textContent : ''], ['', '']);
  eq('过期历史快照被忽略', inst4.gid['spark-mem'] ? inst4.gid['spark-mem'].children.length : 0, 0);

  // 5. dae-status needToken 清除快照
  const clearStore = Object.assign({}, sessionStore);
  const inst5 = createInstance(clearStore, localStore);
  inst5.doc.dispatchEvent(new inst5.win.CustomEvent('dae-status', { detail: { state: 'needToken' } }));
  eq('needToken 清除两份快照', ['dae.indexRealtime' in clearStore, 'dae.indexHistory' in clearStore], [false, false]);

  console.log(fail ? 'FAIL' : 'ok   全部通过');
  process.exit(fail ? 1 : 0);
})();
