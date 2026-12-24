// 唯一的时间范围控件: 三个取数函数都用同一个窗口, 标签同步, 下拉只有一项选中
const path = require('path');
const UI = path.join(__dirname, '..');

const fs = require('fs');
function el(tag) {
  const n = {
    tagName: tag, children: [], attrs: {}, style: {}, textContent: '', className: '', _html: '',
    _width: 300, _height: 150, hidden: false, tabIndex: 0,
    setAttribute(k, v) { this.attrs[k] = v; }, getAttribute(k) { return this.attrs[k]; },
    removeAttribute(k) { delete this.attrs[k]; }, focus() {},
    appendChild(c) { this.children.push(c); return c; },
    removeChild(c) { this.children = this.children.filter(x => x !== c); },
    get clientWidth() { return this._width; }, get clientHeight() { return this._height; },
    get parentElement() { return { clientWidth: this._width }; },
    set innerHTML(v) { if (v === '') { this.children = []; this._html = ''; } this._html = v; },
    get innerHTML() { return this._html; },
    querySelector(sel) {
      if (sel === 'button[data-window]') return this.children.find(c => c.getAttribute('data-window'));
      return el('span');
    },
    querySelectorAll(sel) {
      if (sel === 'button[data-window]') return this.children.filter(c => c.getAttribute && c.getAttribute('data-window'));
      return [];
    },
    addEventListener(ev, fn) { this._handlers = this._handlers || {}; this._handlers[ev] = fn; this._click = fn; },
    removeEventListener() {},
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

const gid = {};
const urls = [];
const document = {
  hidden: false,
  head: el('head'),
  activeElement: null,
  documentElement: { style: {}, setAttribute() {}, classList: { add() {}, remove() {}, toggle() {} } },
  getElementById: id => (gid[id] = gid[id] || el('div')),
  createElement: el, createElementNS: (_, tag) => el(tag),
  addEventListener() {}, removeEventListener() {}, body: el('body'),
  querySelector: () => null, querySelectorAll: () => [],
};
const noop = () => {};
const store = {};
const localStorage = { getItem: k => store[k] ?? null, setItem: (k, v) => { store[k] = String(v); } };
const apiText = async url => { urls.push(url); return ''; };
const winForI18n = {
  document, localStorage,
  location: { pathname: '/ui/', search: '', href: '', reload() {} },
  navigator: { languages: ['zh-CN'] },
  matchMedia: () => ({ matches: false, addEventListener() {} }),
  history: { replaceState() {} },
  URLSearchParams, URL,
  addEventListener() {},   // startTrends 绑 resize
};
winForI18n.window = winForI18n;
for (const f of ['theme.js', 'i18n.js', 'chart.js']) {
  new Function('window','document','navigator','localStorage','location','history','URL','URLSearchParams','matchMedia',
    fs.readFileSync(UI + '/' + f, 'utf8'))(
    winForI18n, document, winForI18n.navigator, localStorage, winForI18n.location,
    winForI18n.history, URL, URLSearchParams, winForI18n.matchMedia);
}
const realT = (k, vars) => winForI18n.I18N.t(k, vars);
const fn = new Function('document','window','t','I18N','apiText','api','setInterval','clearInterval','console',
  'setTimeout','clearTimeout','localStorage','HIST','CHART','RANGE','PROM', inline + `
  return { startHistory, RANGE, current: () => RANGE.current };`);
const mod = fn(document, winForI18n, realT, winForI18n.I18N, apiText, async () => ({}), () => 0, noop, console,
  noop, noop, localStorage, winForI18n.HIST, winForI18n.CHART, winForI18n.RANGE, winForI18n.PROM);

let fail = 0;
const eq = (label, got, want) => {
  const ok = JSON.stringify(got) === JSON.stringify(want);
  if (!ok) fail++;
  console.log(`${ok ? 'ok  ' : 'FAIL'} ${label}: ${JSON.stringify(got)}${ok ? '' : ' want ' + JSON.stringify(want)}`);
};

(async () => {
  // 历史图共用一个 15s 的轮询 (一次请求带全部指标)
  mod.startHistory();
  await new Promise(r => setTimeout(r, 0));

  const box = gid['rangeWindow'];
  const btn = box.children.find(c => c.className === 'range-dd-btn');
  const menu = box.children.find(c => c.className === 'range-dd-menu');

  eq('默认窗口 1h', mod.current(), '1h');
  eq('先取数也不会发出 window=null', urls.some(u => /window=null/.test(u)), false);
  eq('一个请求用 1h', urls.map(u => /window=([^&]+)/.exec(u)[1]), ['1h']);
  eq('合并后的 names 一次带齐', /names=dae_rss_kb,dae_active_connections,dae_traffic_up_bytes,dae_traffic_down_bytes,dae_traffic_bytes,dae_check_latency,dae_dialer_select_index/.test(urls[0]), true);
  eq('饼图标题范围 (不再带 up+down)', gid['pieRange'].textContent, '最近 1 小时');
  eq('出口时延范围', gid['outLatRange'].textContent, '最近 1 小时');
  eq('趋势范围 (三张趋势卡各一份)', ['trendRangeMem', 'trendRangeConn', 'trendRangeTraffic'].map(id => gid[id].textContent),
     ['最近 1 小时', '最近 1 小时', '最近 1 小时']);
  eq('按钮文案 = 当前范围', btn.children[1].textContent, '最近 1 小时');
  eq('最大到 48h', winForI18n.RANGE.windows[winForI18n.RANGE.windows.length - 1], '48h');
  eq('选中项唯一', menu.children.map(o => o.getAttribute('aria-selected')),
     ['false', 'false', 'false', 'true', 'false', 'false', 'false', 'false', 'false']);
  eq('菜单默认收起', menu.hidden, true);
  eq('选项文案与按钮一致', menu.children.map(o => o.textContent),
     ['最近 5 分钟', '最近 15 分钟', '最近 30 分钟', '最近 1 小时', '最近 3 小时', '最近 6 小时', '最近 12 小时', '最近 24 小时', '最近 48 小时']);

  // 打开下拉, 选 30 分钟: 三个图一起请求, 状态持久化
  btn._handlers.click({ stopPropagation() {} });
  eq('点按钮展开', [menu.hidden, btn.getAttribute('aria-expanded')], [false, 'true']);
  urls.length = 0;
  const opt30 = menu.children.find(o => o.getAttribute('data-window') === '30m');
  menu._handlers.click({ stopPropagation() {}, target: { closest: () => opt30 } });
  await new Promise(r => setTimeout(r, 0));

  eq('切换后窗口 30m', mod.current(), '30m');
  eq('切换后一个请求 30m', urls.map(u => /window=([^&]+)/.exec(u)[1]), ['30m']);
  eq('持久化到 localStorage', store['dae.rangeWindow'], '30m');
  eq('选完自动收起', menu.hidden, true);
  eq('按钮文案跟随', btn.children[1].textContent, '最近 30 分钟');
  eq('标签随之更新', [gid['pieRange'].textContent, gid['outLatRange'].textContent,
     gid['trendRangeMem'].textContent, gid['trendRangeConn'].textContent, gid['trendRangeTraffic'].textContent],
     ['最近 30 分钟', '最近 30 分钟', '最近 30 分钟', '最近 30 分钟', '最近 30 分钟']);
  eq('选中项切到 30m', menu.children.map(o => o.getAttribute('aria-selected')),
     ['false', 'false', 'true', 'false', 'false', 'false', 'false', 'false', 'false']);

  // 24h 也能选 (服务端上限)
  urls.length = 0;
  const opt24 = menu.children.find(o => o.getAttribute('data-window') === '24h');
  menu._handlers.click({ stopPropagation() {}, target: { closest: () => opt24 } });
  await new Promise(r => setTimeout(r, 0));
  eq('切到 24h', mod.current(), '24h');
  eq('24h 请求用 window=24h', urls.every(u => /window=24h/.test(u)), true);

  // Escape 关闭
  btn._handlers.click({ stopPropagation() {} });
  menu._handlers.keydown({ key: 'Escape', preventDefault() {} });
  eq('Escape 关闭', menu.hidden, true);

  console.log(fail ? 'FAIL' : 'ok   全部通过');
  process.exit(fail ? 1 : 0);
})();
