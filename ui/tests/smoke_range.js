// 唯一的窗口控件: 三个取数函数都用同一个窗口, 标签同步, 高亮唯一
const path = require('path');
const UI = path.join(__dirname, '..');

const fs = require('fs');
function el(tag) {
  const n = {
    tagName: tag, children: [], attrs: {}, style: {}, textContent: '', _html: '', _width: 300, _height: 150,
    setAttribute(k, v) { this.attrs[k] = v; }, getAttribute(k) { return this.attrs[k]; },
    appendChild(c) { this.children.push(c); return c; },
    removeChild(c) { this.children = this.children.filter(x => x !== c); },
    get clientWidth() { return this._width; }, get clientHeight() { return this._height; },
    get parentElement() { return { clientWidth: this._width }; },
    set innerHTML(v) { if (v === '') { this.children = []; this._html = ''; } this._html = v; },
    get innerHTML() { return this._html; },
    querySelector() { return el('span'); },
    addEventListener(_, fn) { this._click = fn; },
    classList: { _s: new Set(), add(c) { this._s.add(c); }, toggle(c, on) { on ? this._s.add(c) : this._s.delete(c); }, contains(c) { return this._s.has(c); } },
  };
  Object.defineProperty(n, 'firstChild', { get() { return this.children[0] || null; } });
  return n;
}
const src = fs.readFileSync(UI + '/index.html', 'utf8');
const inline = [...src.matchAll(/<script(?![^>]*\bsrc=)[^>]*>([\s\S]*?)<\/script>/g)].map(m => m[1])[0];

// 控件按钮
const buttons = ['10m', '1h', '6h'].map(w => { const b = el('button'); b.dataset = { window: w }; return b; });
const gid = {};
const urls = [];
const document = {
  hidden: false,
  documentElement: { style: {}, setAttribute() {}, classList: { add() {}, remove() {}, toggle() {} } },
  getElementById: id => (gid[id] = gid[id] || el('div')),
  createElement: el, createElementNS: (_, tag) => el(tag),
  addEventListener() {}, body: el('body'),
  querySelector: () => null,
  querySelectorAll: sel => (sel === '#rangeWindow button' ? buttons : []),
};
const noop = () => {};
const store = {};
const localStorage = { getItem: k => store[k] ?? null, setItem: (k, v) => { store[k] = v; } };
const apiText = async url => { urls.push(url); return ''; };
// 先加载主题与词典, 拿到真实的 t()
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
  const code = fs.readFileSync(UI + '/' + f, 'utf8');
  new Function('window','document','navigator','localStorage','location','history','URL','URLSearchParams','matchMedia', code)(
    winForI18n, document, winForI18n.navigator, localStorage, winForI18n.location,
    winForI18n.history, URL, URLSearchParams, winForI18n.matchMedia);
}
const realT = (k, vars) => winForI18n.I18N.t(k, vars);
const fn = new Function('document','window','t','I18N','apiText','api','setInterval','clearInterval','console',
  'setTimeout','clearTimeout','localStorage','HIST','CHART','RANGE', inline + `
  return { startPie, startTrends, RANGE, current: () => RANGE.current };`);
const mod = fn(document, winForI18n, realT, winForI18n.I18N, apiText, async () => ({}), () => 0, noop, console,
  noop, noop, localStorage, winForI18n.HIST, winForI18n.CHART, winForI18n.RANGE);

let fail = 0;
const eq = (label, got, want) => {
  const ok = JSON.stringify(got) === JSON.stringify(want);
  if (!ok) fail++;
  console.log(`${ok ? 'ok  ' : 'FAIL'} ${label}: ${JSON.stringify(got)}${ok ? '' : ' want ' + JSON.stringify(want)}`);
};

(async () => {
  // 先开趋势(它会立刻取数), 再开饼图 —— 正是线上出现 window=null 的顺序
  mod.startTrends();
  mod.startPie();
  await new Promise(r => setTimeout(r, 0));

  eq('默认窗口 1h', mod.current(), '1h');
  eq('先取数也不会发出 window=null', urls.some(u => /window=null/.test(u)), false);
  eq('三个请求都用 1h', urls.map(u => /window=([^&]+)/.exec(u)[1]), ['1h', '1h', '1h']);
  eq('饼图标题范围', gid['pieRange'].textContent, '最近 1 小时 · 上下行合计');
  eq('DNS 范围', gid['dnsRange'].textContent, '最近 1 小时');
  eq('趋势范围', gid['trendRange'].textContent, '最近 1 小时');
  eq('高亮唯一且是 1h', buttons.map(b => b.classList.contains('on')), [false, true, false]);
  eq('同一控件绑定了事件', buttons.every(b => typeof b._click === 'function'), true);

  // 切到 10m: 三个图一起请求, 状态持久化
  urls.length = 0;
  buttons[0]._click();
  await new Promise(r => setTimeout(r, 0));
  eq('切换后窗口 10m', mod.current(), '10m');
  eq('切换后三个请求都是 10m', urls.map(u => /window=([^&]+)/.exec(u)[1]), ['10m', '10m', '10m']);
  eq('持久化到 localStorage', store['dae.rangeWindow'], '10m');
  eq('标签随之更新', [gid['pieRange'].textContent, gid['dnsRange'].textContent, gid['trendRange'].textContent],
     ['最近 10 分钟 · 上下行合计', '最近 10 分钟', '最近 10 分钟']);
  eq('高亮切到 10m', buttons.map(b => b.classList.contains('on')), [true, false, false]);

  console.log(fail ? 'FAIL' : 'ok   全部通过');
  process.exit(fail ? 1 : 0);
})();
