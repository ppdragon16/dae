// dae_log: 真实启动一遍页面脚本 (DOMContentLoaded 里全部逻辑), 走首屏取数 + 渲染。
// 这是为了抓住"删代码时顺手删掉了某个 const/函数"这类只有运行时才暴露的错误。
const path = require('path');
const fs = require('fs');
const UI = path.join(__dirname, '..');

function el(tag) {
  const n = {
    tagName: tag, children: [], attrs: {}, style: {}, textContent: '', className: '', id: '', value: '',
    checked: false, disabled: false, dataset: {}, _html: '',
    classList: { _s: new Set(), add(c) { this._s.add(c); }, remove(c) { this._s.delete(c); },
                 toggle(c, on) { on === undefined ? (this._s.has(c) ? this._s.delete(c) : this._s.add(c)) : (on ? this._s.add(c) : this._s.delete(c)); },
                 contains(c) { return this._s.has(c); } },
    setAttribute(k, v) { this.attrs[k] = v; }, getAttribute(k) { return this.attrs[k]; },
    appendChild(c) { c._parent = n; c.parentNode = n; n.children.push(c); return c; },
    removeChild(c) { c.parentNode = null; n.children = n.children.filter(x => x !== c); },
    remove() { if (n._parent) n._parent.removeChild(n); },
    querySelector() { return el('span'); }, querySelectorAll: () => [],
    addEventListener(ev, fn) { (n._ev = n._ev || {})[ev] = fn; },
    getBoundingClientRect() { return { top: 0, left: 0, right: 0, bottom: 0, width: 0, height: 0 }; },
    insertAdjacentHTML() {},
  };
  Object.defineProperty(n, 'innerHTML', {
    get() { return n._html; },
    set(v) { n._html = v; if (v === '') { n.children = []; } },
  });
  return n;
}

const byId = {};
const doc = {
  hidden: false,
  documentElement: { style: {}, setAttribute() {}, classList: { add() {}, remove() {} } },
  body: el('body'), head: el('head'),
  getElementById: id => (byId[id] = byId[id] || el('div')),
  createElement: el, createElementNS: (_, t) => el(t), createTextNode: t => ({ textContent: t }),
  addEventListener(ev, fn) { (doc._ev = doc._ev || {})[ev] = fn; },
  querySelector: () => null, querySelectorAll: () => [], scrollTo() {},
};
byId['body'] = el('div');
byId['page-size'] = el('select');
byId['page-size'].value = '100';

const win = {
  document: doc, localStorage: { getItem: () => null, setItem() {} },
  location: { pathname: '/ui/dae_log.html', search: '', href: '', hash: '' },
  navigator: { languages: ['zh-CN'] }, matchMedia: () => ({ matches: false, addEventListener() {} }),
  history: { replaceState() {} }, URLSearchParams, URL,
  addEventListener() {}, removeEventListener() {}, setTimeout, clearTimeout, setInterval: () => 0,
  performance: { now: () => 0 }, pageXOffset: 0, pageYOffset: 0, innerWidth: 1200, innerHeight: 800,
};
win.window = win;

// 浏览器里这些脚本共用一个全局作用域: 在测试里也拼成同一个函数体, 页面代码
// 才能看到 api.js 里的 clientLabel/attachSrcCell 等 (否则会像真实环境一样报错)。
const shared = ['theme.js', 'i18n.js', 'api.js']
  .map(f => fs.readFileSync(UI + '/' + f, 'utf8')).join('\n;\n');
// i18n.js / theme.js 是 IIFE, 把东西挂在 window 上; 浏览器里 window 就是全局,
// 测试里要显式把它们接成本地名字, 页面代码才能像真实环境那样直接用。
const prelude = `
const I18N = window.I18N;
const t = window.t ? window.t : (k) => k;
const CHART = window.CHART || {};
const RANGE = window.RANGE;
const THEME = window.THEME;
const NAV = window.NAV;
`;

const LINES = [
  'time="Dec 02 13:02:25" level=info msg="[TCP4] 192.168.16.180:31043 <-> example.com:443" network=tcp4 mac="c0:1c:6a:79:06:11" outbound=mix policy=p dialer=d',
  'time="Dec 02 13:02:24" level=info msg="[DNS] 192.168.16.180:5353 <-> 1.1.1.1:53" network=udp4 mac="c0:1c:6a:79:06:11" outbound=mix policy=p dialer=d',
  'time="Dec 02 13:02:23" level=info msg="[TCP4] 192.168.16.180:31040 <-> 8.8.8.8:443" network=tcp4 mac="c0:1c:6a:79:06:11" outbound=mix policy=p dialer=d',
  'time="Dec 02 13:02:22" level=info msg="Group re-selects dialer" dialer=d group=g',
];
const urls = [];
// api.js 用全局 fetch (ensureSession 先探 /api/status); Node 的 fetch 不接受相对路径
const fetchStub = async (url) => {
  const u = String(url);
  if (u.includes('/api/status')) return { ok: true, status: 200, json: async () => ({ ok: true }) };
  urls.push(u);
  const matches = LINES.filter(l => l.includes('<->'));
  return { ok: true, status: 200, text: async () => matches.join('\n') + '\n', headers: { get: () => String(matches.length) } };
};
const api = async (url) => fetchStub(url);
const apiStream = () => ({ close() {} });

const src = fs.readFileSync(UI + '/dae_log.html', 'utf8');
const inline = [...src.matchAll(/<script(?![^>]*\bsrc=)[^>]*>([\s\S]*?)<\/script>/g)].map(m => m[1])[0];
const fn = new Function('window','document','api','apiJSON','apiStream','fetch','localStorage','navigator',
  'history','location','URL','URLSearchParams','matchMedia','setTimeout','clearTimeout','setInterval','console',
  shared + '\n;\n' + prelude + inline);
fn(win, doc, api, async () => ({}), apiStream, fetchStub, win.localStorage, win.navigator,
  win.history, win.location, URL, URLSearchParams, win.matchMedia,
  (f) => setTimeout(f, 0), clearTimeout, () => 0, console);

let fail = 0;
const eq = (label, got, want) => {
  const ok = JSON.stringify(got) === JSON.stringify(want);
  if (!ok) fail++;
  console.log(`${ok ? 'ok  ' : 'FAIL'} ${label}: ${JSON.stringify(got)}${ok ? '' : ' want ' + JSON.stringify(want)}`);
};

(async () => {
  // 触发页面启动
  doc._ev.DOMContentLoaded && doc._ev.DOMContentLoaded();
  await new Promise(r => setTimeout(r, 30));

  eq('首屏取数用了 per_page=500', /per_page=500/.test(urls[0] || ''), true);
  // 只渲染 <-> 行 (诊断行由服务端过滤; 这里客户端解析器也要求箭头)
  const rows = byId['table-body'].children;
  eq('渲染出 3 行连接', rows.length, 3);
  const text = rows.map(tr => tr.children.map(td => td.textContent || '').join(' ')).join('\n');
  eq('dst 是域名', /example\.com:443/.test(text), true);
  eq('没有诊断行', /re-selects/.test(text), false);
  // dst: 只有"非 DNS 行的 IP"才可点反查 (表格是新的在上, 按 dst 文本定位更稳)
  const dstCellOf = (needle) => {
    const tr = rows.find(r => (r.children[2].textContent || '').includes(needle));
    return tr ? tr.children[2] : null;
  };
  const clickable = (needle) => !!(dstCellOf(needle) && dstCellOf(needle).classList.contains('lookup-cell'));
  eq('域名不反查', clickable('example.com'), false);
  eq('DNS 行不反查', clickable('1.1.1.1'), false);
  eq('普通 IP 可反查', clickable('8.8.8.8'), true);

  // popup: 点 src -> 打开; 跟随刷新 (重画表格) -> 不关; 再点同一格 -> 关
  const srcCell = rows[0].children[1];
  srcCell._ev.click({ stopPropagation() {} });
  eq('点 src 打开了 popup', !!(doc.body.children || []).find(c => c.id === 'client-popup'), true);
  // 模拟 follow 刷新: 重新取数并重画
  await api('/api/log/events?q=%3C-%3E&per_page=500&page=1');
  byId['search-input']._ev.input();
  await new Promise(r => setTimeout(r, 10));
  eq('重画后 popup 还在', !!(doc.body.children || []).find(c => c.id === 'client-popup'), true);
  const currentSrcCell = byId['table-body'].children[0].children[1];
  currentSrcCell._ev.click({ stopPropagation() {} });   // 新单元格, 先关旧的再开新的
  eq('新单元格再点仍只有一个 popup', (doc.body.children || []).filter(c => c.id === 'client-popup').length, 1);

  // 错误区不该出现 (PER_PAGE 之类未定义会走到这里)
  eq('没有错误提示', byId['error-section'].classList.contains('hidden'), true);

  console.log(fail ? 'FAIL' : 'ok   全部通过');
  process.exit(fail ? 1 : 0);
})();
