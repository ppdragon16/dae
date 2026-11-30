// index 的流量趋势图例: 隐藏上行后只剩一条线, 当前值只显示下行
const path = require('path');
const UI = path.join(__dirname, '..');

const fs = require('fs');
function el(tag) {
  const n = {
    tagName: tag, children: [], attrs: {}, style: {}, textContent: '', className: '', _html: '',
    _width: 500, _height: 120,
    setAttribute(k, v) { this.attrs[k] = v; }, getAttribute(k) { return this.attrs[k]; },
    appendChild(c) { this.children.push(c); return c; },
    insertBefore(c) { this.children.unshift(c); return c; },
    get clientWidth() { return this._width; }, get clientHeight() { return this._height; },
    get parentElement() { return { clientWidth: this._width }; },
    set innerHTML(v) { if (v === '') { this.children = []; } this._html = v; },
    get innerHTML() { return this._html; },
    querySelector() { return this._q || (this._q = el('span')); },
    querySelectorAll() { return []; },
    addEventListener(_, fn) { this._click = fn; },
    classList: { add() {}, remove() {}, toggle() {}, contains() { return false; } },
  };
  return n;
}
const gid = {};
const doc = {
  hidden: false,
  documentElement: { style: {}, setAttribute() {}, classList: { add() {}, remove() {} } },
  getElementById: id => (gid[id] = gid[id] || el('div')),
  createElement: el,
  createElementNS: (_, t) => el(t),
  addEventListener() {}, body: el('body'),
  querySelector: () => null,
  querySelectorAll: () => [],
};
const store = {};
const localStorage = { getItem: k => store[k] ?? null, setItem: (k, v) => { store[k] = v; } };
const win = {
  document: doc, localStorage,
  location: { pathname: '/ui/', search: '', href: '', reload() {} },
  navigator: { languages: ['zh-CN'] },
  matchMedia: () => ({ matches: false, addEventListener() {} }),
  history: { replaceState() {} },
  URLSearchParams, URL,
};
win.window = win;
for (const f of ['theme.js', 'i18n.js', 'chart.js']) {
  new Function('window','document','navigator','localStorage','location','history','URL','URLSearchParams','matchMedia',
    fs.readFileSync(UI + '/' + f, 'utf8'))(
    win, doc, win.navigator, localStorage, win.location, win.history, URL, URLSearchParams, win.matchMedia);
}
const src = fs.readFileSync(UI + '/index.html', 'utf8');
const inline = [...src.matchAll(/<script(?![^>]*\bsrc=)[^>]*>([\s\S]*?)<\/script>/g)].map(m => m[1])[0];
const fn = new Function('window','document','t','I18N','CHART','HIST','RANGE','NAV','THEME','PROM','apiText','api',
  'setInterval','clearInterval','console','setTimeout','clearTimeout','localStorage',
  inline + `return { renderTrends, initLogToggle, hidden: () => trendHidden };`);
const mod = fn(win, doc, (k, v) => win.I18N.t(k, v), win.I18N, win.CHART, win.HIST, win.RANGE, win.NAV, win.THEME, win.PROM,
  async () => '', async () => ({}), () => 0, () => {}, console, () => {}, () => {}, localStorage);

let fail = 0;
const eq = (label, got, want) => {
  const ok = JSON.stringify(got) === JSON.stringify(want);
  if (!ok) fail++;
  console.log(`${ok ? 'ok  ' : 'FAIL'} ${label}: ${JSON.stringify(got)}${ok ? '' : ' want ' + JSON.stringify(want)}`);
};

const rows = [];
for (let i = 0; i < 5; i++) {
  rows.push({ t: 1000 + i * 30, rss: 40000 + i, conn: 10 + i, up: 1000 + i * 100, down: 5000 + i * 200, dns: 100 + i });
}
mod.renderTrends(rows);
const traffic = gid['spark-traffic'];
const legend = gid['legend-traffic'];
eq('图例 2 项', legend.children.length, 2);
eq('初始两条线(面积+描边=4 path)', traffic.children.filter(c => c.tagName === 'path').length, 4);
eq('初始当前值含上下行', /↑.*↓/.test(gid['now-traffic'].textContent), true);

legend.children[0]._click(); // 隐藏上行
eq('隐藏 up', mod.hidden().up, true);
eq('只剩一条线', traffic.children.filter(c => c.tagName === 'path').length, 2);
eq('当前值只剩下行', /^↓/.test(gid['now-traffic'].textContent), true);
eq('图例第一项带 off', /\boff\b/.test(gid['legend-traffic'].children[0].className), true);

gid['legend-traffic'].children[1]._click(); // 再隐藏下行
eq('全部隐藏后无 path', traffic.children.filter(c => c.tagName === 'path').length, 0);
eq('全部隐藏后当前值为空', gid['now-traffic'].textContent, '');

gid['legend-traffic'].children[0]._click(); // 恢复上行
eq('恢复一条线', traffic.children.filter(c => c.tagName === 'path').length, 2);

// ---- 流量趋势的对数开关 (与流量面板共享偏好) ----
gid['logToggle'] = el('input');
store['dae.logTraffic'] = '1';
mod.initLogToggle();
eq('开关初始勾选 (默认对数)', gid['logToggle'].checked, true);
mod.renderTrends(rows);
const logLines = traffic.children.filter(c => c.tagName === 'line').length;

gid['logToggle'].checked = false;
gid['logToggle'].onchange();
eq('取消勾选写入偏好', [win.CHART.logPref(), store['dae.logTraffic']], [false, '0']);
const linLines = traffic.children.filter(c => c.tagName === 'line').length;
// 这份数据的速率约 3~10 /s: 对数档 1/2/5/10 四条网格, 线性三条
eq('立即改成线性刻度', [logLines, linLines], [4, 3]);

gid['logToggle'].checked = true;
gid['logToggle'].onchange();
eq('再勾选回对数', [win.CHART.logPref(), traffic.children.filter(c => c.tagName === 'line').length], [true, 4]);

console.log(fail ? 'FAIL' : 'ok   全部通过');
process.exit(fail ? 1 : 0);
