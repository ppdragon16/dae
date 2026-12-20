// index 的迷你趋势图: 历史 -> 行 -> 速率 -> 用 chart.js 画三张图
const path = require('path');
const UI = path.join(__dirname, '..');
const fs = require('fs');

function el(tag) {
  const n = {
    tagName: tag, children: [], attrs: {}, style: {}, textContent: '', className: '', _html: '',
    _width: 300, _height: 120, hidden: false,
    setAttribute(k, v) { this.attrs[k] = v; }, getAttribute(k) { return this.attrs[k]; },
    appendChild(c) { this.children.push(c); return c; },
    get clientWidth() { return this._width; }, get clientHeight() { return this._height; },
    get parentElement() { return { clientWidth: this._width }; },
    set innerHTML(v) { if (v === '') this.children = []; this._html = v; },
    get innerHTML() { return this._html; },
    querySelector() { return el('span'); },
    addEventListener(_, fn) { this._click = fn; },
    classList: { add() {}, remove() {}, toggle() {}, contains() { return false; } },
  };
  Object.defineProperty(n, 'firstChild', { get() { return n.children[0] || null; } });
  return n;
}

const src = fs.readFileSync(UI + '/index.html', 'utf8');
const inline = [...src.matchAll(/<script(?![^>]*\bsrc=)[^>]*>([\s\S]*?)<\/script>/g)].map(m => m[1])[0];

const gid = {};
const document = {
  hidden: false,
  documentElement: { style: {}, setAttribute() {}, classList: { add() {}, remove() {} } },
  getElementById: id => (gid[id] = gid[id] || el('div')),
  createElement: el,
  createElementNS: (_, tag) => el(tag),
  addEventListener() {},
  body: el('body'),
  querySelector: () => null,
  querySelectorAll: () => [],
};
const store = {};
const localStorage = { getItem: k => (k in store ? store[k] : null), setItem: (k, v) => { store[k] = String(v); } };
const win = {
  document, localStorage, location: { pathname: '/ui/index.html', search: '', href: '' },
  navigator: { languages: ['zh-CN'] }, matchMedia: () => ({ matches: false, addEventListener() {} }),
  history: { replaceState() {} }, URLSearchParams, URL, addEventListener() {},
};
win.window = win;
for (const f of ['theme.js', 'i18n.js', 'chart.js']) {
  new Function('window','document','navigator','localStorage','location','history','URL','URLSearchParams','matchMedia',
    fs.readFileSync(UI + '/' + f, 'utf8'))(
    win, document, win.navigator, localStorage, win.location, win.history, URL, URLSearchParams, win.matchMedia);
}

const noop = () => {};
const fn = new Function('document','window','t','I18N','apiText','api','setInterval','clearInterval','console',
  'setTimeout','clearTimeout','localStorage','HIST','CHART','RANGE','PROM', inline + `
  return { rowsFromHistory, rowRate, renderTrends, fmtMemKb, setTrendRows: v => { trendRows = v; } };`);
const mod = fn(document, win, win.t, win.I18N, async () => '', async () => ({}), () => 0, noop, console,
  noop, noop, localStorage, win.HIST, win.CHART, win.RANGE, win.PROM);

let fail = 0;
const eq = (label, got, want) => {
  const ok = JSON.stringify(got) === JSON.stringify(want);
  if (!ok) fail++;
  console.log(`${ok ? 'ok  ' : 'FAIL'} ${label}: ${JSON.stringify(got)}${ok ? '' : ' want ' + JSON.stringify(want)}`);
};

// --- 历史 -> 行 (解析/聚合走 chart.js) ---
const text = [
  '#dae-metrics-history v1', '#schema 3',
  'dae_active_connections{a="1"}', 'dae_rss_kb', 'dae_traffic_up_bytes', '#samples',
  '1000 3 40000 1000', '1030 5 41000 4000',
  '#dae-metrics-history v1', '#schema 2',
  'dae_active_connections{a="1"}', 'dae_rss_kb', '#samples', '1060 7 42000',
].join('\n');
const blocks = win.HIST.blocks(text);
eq('块数', blocks.length, 2);
const rows = mod.rowsFromHistory(blocks);
eq('聚合行数', rows.length, 3);
eq('第三行缺流量列', rows[2], { t: 1060, rss: 42000, conn: 7, up: null, down: null });
eq('上行速率', mod.rowRate(rows, 'up'), [{ t: 1030, v: 100 }]);

// rss=0 表示采样器还没发布, 当作缺省
const zero = mod.rowsFromHistory(win.HIST.blocks(
  ['#schema 2', 'dae_rss_kb', 'dae_active_connections{a="1"}', '#samples', '2000 0 1', '2030 41000 2'].join('\n')));
eq('rss=0 当作缺省', zero[0].rss, null);

// --- 三张图都用 chart.js 画 (需要两个以上采样点才有速率) ---
const full = [
  '#schema 4', 'dae_rss_kb', 'dae_active_connections{a="1"}',
  'dae_traffic_up_bytes', 'dae_traffic_down_bytes', '#samples',
  '1000 40000 3 1000 2000', '1030 41000 5 4000 5000', '1060 42000 7 7000 9000',
].join('\n');
mod.renderTrends(mod.rowsFromHistory(win.HIST.blocks(full)));
eq('有数据时显示三张趋势卡片', ['trendMemCard', 'trendConnCard', 'trendTrafficCard'].map(id => gid[id].hidden),
   [false, false, false]);
eq('内存图有内容', gid['spark-mem'].children.length > 0, true);
eq('连接图有内容', gid['spark-conn'].children.length > 0, true);
eq('流量图两条线 (面积+描边+点 各 2)', gid['spark-traffic'].children.filter(c => c.tagName === 'path').length, 4);
const memLabels = gid['spark-mem'].children.filter(c => c.tagName === 'text').slice(0, 3).map(t => t.textContent);
// 纵轴刻度与当前值都用二进制单位 (KiB/MiB/GiB), 与其它面板一致
eq('内存轴用二进制单位', memLabels.every(s => /(KiB|MiB|GiB)$/.test(s)), true);
eq('当前内存值', gid['now-mem'].textContent, '41.0 MiB');
eq('当前连接数', gid['now-conn'].textContent, '7');
eq('当前速率含上下行', /↑/.test(gid['now-traffic'].textContent) && /↓/.test(gid['now-traffic'].textContent), true);

// 数据不足时隐藏三张趋势卡片
mod.renderTrends([{ t: 1, rss: 1, conn: 1, up: 1, down: 1 }]);
eq('数据不足时隐藏趋势卡片', ['trendMemCard', 'trendConnCard', 'trendTrafficCard'].map(id => gid[id].hidden),
   [true, true, true]);

// 格式化
// 趋势纵轴的值是 KB, 格式化后与其它面板同一套二进制单位
eq('fmtMemKb 小值', mod.fmtMemKb(820), '820 KiB');
eq('fmtMemKb 大值', mod.fmtMemKb(46080), '45.0 MiB');

// 趋势卡在并排行里撑满行高: 卡片是 flex 列, 折线图 flex:1 (另一张卡更高时图跟着长高)
{
  const html = fs.readFileSync(UI + '/index.html', 'utf8');
  const svgRule = (html.match(/\.trend-card svg\s*\{[^}]*\}/) || [''])[0];
  eq('趋势卡是 flex 列 + 图 flex-grow (基准 120px 高, 撑开时才长高)',
     /\.trend-card\s*\{[^}]*display:\s*flex[^}]*flex-direction:\s*column/.test(html) &&
     /flex:\s*1 1 auto/.test(svgRule) && /min-height:\s*120px/.test(svgRule) &&
     /[^-]height:\s*120px/.test(svgRule), true);
  const dnsRule = (html.match(/\.dns-card svg\s*\{[^}]*\}/) || [''])[0];
  eq('出口时延/曲线卡的图也给定高度 (全宽时不按 viewBox 宽高比拉高)',
     /flex:\s*1 1 auto/.test(dnsRule) && /[^-]height:\s*120px/.test(dnsRule), true);
}

console.log(fail ? 'FAIL' : 'ok   全部通过');
process.exit(fail ? 1 : 0);
