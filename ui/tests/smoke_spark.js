// 跑 index.html 里的图表代码: 多 schema 块解析、聚合、速率、坐标轴
const path = require('path');
const UI = path.join(__dirname, '..');

const fs = require('fs');

function el(tag) {
  const n = {
    tagName: tag, children: [], attrs: {}, style: {}, textContent: '',
    _width: 320,
    setAttribute(k, v) { this.attrs[k] = v; },
    getAttribute(k) { return this.attrs[k]; },
    appendChild(c) { this.children.push(c); return c; },
    removeChild(c) { this.children = this.children.filter(x => x !== c); },
    get clientWidth() { return this._width; },
    get parentElement() { return { clientWidth: this._width }; },
    set innerHTML(v) { if (v === '') this.children = []; this._html = v; },
    get innerHTML() { return this._html || ''; },
    addEventListener() {}, classList: { add() {}, toggle() {}, remove() {} },
  };
  Object.defineProperty(n, 'firstChild', { get() { return this.children[0] || null; } });
  return n;
}

const src = fs.readFileSync(UI + '/index.html', 'utf8');
const inline = [...src.matchAll(/<script(?![^>]*\bsrc=)[^>]*>([\s\S]*?)<\/script>/g)].map(m => m[1])[0];

const gid = {};
const document = {
  hidden: false,
  getElementById: id => (gid[id] = gid[id] || el('div')),
  createElement: el,
  createElementNS: (_, tag) => el(tag),
  addEventListener() {},
  body: el('body'),
};
const t = k => k;
const I18N = { apply() {}, withLang: x => x };
const apiText = async () => '';
const api = async () => ({});
const noop = () => {};
const localStorage = { getItem: () => null, setItem() {} };
document.querySelectorAll = () => [];
const win = { document, addEventListener() {}, location: {} };

const fn = new Function('document', 'window', 't', 'I18N', 'apiText', 'api', 'setInterval', 'clearInterval', 'console', 'setTimeout', 'clearTimeout', 'localStorage', inline + `
  return { parseHistoryBlocks, aggregateHistory, rateSeries, drawChart, renderTrends, fmtMemKb, fmtRate, hhmm };
`);
const mod = fn(document, win, t, I18N, apiText, api, () => 0, noop, console, noop, noop, localStorage);

let fail = 0;
const eq = (label, got, want) => {
  const ok = JSON.stringify(got) === JSON.stringify(want);
  if (!ok) fail++;
  console.log(`${ok ? 'ok  ' : 'FAIL'} ${label}: ${JSON.stringify(got)}${ok ? '' : ' want ' + JSON.stringify(want)}`);
};

// --- 解析 / 聚合 / 速率（与上轮相同，回归用）---
const text = [
  '#dae-metrics-history v1', '#schema 3',
  'dae_active_connections{a="1"}', 'dae_rss_kb', 'dae_traffic_up_bytes', '#samples',
  '1000 3 40000 1000', '1030 5 41000 4000',
  '#dae-metrics-history v1', '#schema 2',
  'dae_active_connections{a="1"}', 'dae_rss_kb', '#samples', '1060 7 42000',
].join('\n');
const blocks = mod.parseHistoryBlocks(text);
eq('块数', blocks.length, 2);
const rows = mod.aggregateHistory(blocks);
eq('聚合行数', rows.length, 3);
eq('第三行缺流量列', rows[2], { t: 1060, rss: 42000, conn: 7, up: null, down: null, dns: null });
eq('上行速率', mod.rateSeries(rows, 'up'), [{ t: 1030, v: 100 }]);
const zero = mod.aggregateHistory(mod.parseHistoryBlocks(
  ['#schema 2', 'dae_rss_kb', 'dae_active_connections{a="1"}', '#samples', '2000 0 1', '2030 41000 2'].join('\n')));
eq('rss=0 当作缺省', zero[0].rss, null);

// --- 坐标轴 ---
const svg = el('svg');
const okDraw = mod.drawChart(svg, [{ points: [{ t: 1000, v: 40000 }, { t: 1030, v: 42000 }], color: 'red' }], mod.fmtMemKb, false);
eq('绘制成功', okDraw, true);
eq('viewBox 跟随宽度', svg.attrs.viewBox, '0 0 320 120');
const texts = svg.children.filter(c => c.tagName === 'text');
eq('文字元素数(3 纵轴 + 3 时间轴)', texts.length, 6);
const yLabels = texts.slice(0, 3).map(t => t.textContent);
eq('纵轴标签是 MB 格式', yLabels.every(s => /MB$|KB$/.test(s)), true);
const xLabels = texts.slice(3).map(t => t.textContent);
eq('时间轴是 HH:MM', xLabels.every(s => /^\d\d:\d\d$/.test(s)), true);
eq('网格线 3 条', svg.children.filter(c => c.tagName === 'line').length, 3);
eq('两系列: 2 area + 2 line + 2 dot = 6', (() => {
  const s2 = el('svg');
  mod.drawChart(s2, [
    { points: [{ t: 1000, v: 10 }, { t: 1030, v: 40 }], color: 'blue' },
    { points: [{ t: 1000, v: 30 }, { t: 1030, v: 20 }], color: 'green' },
  ], mod.fmtRate, true);
  return s2.children.filter(c => c.tagName !== 'line' && c.tagName !== 'text').length;
})(), 6);

// 纵轴从 0 开始时第一根网格应该落在 0
const zeroChart = el('svg');
mod.drawChart(zeroChart, [{ points: [{ t: 1, v: 5 }, { t: 2, v: 15 }], color: 'red' }], (v => String(Math.round(v))), true);
const zeroLabels = zeroChart.children.filter(c => c.tagName === 'text').slice(0, 3).map(t => t.textContent);
eq('zeroBased 底部刻度为 0', zeroLabels[0], '0');

// 单点不画
const one = el('svg');
eq('单点不画', mod.drawChart(one, [{ points: [{ t: 1, v: 1 }], color: 'red' }], (v => String(Math.round(v))), true), false);

// 格式化
eq('fmtMemKb 小值', mod.fmtMemKb(820), '820 KB');
eq('fmtMemKb 大值', mod.fmtMemKb(46080), '45 MB');
eq('fmtRate', mod.fmtRate(1536), '2K/s');

// renderTrends 在数据不足时隐藏
mod.renderTrends([]);
eq('数据不足时隐藏趋势', gid['liveTrends'].hidden, true);

console.log(fail ? 'FAIL' : 'ok   全部通过');
process.exit(fail ? 1 : 0);
