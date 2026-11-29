// 窗口增量饼图: 多 schema 块、计数器回绕、分组、环形几何、图例、窗口切换
const path = require('path');
const UI = path.join(__dirname, '..');

const fs = require('fs');
function el(tag) {
  const n = {
    tagName: tag, children: [], attrs: {}, style: {}, textContent: '', _width: 500, _html: '',
    setAttribute(k, v) { this.attrs[k] = v; }, getAttribute(k) { return this.attrs[k]; },
    appendChild(c) { this.children.push(c); return c; },
    removeChild(c) { this.children = this.children.filter(x => x !== c); },
    get clientWidth() { return this._width; },
    get parentElement() { return { clientWidth: this._width }; },
    set innerHTML(v) { if (v === '') { this.children = []; this._html = ''; } this._html = v; },
    get innerHTML() { return this._html; },
    querySelector() { return el('span'); },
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
  createElement: el, createElementNS: (_, tag) => el(tag),
  addEventListener() {}, body: el('body'), querySelectorAll: () => [],
};
const noop = () => {};
const localStorage = { getItem: () => null, setItem() {} };
const fn = new Function('document','window','t','I18N','apiText','api','setInterval','clearInterval','console','setTimeout','clearTimeout','localStorage', inline + `
  return { parseMetrics, parseHistoryBlocks, trafficDeltas, renderPie, fmtBytes, fmtPct, sig: () => pieSignature };`);
const mod = fn(document, { document, addEventListener() {}, location: {} }, k => k,
  { apply() {}, withLang: x => x }, async () => '', async () => ({}), () => 0, noop, console, noop, noop, localStorage);

let fail = 0;
const eq = (label, got, want) => {
  const ok = JSON.stringify(got) === JSON.stringify(want);
  if (!ok) fail++;
  console.log(`${ok ? 'ok  ' : 'FAIL'} ${label}: ${JSON.stringify(got)}${ok ? '' : ' want ' + JSON.stringify(want)}`);
};

// 两个块（schema 不同）: 第二块多了 mix|evo 的 series
const text = [
  '#dae-metrics-history v1', '#schema 2',
  'dae_traffic_bytes{outbound="us",subtag="ddo",dialer="d",network="tcp4"}',
  'dae_traffic_bytes{outbound="us",subtag="ddo",dialer="d",network="tcp6"}',
  '#samples',
  '1000 100 50', '1030 300 150', '1060 300 250',
  '#dae-metrics-history v1', '#schema 3',
  'dae_traffic_bytes{outbound="us",subtag="ddo",dialer="d",network="tcp4"}',
  'dae_traffic_bytes{outbound="us",subtag="ddo",dialer="d",network="tcp6"}',
  'dae_traffic_bytes{outbound="mix",subtag="evo",dialer="e",network="udp4"}',
  '#samples',
  '1090 500 350 1000', '1120 500 350 3000',
].join('\n');

const deltas = mod.trafficDeltas(mod.parseHistoryBlocks(text));
eq('分组数', deltas.size, 2);
// us|ddo: tcp4 100→500 (+400), tcp6 50→350 (+300) = 700
eq('us|ddo 增量', deltas.get('us|ddo'), 700);
// mix|evo: 1000→3000 = 2000 (只在第二个块出现)
eq('mix|evo 增量', deltas.get('mix|evo'), 2000);

// 计数器回绕（dae 重启）: 300 → 40 视为一次重置换, 增量只算正向
const reset = mod.trafficDeltas(mod.parseHistoryBlocks([
  '#schema 1', 'dae_traffic_bytes{outbound="us",subtag="ddo",dialer="d",network="tcp4"}', '#samples',
  '2000 100', '2030 300', '2060 40', '2090 90',
].join('\n')));
eq('重启后不出现负增量', reset.get('us|ddo'), 200 + 50);

// 渲染
mod.renderPie(deltas);
const svg = gid['pie'];
eq('环底色 1 + 扇形 2', svg.children.filter(c => c.tagName === 'circle').length, 3);
eq('中心是总量', svg.children.filter(c => c.tagName === 'text').pop().textContent, '3 KB');
eq('图例 2 行', gid['pieLegend'].children.length, 2);
const sigKeys = mod.sig().split(',').map(s => s.split(':')[0]);
// 签名第一段是窗口名: 1h|mix|evo:2000 -> 去掉前缀窗口
sigKeys[0] = sigKeys[0].replace(/^\w+\|/, '');
eq('按大小排序', sigKeys, ['mix|evo', 'us|ddo']);

// 数据不变不重建
const before = svg.children.length;
mod.renderPie(deltas);
eq('重复渲染跳过', svg.children.length, before);

// 全 0 时的空态
mod.renderPie(new Map());
eq('空态提示', /pie.empty/.test(gid['pieLegend'].innerHTML), true);
eq('空态清空环形', gid['pie'].children.length, 0);

// 格式
eq('fmtBytes TB', mod.fmtBytes(1.9e12), '1.9 TB');
eq('fmtBytes GB', mod.fmtBytes(879e9), '879 GB');
eq('fmtPct 6.24', mod.fmtPct(6.24), '6.2%');

console.log(fail ? 'FAIL' : 'ok   全部通过');
process.exit(fail ? 1 : 0);
