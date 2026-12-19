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
    addEventListener() {},
    classList: {
      _s: new Set(),
      add(c) { this._s.add(c); },
      remove(c) { this._s.delete(c); },
      toggle(c, on) { const v = on === undefined ? !this._s.has(c) : !!on; v ? this._s.add(c) : this._s.delete(c); return v; },
      contains(c) { return this._s.has(c); },
    },
  };
  Object.defineProperty(n, 'firstChild', { get() { return this.children[0] || null; } });
  return n;
}
const src = fs.readFileSync(UI + '/index.html', 'utf8');
const inline = [...src.matchAll(/<script(?![^>]*\bsrc=)[^>]*>([\s\S]*?)<\/script>/g)].map(m => m[1])[0];
const gid = {};
const document = {
  hidden: false,
  documentElement: { style: {}, setAttribute() {}, classList: { add() {}, remove() {} } },
  getElementById: id => (gid[id] = gid[id] || el('div')),
  createElement: el, createElementNS: (_, tag) => el(tag),
  addEventListener() {}, body: el('body'),
  querySelector: () => null, querySelectorAll: () => [],
};
const noop = () => {};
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
const fn = new Function('document','window','t','I18N','apiText','api','setInterval','clearInterval','console',
  'setTimeout','clearTimeout','localStorage','HIST','CHART','RANGE','PROM', inline + `
  return { renderPie, initPieBy, sig: () => pieSignature, renderConnPie, parseMetrics,
    setPieBlocks: (b) => { lastPieBlocks = b; } };`);
const mod = fn(document, win, win.t, win.I18N, async () => '', async () => ({}), () => 0, noop, console,
  noop, noop, localStorage, win.HIST, win.CHART, win.RANGE, win.PROM);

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

const deltas = win.HIST.groupDeltas(win.HIST.blocks(text), 'dae_traffic_bytes');
eq('分组数', deltas.size, 2);
// us|ddo: tcp4 100→500 (+400), tcp6 50→350 (+300) = 700
eq('us|ddo 增量', deltas.get('us|ddo'), 700);
// mix|evo: 1000→3000 = 2000 (只在第二个块出现)
eq('mix|evo 增量', deltas.get('mix|evo'), 2000);

// 计数器回绕（dae 重启）: 300 → 40 视为一次重置换, 增量只算正向
const reset = win.HIST.groupDeltas(win.HIST.blocks([
  '#schema 1', 'dae_traffic_bytes{outbound="us",subtag="ddo",dialer="d",network="tcp4"}', '#samples',
  '2000 100', '2030 300', '2060 40', '2090 90',
].join('\n')), 'dae_traffic_bytes');
eq('重启后不出现负增量', reset.get('us|ddo'), 200 + 50);

// 渲染
mod.renderPie(deltas);
const svg = gid['pie'];
eq('环底色 1 + 扇形 2', svg.children.filter(c => c.tagName === 'circle').length, 3);
eq('中心是总量', svg.children.filter(c => c.tagName === 'text').pop().textContent, '2.64 KiB');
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
// 空态: 环形图清空, 图例换成"还没有流量" (CHART.pieLegend 建 .empty)
eq('空态提示', gid['pieLegend'].children[0].textContent, win.t('pie.empty'));
eq('空态清空环形', gid['pie'].children.length, 0);

// 格式 (来自 chart.js)
eq('fmtBytes TiB', win.CHART.fmtBytes(1.9e12), '1.73 TiB');
eq('fmtBytes GiB', win.CHART.fmtBytes(879e9), '819 GiB');
eq('fmtPct 6.24', win.CHART.fmtPct(6.24), '6.2%');


// ---- 饼图分组切换: outbound|subtag / outbound|network (与流量面板共用偏好) ----
{
  const bSub = el('button'); bSub.attrs['data-by'] = 'subtag'; bSub.textContent = 'sub';
  const bNet = el('button'); bNet.attrs['data-by'] = 'network'; bNet.textContent = 'net';
  const box = el('span');
  box.children.push(bSub, bNet);
  gid['pieBy'] = box;
  store['dae.trafficPieBy'] = 'subtag';
  mod.initPieBy();
  eq('默认高亮 subtag', bSub.classList.contains('on'), true);

  // 用 network 分组重画: 同一份数据变成 us|tcp4 / us|tcp6 / mix|udp4
  mod.setPieBlocks(win.HIST.blocks(text));
  bNet.onclick();
  eq('切换后写入偏好', store['dae.trafficPieBy'], 'network');
  eq('高亮移动', [bSub.classList.contains('on'), bNet.classList.contains('on')], [false, true]);
  const keys = mod.sig().split(',').map(x => x.split(':')[0]);
  keys[0] = keys[0].replace(/^\w+\|/, '');
  eq('按 出口·协议 分组', keys.sort(), ['mix|udp4', 'us|tcp4', 'us|tcp6']);

  bSub.onclick();
  eq('切回 出口·子标签', store['dae.trafficPieBy'], 'subtag');
}

// ---- 连接分布饼图: 当前活动连接按 outbound|subtag 汇总 (跟着每秒的实时轮询) ----
{
  const m = mod.parseMetrics([
    'dae_active_connections{outbound="us",subtag="ddo",dialer="d1",network="tcp4"} 3',
    'dae_active_connections{outbound="us",subtag="ddo",dialer="d2",network="tcp6"} 2',
    'dae_active_connections{outbound="mix",subtag="evo",dialer="d1",network="tcp4"} 4',
  ].join('\n'));
  eq('连接总数', m.connections, 9);
  eq('按 outbound|subtag 汇总连接数', [...m.connByGroup.entries()].sort(), [['mix|evo', 4], ['us|ddo', 5]]);
  mod.renderConnPie(m.connByGroup);
  const svg2 = gid['connPie'];
  eq('连接饼图: 环底色 1 + 扇区 2', svg2.children.filter(c => c.tagName === 'circle').length, 3);
  eq('连接饼图中心是总数', svg2.children.filter(c => c.tagName === 'text').pop().textContent, '9');
  eq('连接图例 2 行', gid['connPieLegend'].children.length, 2);
  const before2 = svg2.children.length;
  mod.renderConnPie(m.connByGroup);
  eq('连接饼图数据不变不重建', svg2.children.length, before2);
  mod.renderConnPie(new Map());
  eq('连接空态', [gid['connPieLegend'].children[0].textContent, gid['connPie'].children.length],
     [win.t('pie.connEmpty'), 0]);

  // 布局: 三行成对 —— 内存趋势+DNS, 连接趋势+连接饼图, 流量趋势+出站流量饼图
  const html = fs.readFileSync(UI + '/index.html', 'utf8');
  eq('卡片顺序 (三行成对)', [...html.matchAll(/data-card-id="(\w+)"/g)].map(x => x[1]),
     ['live', 'trendMem', 'dns', 'trendConn', 'connPie', 'trendTraffic', 'pie']);
  eq('三行 .split', (html.match(/<div class="split">/g) || []).length, 3);
  eq('连接饼图用实时指标的分组', /renderConnPie\(m\.connByGroup\)/.test(html) &&
     /out\.connByGroup\.set\(key,/.test(html), true);
}

console.log(fail ? 'FAIL' : 'ok   全部通过');
process.exit(fail ? 1 : 0);
