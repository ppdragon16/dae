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
  return { renderPie, initPieBy, sig: () => pieSignature, renderConnPie, parseRealtime,
    initCardDrag,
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
  const m = mod.parseRealtime({
    outbound: [
      { outbound: 'us', connection: 5, subtags: [
        { subtag: 'ddo', connection: 3 }, { subtag: 'btf', connection: 2 }] },
      { outbound: 'mix', connection: 4, subtags: [{ subtag: 'evo', connection: 4 }] },
    ],
  });
  eq('连接总数', m.connections, 9);
  eq('按 outbound|subtag 汇总连接数', [...m.connByGroup.entries()].sort(),
     [['mix|evo', 4], ['us|btf', 2], ['us|ddo', 3]]);
  mod.renderConnPie(m.connByGroup);
  const svg2 = gid['connPie'];
  eq('连接饼图: 环底色 1 + 扇区 3', svg2.children.filter(c => c.tagName === 'circle').length, 4);
  eq('连接饼图中心是总数', svg2.children.filter(c => c.tagName === 'text').pop().textContent, '9');
  eq('连接图例 3 行 (outbound|subtag)', gid['connPieLegend'].children.length, 3);
  const before2 = svg2.children.length;
  mod.renderConnPie(m.connByGroup);
  eq('连接饼图数据不变不重建', svg2.children.length, before2);
  mod.renderConnPie(new Map());
  eq('连接空态', [gid['connPieLegend'].children[0].textContent, gid['connPie'].children.length],
     [win.t('pie.connEmpty'), 0]);

  // 布局: 三行成对 —— 内存趋势+DNS, 连接趋势+连接饼图, 流量趋势+出站流量饼图
  const html = fs.readFileSync(UI + '/index.html', 'utf8');
  eq('卡片顺序 (三行成对)', [...html.matchAll(/data-card-id="(\w+)"/g)].map(x => x[1]),
     ['live', 'trendMem', 'outLat', 'trendConn', 'connPie', 'trendTraffic', 'pie']);
  eq('三行 .split', (html.match(/<div class="split">/g) || []).length, 3);
  eq('连接饼图用实时指标的分组', /renderConnPie\(m\.connByGroup\)/.test(html) &&
     /out\.connByGroup\.set\(key,/.test(html), true);
}

// ---- 卡片拖动: #main 里的六张卡 (live / 三个趋势 / 两个饼图 + DNS) ----
{
  const calls = [];
  win.CARDS = { init: (o) => calls.push(o) };
  mod.initCardDrag();
  eq('卡片拖动初始化 (#main / dae.cardOrder.index)', calls[0] || null,
     { container: '#main', orderKey: 'dae.cardOrder.index', title: win.t('card.dragTitle') });
  delete win.CARDS;

  const html = fs.readFileSync(UI + '/index.html', 'utf8');
  eq('页面引入 cards.js', html.includes('<script src="cards.js"></script>'), true);
  eq('六张卡都有 data-card-id (含两个饼图 + 出口时延)', ['live', 'trendMem', 'outLat', 'trendConn', 'connPie', 'trendTraffic', 'pie']
    .filter(id => !html.includes('data-card-id="' + id + '"')), []);
  eq('DOMContentLoaded 里初始化拖动', /I18N\.apply\(document\);\s*\n\s*initCardDrag\(\);/.test(html), true);
  eq('.split 用 auto-fill (剩一张保持半宽, 空位可插回)', /\.split\s*\{[^}]*repeat\(auto-fill,\s*minmax\(280px, 1fr\)\)/.test(html), true);
  const cardsSrc = fs.readFileSync(UI + '/cards.js', 'utf8');
  eq('抓手落点认 index 的标题行', /querySelector\('\.dns-head'\)/.test(cardsSrc) && /querySelector\('\.pie-head'\)/.test(cardsSrc) &&
     /querySelector\('\.live-vals'\)/.test(cardsSrc), true);
  eq('live 卡抓手靠右', /\.live-vals > \.card-grip\s*\{[^}]*margin-left:\s*auto/.test(cardsSrc), true);
}

// 分组切换标签在第二行 (时间范围那行) 靠右, 标题行只剩标题 + 抓手
{
  const html = fs.readFileSync(UI + '/index.html', 'utf8');
  eq('切换标签在 .pie-sub 行里 (#pieBy)', /<div class="pie-sub">\s*<span id="pieRange"><\/span>\s*<span class="pie-by" id="pieBy">/.test(html), true);
  eq('.pie-sub 两栏 + 切换靠右', /\.pie-sub\s*\{[^}]*display:\s*flex/.test(html) &&
     /\.pie-by\s*\{[^}]*margin-left:\s*auto/.test(html), true);
  eq('标题撑开, 抓手留在标题行末尾', /\.pie-head \.k\s*\{[^}]*flex:\s*1 1 auto/.test(html), true);
  eq('活动连接的分组标签也在第二行', /<div class="pie-sub">\s*<span data-i18n="pie\.connNow">当前<\/span>\s*<span class="pie-group">outbound\|subtag<\/span>/.test(html), true);
  const traffic = fs.readFileSync(UI + '/dae_traffic.html', 'utf8');
  eq('流量页: 切换标签在第二行 (.meta.pie-meta) 靠右', /<div class="hd">\s*<span class="k" data-i18n="pie\.title">出站流量<\/span>\s*<\/div>/.test(traffic) &&
     /<div class="meta pie-meta" id="pie-label"[\s\S]{0,200}?<span class="pie-by" id="pieBy">/.test(traffic) &&
     /\.meta\.pie-meta\s*\{[^}]*display:\s*flex/.test(traffic) && /\.pie-by\s*\{[^}]*margin-left:\s*auto/.test(traffic) &&
     /'pie-label-text'/.test(traffic), true);
}

console.log(fail ? 'FAIL' : 'ok   全部通过');
process.exit(fail ? 1 : 0);
