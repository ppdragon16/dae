// dae_traffic / dae_dialer 的历史视图: 渲染逻辑用真机结构的数据跑一遍
const path = require('path');
const UI = path.join(__dirname, '..');

const fs = require('fs');
function el(tag) {
  const n = {
    tagName: tag, children: [], attrs: {}, style: {}, textContent: '', _html: '', _width: 400, _height: 150,
    dataset: {}, _class: new Set(),
    setAttribute(k, v) { this.attrs[k] = v; }, getAttribute(k) { return this.attrs[k]; },
    appendChild(c) { this.children.push(c); return c; },
    insertBefore(c) { this.children.unshift(c); return c; },
    removeChild(c) { this.children = this.children.filter(x => x !== c); },
    get clientWidth() { return this._width; }, get clientHeight() { return this._height; },
    get parentElement() { return { clientWidth: this._width }; },
    set innerHTML(v) { if (v === '') this.children = []; this._html = v; if (v) this._html = v; },
    get innerHTML() { return this._html; },
    querySelector(sel) {
      this._q = this._q || {};
      return this._q[sel] = this._q[sel] || el(sel);
    },
    querySelectorAll() { return []; },
    addEventListener(_, fn) { this._click = fn; },
    classList: {
      add(c) { n._class.add(c); }, remove(c) { n._class.delete(c); },
      contains(c) { return n._class.has(c); }, toggle(c, on) { on ? n._class.add(c) : n._class.delete(c); },
    },
  };
  return n;
}
const gid = {};
function makeDoc() {
  return {
    hidden: false,
    documentElement: { style: {}, setAttribute() {}, classList: { add() {}, remove() {} } },
    getElementById: id => (gid[id] = gid[id] || el('div')),
    createElement: el, createElementNS: (_, t) => el(t),
    addEventListener() {}, removeEventListener() {}, body: el('body'),
    querySelector: () => null,
    querySelectorAll: () => [],
  };
}

const store = {};
const localStorage = { getItem: k => store[k] ?? null, setItem: (k, v) => { store[k] = v; } };
const doc = makeDoc();
const win = {
  document: doc, localStorage,
  location: { pathname: '/ui/dae_traffic.html', search: '', href: '', reload() {} },
  navigator: { languages: ['zh-CN'] },
  matchMedia: () => ({ matches: false, addEventListener() {} }),
  history: { replaceState() {} },
  devicePixelRatio: 1,
  URLSearchParams, URL,
  addEventListener(ev, fn) { win._handlers = win._handlers || {}; win._handlers[ev] = fn; },
  removeEventListener() {},
};
win.window = win;
for (const f of ['theme.js', 'i18n.js', 'chart.js']) {
  new Function('window','document','navigator','localStorage','location','history','URL','URLSearchParams','matchMedia',
    fs.readFileSync(UI + '/' + f, 'utf8'))(
    win, doc, win.navigator, localStorage, win.location, win.history, URL, URLSearchParams, win.matchMedia);
}
const t = (k, v) => win.I18N.t(k, v);

// 三个采样点: 差值才能形成 >=2 个点, 线才画得出来
const historyText = [
  '#dae-metrics-history v1', '#schema 5',
  'dae_traffic_up_bytes', 'dae_traffic_down_bytes',
  'dae_traffic_bytes{outbound="us",subtag="ddo",dialer="d1",network="tcp4"}',
  'dae_traffic_bytes{outbound="mix",subtag="evo",dialer="d2",network="tcp4"}',
  'dae_check_moving_latency{outbound="us",subtag="ddo",dialer="d1",network="tcp4"}',
  '#samples',
  '1000 1000 5000 100 50 55',
  '1030 4000 9000 300 250 60',
  '1060 5000 12000 500 350 65',
].join('\n') + '\n#schema 3\ndae_traffic_up_bytes\ndae_traffic_down_bytes\ndae_check_latency{outbound="us",subtag="ddo",dialer="d1",network="tcp4"}\n#samples\n1090 5200 12000 70\n';

let fail = 0;
const eq = (label, got, want) => {
  const ok = JSON.stringify(got) === JSON.stringify(want);
  if (!ok) fail++;
  console.log(`${ok ? 'ok  ' : 'FAIL'} ${label}: ${JSON.stringify(got)}${ok ? '' : ' want ' + JSON.stringify(want)}`);
};

const mod = (() => {
  const src = fs.readFileSync(UI + '/dae_traffic.html', 'utf8');
  // eslint-disable-next-line no-unused-vars
  const inline = [...src.matchAll(/<script(?![^>]*\bsrc=)[^>]*>([\s\S]*?)<\/script>/g)].map(m => m[1])[0];
  const fn = new Function('window','document','t','I18N','HIST','CHART','RANGE','THEME','apiText','apiJSON',
    'getComputedStyle','setInterval','console','localStorage', inline + `
    return { renderRateChart, renderTrafficPie, renderDialerRank, renderHistoryLabels,
      drawChart, initLiveLogToggle, initLogToggle, initPieBy, HIST, CHART,
      setHistory: (up, down) => { history.up = up; history.down = down; } };`);
  return fn(win, doc, t, win.I18N, win.HIST, win.CHART, win.RANGE, win.THEME, async () => historyText,
    async () => ({ upTotal: 0, downTotal: 0 }), () => ({ getPropertyValue: () => '#000' }), () => 0, console,
    localStorage);
})();
const bl = win.HIST.blocks(historyText);
mod.renderHistoryLabels();
mod.renderRateChart(bl);
eq('速率图有 SVG 内容', gid['rate-chart'].children.length > 6, true);
// 每个 outbound 一条线: 数据层的序列数应与 outbound 数一致
const byOut = win.HIST.groupedSeries(bl, 'dae_traffic_bytes', 'outbound');
eq('按 outbound 的线数', [...byOut.keys()].sort(), ['mix', 'us']);
// 每个点是速率: (300-100)/30 ≈ 6.67 B/s
eq('us 首个速率值', Math.round(win.HIST.rate(byOut.get('us'))[0].v * 100) / 100, 6.67);
eq('图例 2 条', gid['rate-legend'].children.length, 2);
eq('当前值是速率格式', /\/s$/.test(gid['rate-now'].textContent), true);

// 某个出站在最后的采样里消失 (不再有流量): 图例不能挂着最后一次的速率
const tailText = historyText + '#schema 1\ndae_traffic_bytes{outbound="us",subtag="ddo",dialer="d1",network="tcp4"}\n#samples\n1090 5600\n';
mod.renderRateChart(win.HIST.blocks(tailText));
const mixRow = gid['rate-legend'].children.find(c => (c._q['.name'] || {}).textContent === 'mix');
eq('消失的出站速率归零', [gid['rate-legend'].children.length, mixRow._q['.val'].textContent], [2, '0 B/s']);

// ---- "对数"开关: 布局是 render() 注入的, 开关必须在那之后才绑得上 ----
gid['logToggle'] = el('input');
store['dae.logTraffic'] = '1';
mod.initLogToggle();
eq('开关初始状态取自偏好', gid['logToggle'].checked, true);
mod.renderRateChart(bl);
const logGrid = gid['rate-chart'].children.filter(c => c.tagName === 'line').length;

gid['logToggle'].checked = false;
gid['logToggle'].onchange();
eq('取消勾选后写入偏好', [win.CHART.logPref(), store['dae.logTraffic']], [false, '0']);
const linGrid = gid['rate-chart'].children.filter(c => c.tagName === 'line').length;
// 这份数据的速率在 1~10 之间: 对数档 1/2/5/10 四条网格, 线性三条
eq('勾选状态立即改变刻度', [logGrid, linGrid], [4, 3]);

gid['logToggle'].checked = true;
gid['logToggle'].onchange();
eq('再勾选回对数', [win.CHART.logPref(), gid['rate-chart'].children.filter(c => c.tagName === 'line').length], [true, 4]);
eq('提示说明了速率', /速率|rate/.test(gid['step-hint'].textContent), true);

// 点图例隐藏一条线: 图例变灰, 画布只剩另一条, 纵轴按可见线重算
const legendBefore = gid['rate-legend'].children.length;
const pathsBefore = gid['rate-chart'].children.filter(c => c.tagName === 'path').length;
const first = gid['rate-legend'].children[0];
const firstName = first.textContent || '';
first._click();                       // 该 item 的点击处理器
// 重画会重建图例 DOM, 所以要读新的节点
eq('图例项变灰', /\boff\b/.test(gid['rate-legend'].children[0].className), true);
eq('图例条数不变', gid['rate-legend'].children.length, legendBefore);
const pathsAfter = gid['rate-chart'].children.filter(c => c.tagName === 'path').length;
eq('少画一条线(面积+描边=2 个 path)', pathsAfter, pathsBefore - 2);

// 再点一次恢复
gid['rate-legend'].children[0]._click();
eq('恢复后线数回到原值', gid['rate-chart'].children.filter(c => c.tagName === 'path').length, pathsBefore);

// 全部隐藏: 画布清空、右上角留空
for (const item of [...gid['rate-legend'].children]) item._click();
eq('全部隐藏后画布为空', gid['rate-chart'].children.length, 0);
eq('全部隐藏后当前值为空', gid['rate-now'].textContent, '');
eq('全部隐藏后图例仍在', gid['rate-legend'].children.length, legendBefore);
// 逐个恢复(重启 handler 已重建, 用新的第一个)
for (const item of [...gid['rate-legend'].children]) item._click();
eq('全部恢复后有线条', gid['rate-chart'].children.filter(c => c.tagName === 'path').length, pathsBefore);

mod.renderTrafficPie(bl);
eq('饼图两段 + 底色', gid['pie'].children.filter(c => c.tagName === 'circle').length, 3);
eq('图例 2 行', gid['pie-legend'].children.length, 2);

mod.renderDialerRank(bl);
eq('排行 2 行', gid['rank-body'].children.length, 2);
// 行内容由 innerHTML 模板 + textContent 组成, 桩里无法逐格读取; 顺序在数据层验证
const per = win.HIST.perLabelDeltas(bl, 'dae_traffic_bytes', 'dialer');
const ordered = [...per.entries()].sort((a, b) => b[1].bytes - a[1].bytes).map(([k]) => k);
eq('排行顺序(数据层)', ordered, ['d1', 'd2']);

// ---- 实时流量图的对数开关: 独立偏好, 切换后重绘 ----
{
  const rec = { ys: [], labels: [] };
  const ctxStub = {
    scale() {}, clearRect() {}, beginPath() {}, moveTo() {}, lineTo() {}, stroke() {}, fill() {},
    fillText(t, x) { if (x === 298) rec.labels.push(t); },   // 纵轴刻度在右边 (w=300 -> x=298)
    set strokeStyle(v) {}, set fillStyle(v) {}, set lineWidth(v) {}, set font(v) {}, set textAlign(v) {},
  };
  const canvas = el('canvas');
  canvas._width = 300; canvas._height = 160;
  canvas.getContext = () => ctxStub;
  gid['chart'] = canvas;

  // 两条线: 上行 1 B/s 附近, 下行 1 KiB/s 附近 (峰值差 1000 倍)
  const up = [], down = [];
  for (let i = 0; i < 30; i++) { up.push(1 + (i % 3)); down.push(i % 2 ? 1024 : 2048); }
  mod.setHistory(up, down);
  store['dae.logTrafficLive'] = '0';
  gid['liveLogToggle'] = el('input');
  mod.initLiveLogToggle();
  eq('实时图开关初始状态取自偏好', gid['liveLogToggle'].checked, false);
  mod.drawChart(canvas);
  const linearLabels = rec.labels.slice();
  rec.labels.length = 0;
  gid['liveLogToggle'].checked = true;
  gid['liveLogToggle'].onchange();   // 内部已重绘一次
  eq('切换后写入偏好', store['dae.logTrafficLive'], '1');
  const logLabels = rec.labels.slice();
  eq('两种刻度的刻度值不同', JSON.stringify(linearLabels) !== JSON.stringify(logLabels), true);
  eq('标签条数一致 (onchange 自己会重绘, 不重复画)', logLabels.length, linearLabels.length);
  // 对数刻度: 顶部为峰值, 底部显式标 0 B/s (次低档为峰值/1000), 无负标尺
  eq('对数刻度顶档 = 峰值', logLabels[0], '2.00 KiB/s');
  eq('对数刻度底档 = 0 B/s', logLabels[logLabels.length - 1], '0 B/s');
  eq('对数刻度次低档 = 峰值/1000', logLabels[logLabels.length - 2], '2 B/s');
  eq('实时图两种刻度均无负值', [...linearLabels, ...logLabels].every(s => !s.startsWith('-')), true);
}

// ---- 饼图分组: 出口·子标签 / 出口·协议 ----
{
  // 默认按 outbound|subtag
  mod.renderTrafficPie(bl);
  // 图例行 = div.row, 名字在子节点 span.name 里 (子元素是真 DOM 对象)
  const names = () => gid['pie-legend'].children.map(c => {
    const name = (c.children || []).find(x => x.className === 'name');
    return name ? name.textContent : '';
  });
  eq('默认按 出口·子标签 分组', names().sort(), ['mix|evo', 'us|ddo']);

  // 切到 outbound|network: 两个出站都是 tcp4
  gid['pieBy'] = el('div');
  const bSub = el('button'); bSub.attrs['data-by'] = 'subtag'; bSub.textContent = 'sub';
  const bNet = el('button'); bNet.attrs['data-by'] = 'network'; bNet.textContent = 'net';
  gid['pieBy'].children.push(bSub, bNet);
  mod.initPieBy();
  eq('默认按钮高亮在 subtag', bSub.classList.contains('on'), true);
  // 按钮文案是原始标签名, 不做翻译
  const pageSrc = fs.readFileSync(UI + '/dae_traffic.html', 'utf8');
  eq('按钮文案不翻译', [/outbound\|subtag/.test(pageSrc), /outbound\|network/.test(pageSrc)], [true, true]);
  bNet.onclick();
  eq('切换后写入偏好', store['dae.trafficPieBy'], 'network');
  eq('切换后高亮移动', [bSub.classList.contains('on'), bNet.classList.contains('on')], [false, true]);
  eq('按 出口·协议 分组', names().sort(), ['mix|tcp4', 'us|tcp4']);

  // 再切回去
  bSub.onclick();
  eq('切回 出口·子标签', names().sort(), ['mix|evo', 'us|ddo']);
}

// ---- traffic 卡片拖动: 六张卡 id + 合计条文字放进 span (否则抓手被 textContent 清掉) ----
{
  const html = fs.readFileSync(UI + '/dae_traffic.html', 'utf8');
  eq('六张卡都有 data-card-id', ['metrics', 'live', 'trend', 'outbound', 'dialer', 'totals']
    .filter(id => !html.includes('data-card-id="' + id + '"')), []);
  eq('页面引入 cards.js', html.includes('<script src="cards.js"></script>'), true);
  eq('布局建好后初始化拖动 (#main / dae.cardOrder.traffic)',
     /CARDS\.init\(\{ container: '#main', orderKey: 'dae\.cardOrder\.traffic'/.test(html), true);
  eq('合计条文字写进 span (不是卡片本身)', /totalsText/.test(html) &&
     /getElementById\('totalsText'\)\.textContent/.test(html) && !/getElementById\('totals'\)\.textContent/.test(html), true);
  eq('合计条是 flex (文字撑开, 抓手靠右)', /\.totals\s*\{[^}]*display:\s*flex/.test(html) && /\.totals > span\s*\{[^}]*flex:\s*1 1 auto/.test(html), true);
  eq('标题行让右侧元素和抓手同排', /\.hd-left\s*\{[^}]*flex:\s*1 1 auto/.test(html) && /\.hd \.k\s*\{[^}]*flex:\s*1 1 auto/.test(html), true);
  const cardsSrc = fs.readFileSync(UI + '/cards.js', 'utf8');
  eq('指标条抓手靠行尾 (cards.js)', /\.metric-row > \.card-grip[^{]*\{[^}]*margin-left:\s*auto/.test(cardsSrc), true);
}

// 实时流量指标条: 数值和"↑ 上行"同一行 (标签不再另起一行), 卡片变矮
{
  const html = fs.readFileSync(UI + '/dae_traffic.html', 'utf8');
  eq('指标是一行 (flex + baseline 对齐)', /\.metric\s*\{[^}]*display:\s*flex[^}]*align-items:\s*baseline/.test(html), true);
  eq('标签不再 margin-top 另起一行', /\.metric \.label\s*\{[^}]*margin-top/.test(html), false);
  eq('指标条高度变小 (padding 8px)', /\.metric\s*\{[^}]*padding:\s*8px 0/.test(html), true);
  eq('标签只有箭头 (不带"上行/下行"字样)', /class="metric up"><div class="value" id="v-up"><\/div><div class="label">↑<\/div>/.test(html) &&
     /class="metric down"><div class="value" id="v-down"><\/div><div class="label">↓<\/div>/.test(html) &&
     !/metric up"[\s\S]{0,120}traffic\.up/.test(html), true);
}

console.log(fail ? 'FAIL' : 'ok   全部通过');
process.exit(fail ? 1 : 0);
