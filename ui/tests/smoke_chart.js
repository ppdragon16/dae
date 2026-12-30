// chart.js 单元测试: history 解析、序列、速率、增量、分组、环形、时间范围
const path = require('path');
const UI = path.join(__dirname, '..');

const fs = require('fs');
function el(tag) {
  const n = {
    tagName: tag, children: [], attrs: {}, style: {}, textContent: '', className: '', _html: '',
    _width: 400, _height: 120, hidden: false, tabIndex: 0,
    setAttribute(k, v) { this.attrs[k] = v; }, getAttribute(k) { return this.attrs[k]; },
    removeAttribute(k) { delete this.attrs[k]; },
    appendChild(c) { this.children.push(c); return c; },
    removeChild(c) { this.children = this.children.filter(x => x !== c); },
    get clientWidth() { return this._width; }, get clientHeight() { return this._height; },
    getBoundingClientRect() {
      return this._rect || { left: 0, top: 0, width: this._width, height: this._height };
    },
    get viewBox() {
      const m = /^0 0 ([\d.]+) ([\d.]+)$/.exec(this.attrs.viewBox || '');
      if (!m) return null;
      return { baseVal: { width: Number(m[1]), height: Number(m[2]) } };
    },
    get parentElement() { return { clientWidth: this._width }; },
    set innerHTML(v) { if (v === '') { this.children = []; } this._html = v; },
    get innerHTML() { return this._html; },
    querySelector(sel) {
      this._q = this._q || {};
      return this._q[sel] = this._q[sel] || el('span');
    },
    querySelectorAll(sel) {
      if (sel === 'button[data-window]') return this.children.filter(c => c.getAttribute('data-window'));
      return [];
    },
    addEventListener(ev, fn) { this._handlers = this._handlers || {}; this._handlers[ev] = fn; this._click = fn; },
    removeEventListener() {},
    focus() { document.activeElement = this; },
    classList: {
      _s: new Set(),
      add(c) { this._s.add(c); }, remove(c) { this._s.delete(c); },
      toggle(c, on) { on ? this._s.add(c) : this._s.delete(c); }, contains(c) { return this._s.has(c); },
    },
  };
  return n;
}
const store = {};
const gid = {};
const document = {
  head: el('head'),
  activeElement: null,
  createElement: el,
  createElementNS: (_, tag) => el(tag),
  getElementById: id => (id === 'chart-tip-style' ? null : (gid[id] = gid[id] || el('div'))),
  addEventListener() {},
  removeEventListener() {},
  querySelectorAll: () => [],
};
const win = {
  document,
  innerWidth: 1000,
  innerHeight: 800,
  localStorage: { getItem: k => store[k] ?? null, setItem: (k, v) => { store[k] = v; } },
  t: (k, vars) => { let s = k; if (vars) for (const kk in vars) s = s.replaceAll('{' + kk + '}', vars[kk]); return s; },
};
win.window = win;
new Function('window', 'document', fs.readFileSync(UI + '/chart.js', 'utf8'))(win, document);
const { HIST, CHART, RANGE } = win;

let fail = 0;
const eq = (label, got, want) => {
  const ok = JSON.stringify(got) === JSON.stringify(want);
  if (!ok) fail++;
  console.log(`${ok ? 'ok  ' : 'FAIL'} ${label}: ${JSON.stringify(got)}${ok ? '' : ' want ' + JSON.stringify(want)}`);
};

// ---- blocks ----
const text = [
  '#dae-metrics-history v1', '#schema 3',
  'dae_active_connections{outbound="us",subtag="ddo",dialer="d1",network="tcp4"}',
  'dae_rss_kb',
  'dae_check_latency{outbound="us",subtag="ddo",dialer="d1",network="tcp4"}',
  '#samples',
  '1000 3 40000 55', '1030 5 41000 60',
  '#dae-metrics-history v1', '#schema 2',
  'dae_active_connections{outbound="mix",subtag="evo",dialer="d2",network="tcp4"}',
  'dae_rss_kb',
  '#samples', '1060 7 42000',
].join('\n');
const bl = HIST.blocks(text);
eq('块数', bl.length, 2);
eq('第二块行', bl[1].rows, [[1060, 7, 42000]]);

// ---- union schema: 一行里空字段 = 该行没有这一列的值 ----
// 响应最后只有一块 #schema (并集), 某个文件没有的列就留空; 解析成 NaN 后
// 所有取值函数都应把它当成"没有值"。
const unionText = [
  '#dae-metrics-history v1', '#schema 3',
  'dae_active_connections{outbound="us",subtag="ddo",dialer="d1",network="tcp4"}',
  'dae_rss_kb',
  'dae_check_latency{outbound="us",subtag="ddo",dialer="d1",network="tcp4"}',
  '#samples',
  '1000 3  55',
  '1030 5 41000 60',
].join('\n');
const ubl = HIST.blocks(unionText);
eq('union schema 只有一块', ubl.length, 1);
eq('空字段是 NaN (不是 0)', Number.isNaN(ubl[0].rows[0][2]), true);
eq('空列不计入序列', HIST.series(ubl, 'dae_rss_kb'), [{ t: 1030, v: 41000 }]);
eq('空列不影响其它指标', HIST.series(ubl, 'dae_check_latency', { match: { dialer: 'd1' } }),
   [{ t: 1000, v: 55 }, { t: 1030, v: 60 }]);

// ---- series ----
eq('单值指标', HIST.series(bl, 'dae_rss_kb'), [{ t: 1000, v: 40000 }, { t: 1030, v: 41000 }, { t: 1060, v: 42000 }]);
eq('求和指标', HIST.series(bl, 'dae_active_connections', { sum: true }), [{ t: 1000, v: 3 }, { t: 1030, v: 5 }, { t: 1060, v: 7 }]);
eq('按标签过滤', HIST.series(bl, 'dae_check_latency', { match: { dialer: 'd1' } }), [{ t: 1000, v: 55 }, { t: 1030, v: 60 }]);
eq('不存在的标签为空', HIST.series(bl, 'dae_check_latency', { match: { dialer: 'nope' } }), []);

// ---- rate / delta ----
eq('速率', HIST.rate([{ t: 1000, v: 100 }, { t: 1030, v: 400 }, { t: 1060, v: 400 }]),
   [{ t: 1030, v: 10 }, { t: 1060, v: 0 }]);
eq('增量(正向)', HIST.delta([{ t: 1, v: 100 }, { t: 2, v: 300 }, { t: 3, v: 40 }, { t: 4, v: 90 }]), 250);

// ---- groupDeltas / perLabelDeltas ----
const traffic = [
  '#schema 2',
  'dae_traffic_bytes{outbound="us",subtag="ddo",dialer="d1",network="tcp4"}',
  'dae_traffic_bytes{outbound="mix",subtag="evo",dialer="d2",network="tcp4"}',
  '#samples', '1000 100 50', '1030 300 250',
].join('\n');
const tBl = HIST.blocks(traffic);
const g = HIST.groupDeltas(tBl, 'dae_traffic_bytes');
eq('分组增量', [g.get('us|ddo'), g.get('mix|evo')], [200, 200]);
// key 函数: 组合 outbound|subtag
const byGroup = HIST.groupedSeries(tBl, 'dae_traffic_bytes', id => HIST.groupKey(id));
eq('分组用 key 函数', [...byGroup.keys()].sort(), ['mix|evo', 'us|ddo']);
const per = HIST.perLabelDeltas(tBl, 'dae_traffic_bytes', 'dialer');
eq('按 dialer 增量', [per.get('d1').bytes, per.get('d1').group, per.get('d2').bytes], [200, 'us|ddo', 200]);

// ---- 格式化 ----
// 字节/速率一律二进制单位 (面板之间统一)
eq('fmtBytes 以 1024 进位', [CHART.fmtBytes(1.9e12), CHART.fmtBytes(1073741824), CHART.fmtBytes(900)],
   ['1.73 TiB', '1.00 GiB', '900 B']);
eq('fmtBytes KiB/MiB', [CHART.fmtBytes(1024), CHART.fmtBytes(76546048)], ['1.00 KiB', '73.0 MiB']);
eq('fmtRate', CHART.fmtRate(2048), '2.00 KiB/s');
eq('fmtPct', [CHART.fmtPct(47.3), CHART.fmtPct(6.24)], ['47%', '6.2%']);

// ---- line ----
const svg = el('svg');
eq('折线绘制', CHART.line(svg, [{ points: [{ t: 1000, v: 10 }, { t: 1030, v: 40 }], color: 'red' }], { height: 120 }), true);
eq('viewBox 跟随宽度', svg.attrs.viewBox, '0 0 400 120');
eq('网格 3 条', svg.children.filter(c => c.tagName === 'line').length, 3);
eq('文字 6 个', svg.children.filter(c => c.tagName === 'text').length, 6);
const svg2 = el('svg');
CHART.line(svg2, [{ points: [{ t: 1, v: 1 }, { t: 2, v: 3 }], color: 'red' }], { height: 60 });
eq('一条线 = 面积 + 描边', svg2.children.filter(c => c.tagName === 'path').length, 2);
eq('单点不画', CHART.line(el('svg'), [{ points: [{ t: 1, v: 1 }], color: 'red' }], {}), false);

// 采样缺口: 掉线期间 exporter 删掉了 series, 历史里少了点 —— 缺口处要断开,
// 不能把两侧连成一条"时延很平稳"的直线
{
  const gapSvg = el('svg');
  // 10s 采样, 中间丢了一分钟 (t=1200..1800 缺)
  const pts = [
    { t: 1000, v: 10 }, { t: 1010, v: 12 }, { t: 1020, v: 11 },
    { t: 1800, v: 13 }, { t: 1810, v: 12 }, { t: 1820, v: 14 },
  ];
  CHART.line(gapSvg, [{ points: pts, color: 'red' }], { height: 120 });
  const stroke = gapSvg.children.filter(c => c.tagName === 'path')[1].attrs.d;
  const moves = (stroke.match(/M/g) || []).length;
  const lines = (stroke.match(/L/g) || []).length;
  eq('缺口处断开成两段', moves, 2);
  eq('两段各 3 点 -> 4 条连线 (2+2 段内)', lines, 4);
  // 没有缺口时仍然是一条连续的线
  const contSvg = el('svg');
  CHART.line(contSvg, [{ points: pts.slice(0, 3).concat([{ t: 1030, v: 12 }]), color: 'red' }], { height: 120 });
  const cont = contSvg.children.filter(c => c.tagName === 'path')[1].attrs.d;
  eq('连续采样不断开', [/M/g.test(cont) ? (cont.match(/M/g) || []).length : 0], [1]);
}

// ---- donut ----
const dsvg = el('svg');
CHART.donut(dsvg, [{ name: 'a', bytes: 3, color: 'red' }, { name: 'b', bytes: 1, color: 'blue' }], 4);
eq('环: 底色 + 2 段', dsvg.children.filter(c => c.tagName === 'circle').length, 3);
const circ = 2 * Math.PI * 54;
eq('首段占 3/4', Math.round(parseFloat(dsvg.children[1].attrs['stroke-dasharray'].split(' ')[0])), Math.round(circ * 0.75));
eq('中心文字', dsvg.children.find(c => c.tagName === 'text').textContent, '4 B');

// ---- RANGE: Grafana 风格下拉 ----
eq('默认 1h', RANGE.init('seg', null), '1h');
const box = gid['seg'];
const btn = box.children.find(c => c.className === 'range-dd-btn');
const menu = box.children.find(c => c.className === 'range-dd-menu');
const opts = menu.children;
eq('窗口列表 9 档, 最大 48h', RANGE.windows, ['5m', '15m', '30m', '1h', '3h', '6h', '12h', '24h', '48h']);
eq('菜单 = 9 个选项', opts.map(o => o.getAttribute('data-window')), RANGE.windows);
eq('菜单初始收起', menu.hidden, true);
eq('每个选项都有文案', opts.map(o => o.textContent === 'range.label'), RANGE.windows.map(() => true));
eq('按钮文案 = 当前范围', btn.children[1].textContent, 'range.label');
eq('选中项唯一', opts.map(o => o.getAttribute('aria-selected')), ['false', 'false', 'false', 'true', 'false', 'false', 'false', 'false', 'false']);

// 点按钮 -> 展开; 再点 -> 收起
btn._handlers.click({ stopPropagation() {} });
eq('展开', [menu.hidden, btn.getAttribute('aria-expanded')], [false, 'true']);
btn._handlers.click({ stopPropagation() {} });
eq('收起', [menu.hidden, btn.getAttribute('aria-expanded')], [true, 'false']);

// 选一个 -> 收起 + 持久化 + 回调 + 高亮
let changed = null;
RANGE.init('seg', w => { changed = w; });
const opts2 = gid['seg'].children.find(c => c.className === 'range-dd-menu').children;
const opt6h = opts2.find(o => o.getAttribute('data-window') === '6h');
gid['seg'].children.find(c => c.className === 'range-dd-menu')._handlers.click({
  stopPropagation() {}, target: { closest: () => opt6h },
});
eq('切到 6h', [RANGE.current, changed, store['dae.rangeWindow']], ['6h', '6h', '6h']);
eq('菜单收起', gid['seg'].children.find(c => c.className === 'range-dd-menu').hidden, true);
eq('选项文案非空', gid['seg'].children.find(c => c.className === 'range-dd-menu').children
  .every(o => o.textContent.length > 0), true);
eq('高亮跟随', gid['seg'].children.find(c => c.className === 'range-dd-menu').children
  .map(o => o.getAttribute('aria-selected')),
  ['false', 'false', 'false', 'false', 'false', 'true', 'false', 'false', 'false']);
eq('label()', RANGE.label(), 'range.label');

// perLabelDeltas 的 match 过滤 (上游请求里只看 result="error")
{
  const text = [
    '#schema 2',
    'dae_up{upstream="a",result="ok"}',
    'dae_up{upstream="a",result="error"}',
    '#samples',
    '1000 10 1',
    '1030 30 4',
  ].join('\n');
  const bl = HIST.blocks(text);
  const all = HIST.perLabelDeltas(bl, 'dae_up', 'upstream');
  const err = HIST.perLabelDeltas(bl, 'dae_up', 'upstream', { result: 'error' });
  eq('全部 = ok+error', all.get('a').bytes, 23);
  eq('match 只看 error', err.get('a').bytes, 3);
}

// 图例项可带单项 tooltip (拒绝原因这类需要分别解释)
{
  const box = el('div');
  CHART.legend(box, [
    { name: 'a', label: 'A', color: 'red', value: 3, title: 'why A' },
    { name: 'b', label: 'B', color: 'blue' },
  ], { title: 'global' });
  eq('单项 tooltip', box.children[0].title, 'why A');
  eq('无单项时用全局 tooltip', box.children[1].title, 'global');
}

// ---- groupedSeries / steps / medianInterval ----
const multi = [
  '#schema 3',
  'dae_traffic_bytes{outbound="us",subtag="ddo",dialer="d1",network="tcp4"}',
  'dae_traffic_bytes{outbound="us",subtag="btf",dialer="d3",network="tcp6"}',
  'dae_traffic_bytes{outbound="mix",subtag="evo",dialer="d2",network="tcp4"}',
  '#samples',
  '1000 100 200 50',
  '1030 400 400 150',
  '1060 400 900 150',
].join('\n');
const mbl = HIST.blocks(multi);
const byOut = HIST.groupedSeries(mbl, 'dae_traffic_bytes', 'outbound');
eq('按 outbound 分两条', [...byOut.keys()].sort(), ['mix', 'us']);
// us = 100+200=300 -> 400+400=800 -> 400+900=1300
eq('us 累计序列', byOut.get('us'), [{ t: 1000, v: 300 }, { t: 1030, v: 800 }, { t: 1060, v: 1300 }]);
// 速率 = 增量 / 间隔秒数; us: +500/30s ≈ 16.67 B/s, +500/30s
const usRate = HIST.rate(byOut.get('us'));
eq('us 速率点的时间戳', usRate.map(p => p.t), [1030, 1060]);
eq('us 速率值', usRate.map(p => Math.round(p.v * 100) / 100), [16.67, 16.67]);
// 间隔不等时也按真实 dt 计算: 60s 间隔的增量要除以 60
eq('不等间隔按 dt 折算',
   HIST.rate([{ t: 1000, v: 0 }, { t: 1060, v: 600 }]).map(p => p.v), [10]);
// 计数器回绕: 只记正向
eq('回绕不算负',
   HIST.rate([{ t: 1, v: 100 }, { t: 2, v: 300 }, { t: 3, v: 40 }]).map(p => p.v), [200, 0]);

// retired dialer series 消失时，按 series 先 rate 再汇总不能把新流量钳成 0
const retired = [
  '#schema 2',
  'dae_traffic_bytes{outbound="us",subtag="ddo",dialer="d1",network="tcp4",dialer_id="1"}',
  'dae_traffic_bytes{outbound="us",subtag="ddo",dialer="d1",network="tcp4",dialer_id="2"}',
  '#samples', '1000 100 50', '1030 200 100',
  '#schema 1',
  'dae_traffic_bytes{outbound="us",subtag="ddo",dialer="d1",network="tcp4",dialer_id="2"}',
  '#samples', '1060 200',
].join('\n');
const retiredRates = HIST.groupedRates(HIST.blocks(retired), 'dae_traffic_bytes', 'outbound');
eq('按 series rate 后汇总，旧 generation 消失不丢新流量',
   retiredRates.get('us').map(p => [p.t, Math.round(p.v * 100) / 100]),
   [[1030, 5], [1060, 3.33]]);

// ---- legend ----
const container = el('div');
let toggled = null;
CHART.legend(container, [
  { name: 'us', color: 'red', value: 1024 },
  { name: 'mix', color: 'blue', off: true },
], { title: 'tip', fmt: v => CHART.fmtBytes(v), onToggle: (n, next) => { toggled = [n, next]; } });
eq('图例 2 项', container.children.length, 2);
eq('隐藏项带 off', /\boff\b/.test(container.children[1].className), true);
eq('可见项无 off', /\boff\b/.test(container.children[0].className), false);
eq('点击回调: 可见项 -> 隐藏', (container.children[0]._click(), toggled), ['us', true]);
eq('点击回调: 隐藏项 -> 显示', (container.children[1]._click(), toggled), ['mix', false]);
const withLabel = el('div');
CHART.legend(withLabel, [{ name: '__all__', label: '全部', color: 'grey' }], {});
eq('label 用于显示, name 用于 key', withLabel.children[0].querySelector('.name').textContent, '全部');
eq('无 value 时数值列隐藏 (节点保留, 便于就地更新)', (() => {
  const c2 = el('div');
  CHART.legend(c2, [{ name: 'x', color: 'red' }], {});
  const v = c2.children[0].querySelector('.val');
  return [v.textContent, v.style.display];
})(), ['', 'none']);

// 同一个容器重画: 复用节点 (否则点击会落在被替换掉的节点上, click 不触发)
(function () {
  const box = el('div');
  let toggled = 0;
  const draw = (off, value) => CHART.legend(box, [
    { name: 'a', color: 'red', value: value, off: off },
    { name: 'b', color: 'blue', value: value },
  ], { fmt: v => String(v), onToggle: () => { toggled++; } });
  draw(false, 1);
  const first = box.children[0];
  draw(true, 2);                       // 值变了、状态变了, 但节点不动
  eq('重画复用同一个节点', box.children[0] === first, true);
  eq('重画后状态与数值更新', [first.className.indexOf('off') >= 0, first.querySelector('.val').textContent], [true, '2']);
  first.querySelector('.name').textContent === '';
  first._click();
  eq('复用后点击仍然生效', toggled, 1);
  // 项变少: 多余的行移除
  CHART.legend(box, [{ name: 'a', color: 'red' }], {});
  eq('项减少后移除多余行', box.children.length, 1);
})();

// 浏览器里 container.children 是 HTMLCollection, 没有 indexOf/map 这些数组方法。
// 桩用数组会掩盖这类错误 (曾导致 dae_dialer 整页报 "children.indexOf is not a function"),
// 所以这里用一个隐藏了数组方法的 array-like 容器再跑一遍增删。
(function () {
  const arr = [];
  const box = el('div');
  box.children = new Proxy(arr, {
    get(t, k) {
      if (['indexOf', 'map', 'filter', 'slice', 'includes', 'forEach', 'some', 'reduce'].includes(k)) return undefined;
      return Reflect.get(t, k);
    },
  });
  box.appendChild = c => { arr.push(c); return c; };
  box.removeChild = c => { const i = arr.indexOf(c); if (i >= 0) arr.splice(i, 1); };
  box.insertBefore = (c, ref) => {
    // 真 DOM 的 insertBefore 是"移动": 节点已在别处会先被摘下来
    const old = arr.indexOf(c);
    if (old >= 0) arr.splice(old, 1);
    const at = ref ? arr.indexOf(ref) : arr.length;
    arr.splice(at < 0 ? arr.length : at, 0, c);
    return c;
  };
  CHART.legend(box, [{ name: 'a', color: 'red', value: 1 }, { name: 'b', color: 'blue' }], {});
  CHART.legend(box, [{ name: 'a', color: 'red', value: 2 }], {});
  eq('HTMLCollection 般的 children 也能用 (移除多余行)', arr.length, 1);
  eq('移除后剩下的是 a', arr[0].querySelector('.name').textContent, 'a');
  // 顺序: 倒序传入时应重排
  CHART.legend(box, [{ name: 'b', color: 'blue' }, { name: 'a', color: 'red' }], {});
  eq('重排后顺序正确', arr.map(c => c.querySelector('.name').textContent), ['b', 'a']);
})();

// pieLegend: 四列行 (色块/名称/数值/占比), 空态一个 .empty
(function () {
  const box = el('div');
  CHART.pieLegend(box, [
    { name: 'a', bytes: 300, color: 'red' },
    { name: 'b', bytes: 100, color: 'green' },
  ], { total: 400, empty: 'none' });
  eq('pieLegend 行数', box.children.length, 2);
  const row = box.children[0];
  eq('行内四列', row.children.length, 4);
  eq('名称', row.children[1].textContent, 'a');
  eq('数值', row.children[2].textContent, '300 B');
  eq('占比', row.children[3].textContent, '75%');

  const empty = el('div');
  CHART.pieLegend(empty, [], { empty: '还没有流量' });
  const withExtra = el('div');
  CHART.pieLegend(withExtra, [{ name: 'a', bytes: 1, color: 'red', extra: ' ⚠2' }], { total: 1 });
  eq('pieLegend 行内补充信息', withExtra.children[0].children[1].children[0].textContent, ' ⚠2');

  eq('空态类名', empty.children[0].className, 'empty');
  eq('空态文案', empty.children[0].textContent, '还没有流量');
})();


// ---- 折线悬停读数 ----
{
  const svg = el('svg');
  svg._width = 400;
  CHART.line(svg, [
    { points: [{ t: 1000, v: 1 }, { t: 1030, v: 2 }], color: 'red', label: 'alpha' },
    { points: [{ t: 1000, v: 3 }, { t: 1030, v: 4 }], color: 'blue', label: 'beta' },
  ], { height: 120, fmtY: v => v + 'x' });
  eq('悬停处理器已绑定', ['pointermove', 'pointerdown', 'pointerleave', 'pointercancel']
    .every(ev => typeof svg._handlers[ev] === 'function'), true);
  eq('未悬停时不额外画线', svg.children.filter(c => c.tagName === 'line').length, 3);

  // plotW = 400-2-46 = 352, 最后一个点在 x = 2 + 352
  svg._handlers['pointermove']({ clientX: 354, clientY: 40 });
  const tip = svg._chTip;
  eq('提示框显示', tip.style.display, 'block');
  eq('提示框第一行是时间', tip.children[0].textContent, CHART.hhmm(1030));
  eq('每个系列一行', tip.children.length, 3);
  eq('系列名与值', tip.children.slice(1).map(r => [r.children[1].textContent, r.children[2].textContent]),
     [['alpha', '2x'], ['beta', '4x']]);
  eq('竖线出现', svg._chGuide.style.display, '');
  eq('高亮点出现', svg._chDots.map(d => d.style.display), ['', '']);

  svg._handlers['pointerleave']();
  eq('离开后隐藏', [tip.style.display, svg._chGuide.style.display, svg._chDots[0].style.display],
     ['none', 'none', 'none']);

  // 重绘 (定时刷新) 后悬停仍要工作: 竖线句柄必须重建
  CHART.line(svg, [
    { points: [{ t: 1000, v: 1 }, { t: 1030, v: 2 }], color: 'red', label: 'alpha' },
  ], { height: 120, fmtY: v => v + 'x' });
  svg._handlers['pointermove']({ clientX: 354, clientY: 40 });
  eq('重绘后竖线仍出现', svg._chGuide.style.display, '');
  eq('重绘后高亮点仍出现', svg._chDots.length, 1);
}


// ---- 对数纵轴 (logY) ----
(function () {
  const mk = pts => [{ points: pts, color: 'red' }];
  // 1 / 10 / 100 / 1000 四个点: 对数刻度下它们应等距
  const svg = el('svg');
  CHART.line(svg, mk([
    { t: 1000, v: 1 }, { t: 1030, v: 10 }, { t: 1060, v: 100 }, { t: 1090, v: 1000 },
  ]), { logY: true, fmtY: v => String(v) });
  const gridYs = svg.children.filter(c => c.tagName === 'line').map(c => Number(c.attrs.y1));
  const labels = svg.children.filter(c => c.tagName === 'text').map(c => c.textContent);
  eq('对数刻度按 10 的幂标注', labels.slice(0, 4), ['1', '10', '100', '1000']);
  const gaps = gridYs.slice(1).map((y, i) => Math.round((y - gridYs[i]) * 10) / 10);
  eq('每档间距相等 (对数)', new Set(gaps).size, 1);

  // 跨三个数量级: 线性把 1/10/100 挤在一起, 对数每档等距
  const many = [{ t: 1000, v: 1 }, { t: 1030, v: 10 }, { t: 1060, v: 100 }, { t: 1090, v: 1000 }];
  // d = "M x0 y0 L x1 y1 ...": 第 1、2 个点的 y
  const ysOf = s => {
    const parts = s.children.filter(c => c.tagName === 'path')[1].attrs.d.split(' ');
    return [Number(parts[1]), Number(parts[3])];
  };
  const lin = el('svg');
  CHART.line(lin, mk(many), { fmtY: v => String(v) });
  const lg = el('svg');
  CHART.line(lg, mk(many), { logY: true, fmtY: v => String(v) });
  const linGap = Math.abs(ysOf(lin)[0] - ysOf(lin)[1]);
  const logGap = Math.abs(ysOf(lg)[0] - ysOf(lg)[1]);
  eq('线性: 1 和 10 几乎重叠', linGap < 3, true);
  eq('对数: 1 和 10 拉开一档 (约 1/3 图高)', logGap > 25 && logGap < 45, true);

  // 含 0 的对数纵轴: 底部显式标 0 且 0 点落在 0 网格线上, 不与最低正档混叠, 无 NaN
  const zerosvg = el('svg');
  CHART.line(zerosvg, mk([{ t: 1000, v: 0 }, { t: 1030, v: 0 }, { t: 1060, v: 5 }]), { logY: true, fmtY: v => String(v) });
  const zeroStroke = zerosvg.children.filter(c => c.tagName === 'path')[1].attrs.d;
  const zeroGridYs = zerosvg.children.filter(c => c.tagName === 'line').map(c => Number(c.attrs.y1));
  const zeroLabels = zerosvg.children.filter(c => c.tagName === 'text').slice(0, zeroGridYs.length).map(c => c.textContent);
  eq('含 0 也不产生 NaN', /NaN/.test(zeroStroke), false);
  eq('含 0 对数刻度底部标 0 且无负值', zeroLabels, ['0', '1', '5', '10']);
  // 第 1 个点 (v=0) 的 y 必须正好等于 "0" 网格线, 第 3 个点 (v=5) 等于 "5" 网格线
  const zeroParts = zeroStroke.split(' ');
  eq('含 0 对数: v=0 落在 0 标尺位置', Math.abs(Number(zeroParts[1]) - zeroGridYs[0]) < 0.2, true);
  eq('含 0 对数: v=5 落在 5 标尺位置', Math.abs(Number(zeroParts[5]) - zeroGridYs[2]) < 0.2, true);

  // zeroBased + logY (流量图): 即使全是正值也在底部显示 0 标尺
  const zbLog = el('svg');
  CHART.line(zbLog, mk([{ t: 1000, v: 2000 }, { t: 1030, v: 500000 }]),
    { zeroBased: true, logY: true, fmtY: CHART.fmtRate });
  const zbGridN = zbLog.children.filter(c => c.tagName === 'line').length;
  const zbLabels = zbLog.children.filter(c => c.tagName === 'text').slice(0, zbGridN).map(c => c.textContent);
  eq('zeroBased 对数底部标 0 B/s', zbLabels[0], '0 B/s');
  eq('zeroBased 对数无负标尺', zbLabels.every(s => !s.startsWith('-')), true);

  // 极小正值 (0.03 B/s) 不产生重复的 "0 B/s" 标尺
  const tinyLog = el('svg');
  CHART.line(tinyLog, mk([{ t: 1000, v: 0.03 }, { t: 1030, v: 1024 }]),
    { zeroBased: true, logY: true, fmtY: CHART.fmtRate });
  const tinyN = tinyLog.children.filter(c => c.tagName === 'line').length;
  const tinyLabels = tinyLog.children.filter(c => c.tagName === 'text').slice(0, tinyN).map(c => c.textContent);
  eq('极小正值只显示一个 0 B/s 且无重复', [tinyLabels[0], tinyLabels.filter(s => s === '0 B/s').length], ['0 B/s', 1]);
})();

// ---- 非负折线图纵轴标尺不出现负数, 并在正确位置显示 0 ----
(function () {
  const mk = pts => [{ points: pts, color: 'red' }];

  // 1) 线性图 zeroBased:false 且接近/含 0 (如延迟 4..117ms 或速率 0..100): 底部显示 0, 不显示负数
  const nearZero = el('svg');
  CHART.line(nearZero, mk([{ t: 1000, v: 4 }, { t: 1030, v: 117 }]),
    { zeroBased: false, fmtY: v => Math.round(v) + 'ms' });
  const nzGridYs = nearZero.children.filter(c => c.tagName === 'line').map(c => Number(c.attrs.y1));
  const nzLabels = nearZero.children.filter(c => c.tagName === 'text').slice(0, nzGridYs.length).map(c => c.textContent);
  eq('接近 0 的线性图底部标 0ms (无负值)', nzLabels[0], '0ms');
  eq('接近 0 的线性图无任何负标尺', nzLabels.every(s => !s.startsWith('-')), true);

  // 2) 线性图含 0 值: v=0 的点精确落在 0 标尺网格线上
  const hasZero = el('svg');
  CHART.line(hasZero, mk([{ t: 1000, v: 0 }, { t: 1030, v: 100 }]),
    { zeroBased: false, fmtY: v => Math.round(v) + '/min' });
  const hzGridYs = hasZero.children.filter(c => c.tagName === 'line').map(c => Number(c.attrs.y1));
  const hzLabels = hasZero.children.filter(c => c.tagName === 'text').slice(0, hzGridYs.length).map(c => c.textContent);
  const hzY0 = Number(hasZero.children.filter(c => c.tagName === 'path')[1].attrs.d.split(' ')[1]);
  eq('含 0 线性图底部标 0/min', hzLabels[0], '0/min');
  eq('含 0 线性图 v=0 精确落在 0 标尺位置', Math.abs(hzY0 - hzGridYs[0]) < 0.2, true);

  // 3) 全为 0 (无论是否开 logY): 回退线性, 底部为 0, 无负值且无重复 0
  const allZero = el('svg');
  CHART.line(allZero, mk([{ t: 1000, v: 0 }, { t: 1030, v: 0 }]),
    { zeroBased: false, logY: true, fmtY: v => Math.round(v) + 'ms' });
  const azLabels = allZero.children.filter(c => c.tagName === 'text').slice(0, 3).map(c => c.textContent);
  eq('全 0 序列标尺清晰无负值无重复 0', azLabels, ['0ms', '1ms', '2ms']);

  // 4) 远离 0 的正数序列 (如内存 40..42 MiB) 仍自动放大区间, 不强拉到 0
  const highPos = el('svg');
  CHART.line(highPos, mk([{ t: 1000, v: 40 }, { t: 1030, v: 42 }]),
    { zeroBased: false, fmtY: v => v.toFixed(1) });
  const hpLabels = highPos.children.filter(c => c.tagName === 'text').slice(0, 3).map(c => Number(c.textContent));
  eq('远离 0 的正序列仍缩放聚焦', hpLabels[0] > 35 && hpLabels[0] < 40, true);

  // 5) 真含负值的数据仍允许负标尺
  const signed = el('svg');
  CHART.line(signed, mk([{ t: 1000, v: -10 }, { t: 1030, v: 20 }]),
    { fmtY: v => String(Math.round(v)) });
  const sLabels = signed.children.filter(c => c.tagName === 'text').slice(0, 3).map(c => Number(c.textContent));
  eq('真含负值的数据保留负标尺', sLabels[0] < 0, true);
})();

// 延迟配色阈值 (总览与 dialer 面板共用)
eq('latClass 阈值', [CHART.latClass(0), CHART.latClass(99), CHART.latClass(100), CHART.latClass(199), CHART.latClass(200), CHART.latClass(NaN)],
   ['', 'lat-good', 'lat-mid', 'lat-mid', 'lat-bad', '']);

// ---- 触屏: 按下=hover, 拖动=mousemove, 气泡在手指上方, 长按菜单被屏蔽 ----
(function () {
  const svg = el('svg');
  svg._width = 400;
  svg._height = 120;
  CHART.line(svg, [{ points: [{ t: 1000, v: 1 }, { t: 1030, v: 3 }], color: 'red', label: 'a' }],
    { fmtY: v => v + 'x' });

  eq('图表带 data-chart 标记', svg.attrs['data-chart'], '1');
  const styleEl = document.head.children.find(c => c.tagName === 'style');
  const css = styleEl ? styleEl.textContent : '';
  eq('注入的样式禁用长按放大镜', /-webkit-touch-callout:\s*none/.test(css) && /-webkit-user-select:\s*none/.test(css), true);
  eq('横向滑动交给图表, 竖向仍可滚页面', /touch-action:\s*pan-y/.test(css), true);
  eq('绑定了 contextmenu (长按菜单) 与 pointerup', typeof svg._handlers.contextmenu === 'function' &&
     typeof svg._handlers.pointerup === 'function', true);
  let prevented = 0;
  svg._handlers.contextmenu({ preventDefault() { prevented++; } });
  eq('长按菜单被拦下', prevented, 1);

  // 鼠标: 气泡在右下
  svg._handlers.pointermove({ clientX: 178, clientY: 60 });
  const tip = svg._chTip;
  tip._width = 120; tip._height = 40;   // 真实气泡比图表小
  const box = tip.getBoundingClientRect();
  eq('鼠标: 气泡在触点下方', Number(parseFloat(tip.style.top)) >= 60, true);
  eq('鼠标: 气泡在触点右侧', Number(parseFloat(tip.style.left)) >= 178, true);

  // 触摸: 气泡在手指上方
  svg._handlers.pointerdown({ clientX: 178, clientY: 300, pointerType: 'touch' });
  eq('触摸: 气泡在手指上方', parseFloat(tip.style.top) < 300, true);
  eq('触摸: 气泡高度仍在视口内', parseFloat(tip.style.top) >= 4, true);
  eq('触摸: 水平居中', Math.abs(parseFloat(tip.style.left) + box.width / 2 - 178) < 1, true);

  // 拖动时仍按触摸布局 (pointermove 带 pointerType)
  svg._handlers.pointermove({ clientX: 240, clientY: 300, pointerType: 'touch' });
  eq('拖动后仍在上方', parseFloat(tip.style.top) < 300, true);
  eq('拖动后跟随触点', Math.abs(parseFloat(tip.style.left) + box.width / 2 - 240) < 2, true);

  // 抬手: 先留着读数, 不立刻收起
  svg._handlers.pointerup({ clientX: 240, clientY: 300, pointerType: 'touch' });
  eq('抬手后气泡仍在', tip.style.display, 'block');
  svg._handlers.pointercancel();
  eq('取消 (页面开始滚动) 时收起', tip.style.display, 'none');
})();

// ---- viewBox 必须等于渲染尺寸 (否则浏览器等比缩放+居中, 图变窄且 hover 偏) ----
(function () {
  const svg = el('svg');
  svg._width = 400;
  svg._height = 130;   // CSS 高度
  CHART.line(svg, [{ points: [{ t: 1000, v: 1 }, { t: 1060, v: 5 }], color: 'red' }], { height: 150 });
  eq('viewBox 用渲染高度而非传入的 150', svg.attrs.viewBox, '0 0 400 130');
})();

// ---- hover: CSS 像素按 viewBox 反算 (含等比缩放与居中偏移) ----
(function () {
  // 元素被拉伸: viewBox 是 400x150, 实际渲染 400x100 -> scale=2/3, 左右各留 66.7
  const svg = el('svg');
  svg._width = 400;
  svg._height = 0;                 // 让它用传入的 height 画
  svg.setAttribute('viewBox', '0 0 400 150');
  const pts = [{ t: 1000, v: 1 }, { t: 1030, v: 3 }, { t: 1060, v: 5 }];
  CHART.line(svg, [{ points: pts, color: 'red' }], { height: 150 });
  eq('绘制时 viewBox 400x150', svg.attrs.viewBox, '0 0 400 150');

  // 之后元素变成 400x100 渲染
  svg._rect = { left: 0, top: 0, width: 400, height: 100 };
  // 想让 viewBox 里的 x=178 (t=1030 的位置) 被点到: clientX = 66.67 + 178*2/3
  const scale = Math.min(400 / 400, 100 / 150);
  const offX = (400 - 400 * scale) / 2;
  const clientX = offX + 178 * scale;
  svg._handlers.pointermove({ clientX });
  const guideX = Number(svg._chGuide.attrs.x1);
  // t=1030 在 plot [2, 354] 上的位置: 2 + 352*(30/60) = 178
  eq('拉伸后 hover 仍落在 t=1030', Math.abs(guideX - 178) < 1.5, true);
})();

// ---- 清空画布: CHART.clear 与空画布兜底都不能再弹出旧 hover 浮窗 ----
(function () {
  const svg = el('svg');
  svg._width = 400;
  svg._height = 120;
  const pts = [{ t: 1000, v: 10 }, { t: 1030, v: 20 }, { t: 1060, v: 30 }];
  CHART.line(svg, [{ points: pts, color: 'blue', label: 'sg' }], { fmtY: v => v + 'ms' });
  svg._handlers.pointermove({ clientX: 178, clientY: 60 });
  const tip = svg._chTip;
  eq('清空前 hover 浮窗显示', tip.style.display, 'block');

  CHART.clear(svg);
  eq('CHART.clear 清空子节点与几何状态', [svg.children.length, svg._chGeom, tip.style.display], [0, null, 'none']);
  svg._handlers.pointermove({ clientX: 178, clientY: 60 });
  eq('CHART.clear 后再 hover 不弹出浮窗', tip.style.display, 'none');

  // 兜底: 调用方绕过 CHART.clear 直接写 svg.innerHTML = ''
  CHART.line(svg, [{ points: pts, color: 'blue', label: 'sg' }], { fmtY: v => v + 'ms' });
  svg._handlers.pointermove({ clientX: 178, clientY: 60 });
  eq('重画后 hover 正常显示', tip.style.display, 'block');
  svg.innerHTML = '';
  svg._handlers.pointermove({ clientX: 178, clientY: 60 });
  eq('绕过 clear 清空画布后 hover 收起并清掉旧状态', [svg._chGeom, tip.style.display], [null, 'none']);
})();

// 偏好: 默认对数, 可关闭, 记在 localStorage
eq('默认用对数', [CHART.logPref('traffic'), CHART.logPref('latency')], [true, true]);
CHART.setLogPref('traffic', false);
eq('关掉后记住 (只影响流量)', [CHART.logPref('traffic'), store['dae.logTraffic'], CHART.logPref('latency')],
   [false, '0', true]);
CHART.setLogPref('latency', false);
eq('延迟单独关', [CHART.logPref('latency'), store['dae.logLatency']], [false, '0']);
CHART.setLogPref('traffic', true);
CHART.setLogPref('latency', true);
eq('再打开', [CHART.logPref('traffic'), CHART.logPref('latency')], [true, true]);


console.log(fail ? 'FAIL' : 'ok   全部通过');
process.exit(fail ? 1 : 0);
