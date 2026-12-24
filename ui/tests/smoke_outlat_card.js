// 出口时延卡片: 每个出口当前选中 dialer 的时延趋势 (dae_check_latency 历史), 与饼图共用窗口
const path = require('path');
const UI = path.join(__dirname, '..');

const fs = require('fs');
function el(tag) {
  const n = {
    tagName: tag, children: [], attrs: {}, style: {}, textContent: '', _html: '', _width: 300, _height: 150,
    setAttribute(k, v) { this.attrs[k] = v; }, getAttribute(k) { return this.attrs[k]; },
    removeAttribute(k) { delete this.attrs[k]; }, focus() {},
    appendChild(c) { this.children.push(c); return c; },
    removeChild(c) { this.children = this.children.filter(x => x !== c); },
    get clientWidth() { return this._width; }, get clientHeight() { return this._height; },
    get parentElement() { return { clientWidth: this._width }; },
    set innerHTML(v) { if (v === '') { this.children = []; this._html = ''; } this._html = v; },
    get innerHTML() { return this._html; },
    querySelector(sel) { this._q = this._q || {}; return this._q[sel] = this._q[sel] || el(sel); },
    querySelectorAll(sel) {
      if (sel === 'button[data-window]') return this.children.filter(c => c.getAttribute && c.getAttribute('data-window'));
      return [];
    },
    addEventListener() {}, classList: { add() {}, toggle() {}, remove() {} },
  };
  Object.defineProperty(n, 'firstChild', { get() { return this.children[0] || null; } });
  return n;
}
const src = fs.readFileSync(UI + '/index.html', 'utf8');
const inline = [...src.matchAll(/<script(?![^>]*\bsrc=)[^>]*>([\s\S]*?)<\/script>/g)].map(m => m[1])[0];
const gid = {};
let fetchText = '';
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
const fn = new Function('document','window','t','I18N','apiText','api','setInterval','clearInterval','console','setTimeout','clearTimeout','localStorage','HIST','CHART','RANGE','PROM', inline + `
  return { pollHistory, renderOutLatency, outLatSeries, syncRangeLabels, RANGE,
    setOutRows: r => { outboundRows = r; } };`);
let apiUrls = [];
const apiText = async (url) => { apiUrls.push(url); return fetchText; };
const mod = fn(document, win, win.t, win.I18N, apiText, async () => ({}), () => 0, noop, console, noop, noop,
  localStorage, win.HIST, win.CHART, win.RANGE, win.PROM);

let fail = 0;
const eq = (label, got, want) => {
  const ok = JSON.stringify(got) === JSON.stringify(want);
  if (!ok) fail++;
  console.log(`${ok ? 'ok  ' : 'FAIL'} ${label}: ${JSON.stringify(got)}${ok ? '' : ' want ' + JSON.stringify(want)}`);
};

(async () => {
  // 两个出口: us 的排名在 1000/1030/1060 分别是 d1/d2/d1 (中间换过 dialer),
  // mix 一直是 d3; direct 是内置出口 (历史里没有系列, 自然跳过)
  mod.setOutRows([
    { outbound: 'us', dialer: 'd1', network: 'tcp4' },
    { outbound: 'mix', dialer: 'd3', network: 'tcp4' },
    { outbound: 'direct', dialer: 'direct', network: 'tcp4' },
  ]);
  // 时间戳用"刚过去几分钟"的: 累计数据会按当前时间范围裁剪掉窗口外的点.
  const hbase = Math.floor(Date.now() / 1000) - 300;
  const T = n => String(hbase + n * 30);
  fetchText = [
    '#dae-metrics-history v1', '#schema 6',
    'dae_check_latency{outbound="us",subtag="ddo",dialer="d1",network="tcp4"}',
    'dae_check_latency{outbound="us",subtag="ddo",dialer="d2",network="tcp4"}',
    'dae_dialer_select_index{outbound="us",subtag="ddo",dialer="d1",network="tcp4"}',
    'dae_dialer_select_index{outbound="us",subtag="ddo",dialer="d2",network="tcp4"}',
    'dae_check_latency{outbound="mix",subtag="evo",dialer="d3",network="tcp4"}',
    'dae_dialer_select_index{outbound="mix",subtag="evo",dialer="d3",network="tcp4"}',
    '#samples',
    T(0) + ' 120 90 0 1 80 0',
    T(1) + ' 150 100 1 0 85 0',
    T(2) + ' 130 110 0 1 90 0',
    T(3) + ' 140 120 999 999 95 0',
  ].join('\n');
  await mod.pollHistory();
  eq('合并后的历史请求带这两个指标', /dae_check_latency,dae_dialer_select_index/.test(apiUrls[apiUrls.length - 1]), true);

  // 按当时排名还原: T(0) d1=120, T(1) d2=100, T(2) d1=130, T(3) 全 999 -> 不取
  const blocks = win.HIST.blocks(fetchText);
  eq('us: 取当时排第一的 dialer 的时延',
     mod.outLatSeries(blocks, 'us').map(p => [p.t, p.v]),
     [[hbase, 120], [hbase + 30, 100], [hbase + 60, 130]]);
  eq('mix: 一直是 d3', mod.outLatSeries(blocks, 'mix').map(p => [p.t, p.v]),
     [[hbase, 80], [hbase + 30, 85], [hbase + 60, 90], [hbase + 90, 95]]);

  const svg = gid['spark-outlat'];
  eq('两条线 (面积+描边 各 2)', svg.children.filter(c => c.tagName === 'path').length, 4);
  const labels = svg.children.filter(c => c.tagName === 'text');
  eq('纵轴单位是 ms', labels.some(t => /ms$/.test(t.textContent)), true);

  const legend = gid['outLatLegend'];
  eq('图例 2 项 (内置出口跳过)', legend.children.length, 2);
  const row0 = legend.children[0], row1 = legend.children[1];
  eq('图例名字是出口名 (大写)', [row0._q['.name'].textContent, row1._q['.name'].textContent], ['US', 'MIX']);
  eq('图例值是最后一个采样 (ms)', [row0._q['.val'].textContent, row1._q['.val'].textContent], ['130ms', '95ms']);

  // 每个网络各排各的: tcp6 排第一的是 d1, tcp4 排第一的是 d2; 按 tcp6->tcp4 取第一个
  // 有存活 dialer 的网络 (tcp6) -> d1 的时延
  fetchText = [
    '#dae-metrics-history v1', '#schema 4',
    'dae_check_latency{outbound="us",subtag="ddo",dialer="d1",network="tcp6"}',
    'dae_check_latency{outbound="us",subtag="ddo",dialer="d2",network="tcp4"}',
    'dae_dialer_select_index{outbound="us",subtag="ddo",dialer="d1",network="tcp6"}',
    'dae_dialer_select_index{outbound="us",subtag="ddo",dialer="d2",network="tcp4"}',
    '#samples', '1000 110 90 0 0',
  ].join('\n');
  const b2 = win.HIST.blocks(fetchText);
  eq('按网络顺序取第一个有排名的 (tcp6 -> d1 的 110)', mod.outLatSeries(b2, 'us').map(p => p.v), [110]);

  // 窗口尺寸变化 (拖卡片/转屏): resize 时出口时延也要重画
  eq('resize 时重画出口时延', /addEventListener\('resize'[\s\S]{0,300}?if \(outLatBlocks\) renderOutLatency\(\)/.test(fs.readFileSync(UI + '/index.html', 'utf8')), true);

  // 空数据: 切范围会重新全量取 (增量轮询会保留已有点), 换成空响应 -> 清空图
  mod.RANGE.current = '30m';
  fetchText = '';
  await mod.pollHistory();
  eq('无数据显示空图 + 空图例', [gid['spark-outlat'].children.length, gid['outLatLegend'].children.length], [0, 0]);

  // 窗口标签
  mod.RANGE.current = '1h';
  mod.syncRangeLabels();
  eq('范围文字已填', /最近|last/.test(gid['outLatRange'].textContent) || gid['outLatRange'].textContent.length > 0, true);

  // 没有历史的 outbound 不画线
  fetchText = '';
  await mod.pollHistory();
  mod.setOutRows([{ outbound: 'zz', dialer: 'd', network: 'tcp4' }]);
  mod.renderOutLatency();
  eq('没有历史的出口不画线', [gid['spark-outlat'].children.length, gid['outLatLegend'].children.length], [0, 0]);

  console.log(fail ? 'FAIL' : 'ok   全部通过');
  process.exit(fail ? 1 : 0);
})();
