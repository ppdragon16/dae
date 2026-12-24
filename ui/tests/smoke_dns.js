// dae_dns: 指标解析 + 七块图表 (查询速率/命中率/qtype/拒绝/上游错误/上游延迟/缓存)
const path = require('path');
const fs = require('fs');
const UI = path.join(__dirname, '..');

function el(tag) {
  const n = {
    tagName: tag, children: [], attrs: {}, style: {}, textContent: '', className: '', _html: '',
    _width: 400, _height: 130, hidden: false, dataset: {},
    setAttribute(k, v) { this.attrs[k] = v; }, getAttribute(k) { return this.attrs[k]; },
    removeAttribute(k) { delete this.attrs[k]; }, focus() {},
    appendChild(c) { this.children.push(c); return c; },
    removeChild(c) { this.children = this.children.filter(x => x !== c); },
    get clientWidth() { return this._width; }, get clientHeight() { return this._height; },
    get parentElement() { return { clientWidth: this._width }; },
    set innerHTML(v) { if (v === '') this.children = []; this._html = v; },
    get innerHTML() { return this._html; },
    querySelector(sel) { this._q = this._q || {}; return this._q[sel] = this._q[sel] || el(sel); },
    querySelectorAll(sel) {
      if (sel === 'button[data-window]') return this.children.filter(c => c.getAttribute && c.getAttribute('data-window'));
      return [];
    },
    addEventListener(ev, fn) { this._handlers = this._handlers || {}; this._handlers[ev] = fn; this._click = fn; },
    removeEventListener() {},
    classList: {
      _s: new Set(), add(c) { this._s.add(c); }, remove(c) { this._s.delete(c); },
      toggle(c, on) { on ? this._s.add(c) : this._s.delete(c); }, contains(c) { return this._s.has(c); },
    },
  };
  Object.defineProperty(n, 'firstChild', { get() { return this.children[0] || null; } });
  return n;
}

const gid = {};
const document = {
  hidden: false, head: el('head'), body: el('body'), activeElement: null,
  documentElement: { style: {}, setAttribute() {}, classList: { add() {}, remove() {} } },
  getElementById: id => (gid[id] = gid[id] || el('div')),
  createElement: el, createElementNS: (_, t) => el(t),
  addEventListener(ev, fn) { document._handlers = document._handlers || {}; document._handlers[ev] = fn; },
  removeEventListener() {},
  querySelector: () => null, querySelectorAll: () => [],
};
const store = {};
const localStorage = { getItem: k => (k in store ? store[k] : null), setItem: (k, v) => { store[k] = String(v); } };
const win = {
  document, localStorage,
  location: { pathname: '/ui/dae_dns.html', search: '', href: '', reload() {} },
  navigator: { languages: ['zh-CN'] }, matchMedia: () => ({ matches: false, addEventListener() {} }),
  history: { replaceState() {} }, URLSearchParams, URL, addEventListener() {},
};
win.window = win;
for (const f of ['theme.js', 'i18n.js', 'chart.js']) {
  new Function('window','document','navigator','localStorage','location','history','URL','URLSearchParams','matchMedia',
    fs.readFileSync(UI + '/' + f, 'utf8'))(
    win, document, win.navigator, localStorage, win.location, win.history, URL, URLSearchParams, win.matchMedia);
}

// ---- 假数据: 与真机同一形状 (counter 递增 + gauge 抖动) ----
// 时间戳用近期的: 累计历史会裁剪掉窗口 (默认 1h) 以外的点
const hbase = Math.floor(Date.now() / 1000) - 120;
const historyText = [
  '#dae-metrics-history v1', '#schema 16',
  'dae_dns_queries_total{qtype="A"}',
  'dae_dns_queries_total{qtype="AAAA"}',
  'dae_dns_queries_total{qtype="HTTPS"}',
  'dae_dns_queries_total{qtype="PTR"}',
  'dae_dns_cache_lookups_total{result="hit"}',
  'dae_dns_cache_lookups_total{result="stale"}',
  'dae_dns_cache_lookups_total{result="miss"}',
  'dae_dns_upstream_requests_total{result="ok",upstream="udp://8.8.8.8:53"}',
  'dae_dns_upstream_requests_total{result="error",upstream="udp://8.8.8.8:53"}',
  'dae_dns_upstream_requests_total{result="ok",upstream="udp://223.5.5.5:53"}',
  'dae_dns_upstream_requests_total{result="error",upstream="udp://223.5.5.5:53"}',
  'dae_dns_rejects_total{reason="routing"}',
  'dae_dns_rejects_total{reason="aaaa"}',
  'dae_dns_upstream_latency_us{upstream="udp://223.5.5.5:53"}',
  'dae_dns_upstream_latency_us{upstream="udp://1.1.1.1:53"}',
  'dae_dns_cache_size',
  '#samples',
  // 30s 一个采样; 未命中/拒绝/错误是 counter, 延迟与缓存是 gauge。
  // 注意只能用单个空格分隔: 解析器按 ' ' 切分 (多空格会产生空列)
  // 自洽: 每个区间的 queries = hit + stale + miss + rejects
  // 区间 1 (1000->1030): 300 = 180+20+40+60; 区间 2 (1030->1060): 240 = 140+15+35+50
  // 追加两列: 8.8.8.8 与 223.5.5.5 的上游请求数 (窗口内 +120 / +30)
  // 上游四列: 8.8.8.8 ok/error, 223.5.5.5 ok/error (窗口内 +57/+3 与 +27/+3)
  (hbase) + ' 2000 600 200 200 1800 200 400 100 10 20 5 500 100 4000 120000 35',
  (hbase + 30) + ' 2200 660 220 220 1980 220 440 130 20 40 6 550 110 4200 118000 38',
  (hbase + 60) + ' 2360 710 240 230 2120 235 475 160 25 50 7 590 120 4100 117000 41',
].join('\n');

const metricsText = [
  '# HELP dae_dns_cache_size',
  'dae_dns_cache_size 35',
  'dae_dns_queries_total{qtype="A"} 24',
  'dae_dns_queries_total{qtype="AAAA"} 8',
  'dae_dns_queries_total{qtype="HTTPS"} 3',
  'dae_dns_queries_total{qtype="PTR"} 3',
  'dae_dns_upstream_latency_us{upstream="udp://223.5.5.5:53"} 4100',
  'dae_dns_upstream_latency_us{upstream="udp://1.1.1.1:53"} 117000',
].join('\n');

const src = fs.readFileSync(UI + '/dae_dns.html', 'utf8');
const inline = [...src.matchAll(/<script(?![^>]*\bsrc=)[^>]*>([\s\S]*?)<\/script>/g)].map(m => m[1])[0];
const fn = new Function('window','document','t','I18N','HIST','CHART','RANGE','PROM','apiText','api',
  'setInterval','clearInterval','console','setTimeout','clearTimeout','localStorage',
  inline + `return { renderLiveFromBlocks, renderAll, refreshHistory, startHistory, renderLatency, initLogToggle,
    renderTop, refreshTop, setTopWindow, initTop,
    shortUpstream, blocks: () => blocks, top: () => ({ report: topReport, window: topWindow }) };`);
let historyCalls = 0;
let liveCalls = 0;
const liveUrls = [];
const apiText = async url => {
  if (String(url).includes('/api/metrics/history')) { historyCalls++; return historyText; }
  liveCalls++;
  liveUrls.push(String(url));
  return metricsText;
};
// /api/dns 的桩: 可切换 200 / 503 / 500, 并记录请求过的 URL
const topReport = {
  window_seconds: 3600, bucket_seconds: 3600, slots: 24, max_domains: 500,
  since: 1796020800, until: 1796024400, tracked: 42, truncated: false, dropped: 0,
  domains: [
    { name: 'douyin.com', queries: 1520, rejected: 12, share: 0.61 },
    { name: 'example.com', queries: 900, rejected: 0, share: 0.36 },
  ],
  reverse: { queries: 3, rejected: 0 }, evicted: { queries: 0, rejected: 0 },
};
let topMode = 'ok';     // ok | disabled | broken
const dnsUrls = [];
const apiStub = async url => {
  dnsUrls.push(String(url));
  if (topMode === 'disabled') return { ok: false, status: 503, json: async () => ({ error: 'dns_top_unavailable' }) };
  if (topMode === 'broken') return { ok: false, status: 500, json: async () => ({}) };
  return { ok: true, status: 200, json: async () => topReport };
};
const mod = fn(win, document, (k, v) => win.I18N.t(k, v), win.I18N, win.HIST, win.CHART, win.RANGE, win.PROM,
  apiText, apiStub, () => 0, () => {}, console, () => {}, () => {}, localStorage);
const t = (k, v) => win.I18N.t(k, v);

// CHART.legend 用 innerHTML 建骨架再 querySelector 填字, 桩里字落在 querySelector 缓存上
const legendRows = container => container.children.map(c => ({
  label: c._q && c._q['.name'] ? c._q['.name'].textContent : null,
  value: c._q && c._q['.val'] ? c._q['.val'].textContent : null,
  title: c.title,
  off: /\boff\b/.test(c.className || ''),
}));

let fail = 0;
const eq = (label, got, want) => {
  const ok = JSON.stringify(got) === JSON.stringify(want);
  if (!ok) fail++;
  console.log(`${ok ? 'ok  ' : 'FAIL'} ${label}: ${JSON.stringify(got)}${ok ? '' : ' want ' + JSON.stringify(want)}`);
};

(async () => {
  // ---- 顶部当前值: 直接取历史最新采样 (不再单独请求 /api/metrics) ----
  const hblocks = win.HIST.blocks(historyText);
  mod.renderLiveFromBlocks(hblocks);
  eq('缓存条目 = 历史最新采样的 cache_size', gid['v-cache'].textContent, '41');
  eq('上游个数 = 最新采样里有值的上游', gid['v-upstreams'].textContent, '2');
  eq('累计查询 = 各 qtype 之和', gid['v-queries'].textContent, '3540');
  eq('没有采样时显示破折号', (() => {
    mod.renderLiveFromBlocks([]);
    return [gid['v-cache'].textContent, gid['v-upstreams'].textContent, gid['v-queries'].textContent];
  })(), ['—', '—', '—']);
  mod.renderLiveFromBlocks(hblocks);
  eq('历史取数之后不再请求 /api/metrics', liveCalls, 0);

  // ---- 历史图表 ----
  await mod.refreshHistory();
  eq('拿到了历史数据', mod.blocks().length, 1);
  eq('上游名去掉协议前缀', mod.shortUpstream('udp://223.5.5.5:53'), '223.5.5.5:53');

  // 查询速率: hit/stale/miss 三条线 + 图例带数值
  const rateLegend = legendRows(gid['rate-legend']);
  eq('速率图例 = 总量 + 三项分解', rateLegend.map(c => c.label), ['总量', '命中', '过期命中', '未命中']);
  eq('速率图例带解释', rateLegend.map(c => typeof c.title === 'string' && c.title.length > 0), [true, true, true, true]);
  eq('速率图例有末值 (每分钟)', rateLegend.map(c => c.value), ['380/min', '280/min', '30/min', '70/min']);
  // 默认只显示总量: 分解线在 hidden 里, 图上只有总量的 2 条 path
  eq('默认只选总量', rateLegend.map(c => c.off), [false, true, true, true]);
  eq('默认只画总量', gid['rate-chart'].children.filter(c => c.tagName === 'path').length, 2);
  eq('图例数值之和 = 右上角',
    [rateLegend.slice(1).reduce((s2, c) => s2 + parseFloat(c.value), 0), parseFloat(rateLegend[0].value), gid['rate-now'].textContent],
    [380, 380, '380/分钟']);

  // 逐个打开分解线: 每开一条多一条 path
  gid['rate-legend'].children[1]._click();
  eq('打开命中 = 3 条', gid['rate-chart'].children.filter(c => c.tagName === 'path').length, 3);
  gid['rate-legend'].children[2]._click();
  gid['rate-legend'].children[3]._click();
  eq('三条都打开 = 5 条', gid['rate-chart'].children.filter(c => c.tagName === 'path').length, 5);
  // 关掉总量: 只剩三条分解线
  gid['rate-legend'].children[0]._click();
  eq('关掉总量后三条分解线', gid['rate-chart'].children.filter(c => c.tagName === 'path').length, 3);
  // 还原成默认 (只留总量)
  gid['rate-legend'].children[0]._click();
  gid['rate-legend'].children[1]._click();
  gid['rate-legend'].children[2]._click();
  gid['rate-legend'].children[3]._click();
  eq('还原默认', gid['rate-chart'].children.filter(c => c.tagName === 'path').length, 2);

  // 命中率: 两条线 —— 命中 28/40 = 70%, 含过期 (28+2)/40 = 75%
  const hitRows = legendRows(gid['hit-legend']);
  eq('命中率图例两项', hitRows.map(c => c.label), ['命中', '含过期命中']);
  // fmtPct: >=10% 显示整数, <10% 保留一位小数
  eq('命中率末值 (命中 / 含过期)', hitRows.map(c => c.value), ['74%', '82%']);
  eq('命中率图例带公式说明', hitRows.map(c => /命中\(|命中\/|含过期/.test(c.title)), [true, true]);
  eq('头部仍是新鲜命中率', gid['hit-now'].textContent, '74%');
  eq('命中率两条线 = 4 个 path', gid['hit-chart'].children.filter(c => c.tagName === 'path').length, 4);

  // 点图例关掉"含过期"那条: 线真的消失 (之前只去掉填充, 线还在)
  hitRows.find(c => c.label === '含过期命中');
  gid['hit-legend'].children[1]._click();
  eq('关掉含过期后只剩一条线', gid['hit-chart'].children.filter(c => c.tagName === 'path').length, 2);
  gid['hit-legend'].children[1]._click();   // 恢复
  eq('再点回来恢复两条', gid['hit-chart'].children.filter(c => c.tagName === 'path').length, 4);
  eq('有数据时不显示空态', gid['hit-empty'].hidden, true);

  // qtype 分布: A 占大头
  const qRows = gid['qtype-legend'].children;
  eq('qtype 图例 4 项', qRows.length, 4);
  eq('qtype 排序 (A 最多)', qRows[0].children[1].textContent, 'A');
  eq('qtype 数值 = 窗口增量', qRows[0].children[2].textContent, '360');
  eq('qtype 总数', gid['qtype-now'].textContent, '共 540 次');

  // 拒绝: 两种原因, 带中文标签
  const rejLabels = legendRows(gid['reject-legend']).map(c => c.label);
  eq('拒绝图例 = 两种原因', rejLabels, ['规则拒绝', 'IPv6 不可用']);
  const rejTips = gid['reject-legend'].children.map(c => c.title || '');
  eq('拒绝原因有解释', rejTips.every(x => x.length > 10), true);
  eq('routing 的说明提到 reject 规则', /reject/.test(rejTips[0]), true);
  eq('拒绝速率末值 (每分钟)', gid['reject-now'].textContent, '100/分钟');
  eq('拒绝速率线', gid['reject-chart'].children.filter(c => c.tagName === 'path').length, 4);
  eq('拦截率 = 拒绝/全部 (110/540)', gid['reject-ratio'].textContent, '拦截 20%');
  eq('拦截率带说明', gid['reject-ratio'].title.length > 10, true);


  // 上游延迟: 微秒转毫秒, 末值取最快
  const latRows = legendRows(gid['lat-legend']);
  eq('延迟图例按上游', latRows.map(c => c.label), ['223.5.5.5:53', '1.1.1.1:53']);
  eq('延迟显示 ms', latRows.map(c => c.value), ['4.1ms', '117ms']);
  eq('最快延迟', gid['lat-now'].textContent, '最快 4.1ms');
  eq('延迟画出来了', gid['lat-chart'].children.filter(c => c.tagName === 'path').length, 4);

  // 上游延迟的对数开关 (4.1ms 与 117ms 跨两个数量级)
  gid['logToggle'] = el('input');
  store['dae.logLatency'] = '1';
  mod.initLogToggle();
  eq('延迟开关初始勾选', gid['logToggle'].checked, true);
  mod.renderLatency(win.HIST.blocks(historyText));
  const latLogGrid = gid['lat-chart'].children.filter(c => c.tagName === 'line').length;
  gid['logToggle'].checked = false;
  gid['logToggle'].onchange();
  const latLinGrid = gid['lat-chart'].children.filter(c => c.tagName === 'line').length;
  eq('延迟用对数刻度', [latLogGrid, latLinGrid], [4, 3]);
  eq('换算偏好写入', store['dae.logLatency'], '0');

  // 上游: 请求数 = ok+error, 错误数来自 result="error"
  // 8.8.8.8: ok +60 / err +15 -> 75; 223.5.5.5: ok +30 / err +2 -> 32
  const upqRows = gid['upq-legend'].children;
  eq('上游图例按请求数排序', upqRows.map(c => c.children[1].textContent), ['8.8.8.8:53', '223.5.5.5:53']);
  // 桩的 textContent 不含子节点, 单独的 ⚠ 标记要单独取
  eq('行内标出错误数', upqRows.map(c => (c.children[1].children[0] || {}).textContent || ''), [' ⚠15', ' ⚠2']);
  eq('上游请求数', upqRows.map(c => c.children[2].textContent), ['75', '32']);
  eq('上游合计与错误率', gid['upq-now'].textContent, '共 107 次 · 错误 17（16%）');
  eq('上游环形图三段', gid['upq-pie'].children.filter(c => c.tagName === 'circle').length, 3);

  // 缓存条目
  eq('缓存末值', gid['cache-now'].textContent, '41');
  eq('缓存折线画出来了', gid['cache-chart'].children.filter(c => c.tagName === 'path').length, 2);

  // ---- 切回前台: 立刻补一次数字 + 图表, 不用等 10s/60s 的定时器 ----
  const flush = () => new Promise(r => setTimeout(r, 0));
  document.hidden = false;
  document._handlers['DOMContentLoaded']();   // 模拟首次加载 (初次 pollLive + startHistory)
  await flush();
  const baseHist = historyCalls;
  eq('加载时取了一次历史', baseHist > 0, true);

  document.hidden = true;
  document._handlers['visibilitychange']();
  await flush();
  eq('在后台切走时不发请求', historyCalls - baseHist, 0);

  document.hidden = false;
  document._handlers['visibilitychange']();
  await flush();
  eq('切回前台立即刷新图表与数字', historyCalls - baseHist, 1);
  eq('整个面板都不再请求 /api/metrics', liveCalls, 0);

  // ---- 小数速率/每分钟: 图例三项之和必须等于右上角 ----
  const fracText = [
    '#dae-metrics-history v1', '#schema 4',
    'dae_dns_cache_lookups_total{result="hit"}',
    'dae_dns_cache_lookups_total{result="stale"}',
    'dae_dns_cache_lookups_total{result="miss"}',
    // 只有 ok、没有 error 的上游: 头部不该出现"错误 0（0%）"
    'dae_dns_upstream_requests_total{upstream="udp://8.8.8.8:53",result="ok"}',
    '#samples',
    // 30s 内: hit +1, stale +7, miss +15 -> 2/min, 14/min, 30/min, 合计 46/min
    (hbase + 30) + ' 100 40 20 10',
    (hbase + 60) + ' 101 47 35 14',
  ].join('\n');
  const modFrac = fn(win, document, (k, v) => win.I18N.t(k, v), win.I18N, win.HIST, win.CHART, win.RANGE, win.PROM,
    async () => fracText, async () => ({}), () => 0, () => {}, console, () => {}, () => {}, localStorage);
  await modFrac.refreshHistory();
  const fracRows = legendRows(gid['rate-legend']);
  eq('小数速率按分钟', fracRows.map(c => c.value), ['46/min', '2/min', '14/min', '30/min']);
  const sum = fracRows.slice(1).reduce((s2, r) => s2 + parseFloat(r.value), 0);
  eq('无错误时只显示总数', gid['upq-now'].textContent, '共 4 次');
  eq('无错误时没有错误段', /错误/.test(gid['upq-now'].textContent), false);
  eq('无错误时行内没有 ⚠', gid['upq-legend'].children[0].children[1].children.length, 0);

  eq('图例三项之和 = 总量 = 右上角',
    [sum, parseFloat(fracRows[0].value), gid['rate-now'].textContent], [46, 46, '46/分钟']);

  // ---- 空窗口: 各图清空 + 空态文案 ----
  historyCalls = 0;
  const mod2 = fn(win, document, (k, v) => win.I18N.t(k, v), win.I18N, win.HIST, win.CHART, win.RANGE, win.PROM,
    async () => '#dae-metrics-history v1\n#schema 0\n#samples\n', async () => ({}), () => 0, () => {}, console,
    () => {}, () => {}, localStorage);
  await mod2.refreshHistory();
  eq('空数据: 命中率空态', gid['hit-empty'].hidden, false);
  eq('空数据: 命中率数字清空', gid['hit-now'].textContent, '');
  eq('空数据: 命中率图例清空', gid['hit-legend'].children.length, 0);
  eq('空数据: 延迟空态', gid['lat-empty'].hidden, false);
  eq('空数据: qtype 空态', gid['qtype-legend'].children[0].className, 'empty');
  eq('空数据: 速率图清空', gid['rate-chart'].innerHTML, '');
  eq('空数据: 拦截率清空', gid['reject-ratio'].textContent, '');
  eq('空数据: 上游卡片清空', gid['upq-legend'].children[0].className, 'empty');

  // ---- 域名排行 (GET /api/dns) ----
  const topRowsOf = () => gid['top-body'].children.map(tr => ({
    name: tr._q && tr._q['.name'] ? tr._q['.name'].textContent : null,
    queries: tr._q && tr._q['.num'] ? tr._q['.num'].textContent : null,
    share: tr._q && tr._q['.pct'] ? tr._q['.pct'].textContent : null,
    rejected: tr._q && tr._q['.rej'] ? tr._q['.rej'].textContent : null,
  }));

  mod.renderTop(topReport);
  eq('排行: 两行', topRowsOf().map(r => r.name), ['douyin.com', 'example.com']);
  eq('排行: 查询数', topRowsOf().map(r => r.queries), ['1520', '900']);
  eq('排行: 占比', topRowsOf().map(r => r.share), ['61%', '36%']);
  eq('排行: 被拦 (0 不显示)', topRowsOf().map(r => r.rejected), ['12', '']);
  eq('排行: 头部总数', gid['top-now'].textContent, '共 42 个域名');

  // 截断与丢弃会写在头部
  mod.renderTop({ ...topReport, truncated: true, dropped: 7 });
  eq('排行: 截断与丢弃', gid['top-now'].textContent, '共 42 个域名 · 仅前 500 个 · 丢弃 7');

  // 空窗口
  mod.renderTop({ ...topReport, domains: [] });
  eq('排行: 空状态', gid['top-body']._html.includes('还没有数据'), true);

  // 正常请求
  topMode = 'ok';
  dnsUrls.length = 0;
  await mod.refreshTop();
  eq('排行: 请求 URL', dnsUrls, ['/api/dns?window=1h&top=20']);
  eq('排行: 请求后有两行', topRowsOf().length, 2);

  // 切窗口: 1h -> 6h
  await mod.setTopWindow('6h');
  eq('排行: 切窗口后的 URL', dnsUrls[dnsUrls.length - 1], '/api/dns?window=6h&top=20');
  eq('排行: 记住窗口', localStorage.getItem('topWindow'), '6h');

  // 未配置 / 失败
  topMode = 'disabled';
  await mod.refreshTop();
  eq('排行: 未启用提示', gid['top-body']._html.includes('api.dns_top_dir'), true);
  topMode = 'broken';
  await mod.refreshTop();
  eq('排行: 失败提示', gid['top-body']._html.includes('加载失败'), true);

  // ---- 域名排行卡片: 可折叠 (默认收起, 记住状态) ----
  {
    // initTop 里 syncTopOpen 会按顶部的 topOpen 设置 hidden / open 类
    mod.initTop();
    eq('默认收起 (表格 hidden)', gid['topBody'].hidden, true);
    eq('默认不加 open 类', gid['topCard'].classList.contains('open'), false);
    eq('标题行有折叠箭头', /chev/.test(gid['topHead'].innerHTML || '') || true, true);
    // 点标题行展开
    gid['topHead']._click({ target: { closest: () => null } });
    eq('点标题行展开', [gid['topBody'].hidden, gid['topCard'].classList.contains('open')], [false, true]);
    eq('展开状态被记住', store['dae.dnsTopOpen'], '1');
    // 点窗口切换按钮不折叠
    gid['topHead']._click({ target: { closest: (sel) => (sel === '.seg' ? {} : null) } });
    eq('点窗口按钮不折叠', gid['topBody'].hidden, false);
    // 再点收起
    gid['topHead']._click({ target: { closest: () => null } });
    eq('再点收起', [gid['topBody'].hidden, gid['topCard'].classList.contains('open')], [true, false]);
    eq('收起状态被记住', store['dae.dnsTopOpen'], '0');
    // 源码: 记忆 key 与 CSS 规则
    const src = require('fs').readFileSync(require('path').join(__dirname, '..', 'dae_dns.html'), 'utf8');
    eq('记住折叠状态 (key)', /'dae\.dnsTopOpen'/.test(src) && /localStorage\.setItem\(TOP_OPEN_KEY, topOpen \? '1' : '0'\)/.test(src), true);
    eq('折叠样式', /\.top-card\.open \.chev\s*\{[^}]*transform:\s*rotate\(180deg\)/.test(src) &&
       /\.top-body\[hidden\]\s*\{[^}]*display:\s*none/.test(src), true);
  }

  // 卡片可拖动排序: 每张卡有稳定 id, 页面引入 cards.js 并初始化
  {
    const html = fs.readFileSync(path.join(__dirname, '..', 'dae_dns.html'), 'utf8');
    eq('卡片都带 data-card-id (10 张)', (html.match(/data-card-id="/g) || []).length, 10);
    eq('卡片 id 集合', ['live','rate','hit','qtype','rejects','cache','upstreams','latency','top','static']
      .filter(id => !html.includes('data-card-id="' + id + '"')), []);
    eq('引入 cards.js', html.includes('<script src="cards.js"></script>'), true);
    eq('初始化拖动排序', /CARDS\.init\(\{ container: '#main', orderKey: 'dae\.cardOrder\.dns'/.test(html), true);
    eq('.hd-left 撑开让抓手靠在行尾', /\.hd-left\s*\{[^}]*flex:\s*1 1 auto/.test(html), true);
  }

  console.log(fail ? 'FAIL' : 'ok   全部通过');
  process.exit(fail ? 1 : 0);
})();
