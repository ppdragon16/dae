// dae_conn: 顶部趋势卡片常驻 (每秒刷新不重建) + 按 outbound|subtag 分组 + 图例显隐
const path = require('path');
const UI = path.join(__dirname, '..');

const fs = require('fs');
function el(tag) {
  const n = {
    tagName: tag, children: [], attrs: {}, style: {}, textContent: '', className: '', _html: '', _id: '',
    dataset: {}, _width: 800, _height: 150, value: '', selectionStart: 0,
    focus() { this._focused = true; }, setSelectionRange() {}, select() {},
    setAttribute(k, v) { this.attrs[k] = v; }, getAttribute(k) { return this.attrs[k]; },
    removeAttribute(k) { delete this.attrs[k]; }, focus() {},
    appendChild(c) { c._parent = this; this.children.push(c); return c; },
    remove() {
      this._removed = true;
      if (this._parent) this._parent.children = this._parent.children.filter(x => x !== this);
    },
    get clientWidth() { return this._width; }, get clientHeight() { return this._height; },
    getBoundingClientRect() { return { top: this._top || 0, left: 0, right: 800, bottom: 600, width: 800, height: this._height }; },
    get parentElement() { return { clientWidth: this._width }; },
    set innerHTML(v) { if (v === '') { this.children = []; } this._html = v; },
    get innerHTML() { return this._html; },
    querySelector(sel) { this._q = this._q || {}; return this._q[sel] = this._q[sel] || el(sel); },
    querySelectorAll() { return []; },
    addEventListener(_, fn) { this._click = fn; },
    classList: {
      _s: new Set(), add(c) { this._s.add(c); }, remove(c) { this._s.delete(c); },
      contains(c) { return this._s.has(c); }, toggle(c, on) { on ? this._s.add(c) : this._s.delete(c); },
    },
  };
  Object.defineProperty(n, 'firstChild', { get: () => n.children[0] || null });
  Object.defineProperty(n, 'id', {
    get() { return this._id; },
    set(v) { this._id = v; if (v) byId[v] = this; },
  });
  return n;
}
const gid = {};  // 保留以防页面内部用到
const byId = {};
const doc = {
  hidden: false,
  documentElement: { style: {}, setAttribute() {}, classList: { add() {}, remove() {} } },
  // 只返回真正注册过的 id: ensureLayout 的 "if (#body 已存在) return" 才能生效
  getElementById: id => byId[id] || null,
  createElement: el, createElementNS: (_, t) => el(t),
  addEventListener(ev, fn) { (doc._ev = doc._ev || {})[ev] = fn; }, body: el('body'), head: el('head'),
  querySelector: () => null, querySelectorAll: () => [],
};
const store = {};
const localStorage = { getItem: k => store[k] ?? null, setItem: (k, v) => { store[k] = v; }, removeItem: k => { delete store[k]; } };
const win = {
  document: doc, localStorage,
  location: { pathname: '/ui/dae_conn.html', search: '', href: '', reload() {} },
  navigator: { languages: ['zh-CN'] },
  matchMedia: () => ({ matches: false, addEventListener() {} }),
  history: { replaceState() {} },
  URLSearchParams, URL, scrollY: 0, scrollTo() {}, innerHeight: 800, pageYOffset: 0,
  addEventListener(ev, fn) { (win._ev = win._ev || {})[ev] = fn; },
};
win.window = win;
for (const f of ['theme.js', 'i18n.js', 'chart.js']) {
  new Function('window','document','navigator','localStorage','location','history','URL','URLSearchParams','matchMedia',
    fs.readFileSync(UI + '/' + f, 'utf8'))(
    win, doc, win.navigator, localStorage, win.location, win.history, URL, URLSearchParams, win.matchMedia);
}

// 时间戳用近期的: 累计历史会裁剪掉窗口 (默认 1h) 以外的点
const hbase = Math.floor(Date.now() / 1000) - 120;
const historyText = [
  '#schema 3',
  'dae_active_connections{outbound="us",subtag="ddo",dialer="d1",network="tcp4"}',
  'dae_active_connections{outbound="us",subtag="ddo",dialer="d1",network="tcp6"}',
  'dae_active_connections{outbound="mix",subtag="evo",dialer="d2",network="tcp4"}',
  '#samples', (hbase) + ' 3 4 7', (hbase + 30) + ' 5 6 9', (hbase + 60) + ' 6 8 11',
].join('\n');

// 模板里的元素桩解析不出来, 预先登记
for (const id of ['main', 'trend-chart', 'trend-legend', 'trend-now', 'trend-range', 'rangeWindow']) {
  const e = el('div');
  e.id = id;
}
const src = fs.readFileSync(UI + '/dae_conn.html', 'utf8');
const inline = [...src.matchAll(/<script(?![^>]*\bsrc=)[^>]*>([\s\S]*?)<\/script>/g)].map(m => m[1])[0];
const connCalls = [];
const explainCalls = [];
const EXPLAIN_FIXTURE = {
  schema: 1, generation: 7,
  context: [
    { name: 'destination.ip', value: '1.1.1.1', source: 'request' },
    { name: 'domain', source: 'unknown' },
  ],
  decision: {
    verdict: 'userspace', outbound: 'mix', effective_outbound: 'us', mark: 0, must: false,
    rule: { index: 3, text: "mac(84:2f:57:96:08:94) -> mix" },
  },
  steps: [
    { rule: 0, expression: 'ip(10.0.0.0/8) -> direct', outbound: 'direct', matched: false,
      conditions: [{ expression: 'ip_set(#1)', evaluated: true, hit: false }] },
    { rule: 3, expression: "mac(84:2f:57:96:08:94) -> mix", outbound: 'mix', matched: true,
      conditions: [{ expression: 'mac_set(#2)', evaluated: true, hit: true }] },
  ],
  notes: ['a runtime redirect (outbound mix -> us) applies on top of the matched rule'],
};
let bulkReply = null;             // 批量关闭 (DELETE /api/connections...) 的应答
const delCalls = [];
const apiJSON = async (url, opts) => {
  if (String(url) === '/api/explain') {
    explainCalls.push(JSON.parse(opts.body));
    return EXPLAIN_FIXTURE;
  }
  if (opts && opts.method === 'DELETE') {
    delCalls.push(String(url));
    return bulkReply || { closed: 0, failed: 0 };
  }
  if (String(url).includes('/api/connections')) {
    connCalls.push(String(url));
    return { connections: [] };
  }
  return { closed: 0 };
};
const apiText = async () => historyText;
const streams = [];
const apiStream = (url, handlers) => {
  streams.push({ url: String(url), handlers: handlers || {}, closed: false });
  const rec = streams[streams.length - 1];
  return { close() { rec.closed = true; } };
};
let clientStub =() => '';
let clientStub2 = () => ({ addr: '', mac: '', name: '' });
let clientsLoaded = 0;
let popups = [];
// onPageVisible 用 api.js 的真实实现 (它只是注册一个 visibilitychange 监听)
const apiMod = new Function('window','document','fetch','localStorage','location','console','setTimeout','clearTimeout','I18N',
  fs.readFileSync(UI + '/api.js', 'utf8') + '\nreturn { onPageVisible, midEllipsis, textPopup, dstPopup, splitHostPort };')(
  win, doc, async () => ({ ok: true, json: async () => ({}) }), localStorage, win.location, console, () => 0, () => {},
  win.I18N);

const fn = new Function('window','document','t','I18N','HIST','CHART','RANGE','THEME',
  'alert','api','apiJSON','apiText','apiStream','clientLabel','describeClient','loadClients','clientPopup','lookupIPOf','onPageVisible',
  'setInterval','clearInterval','console','setTimeout','clearTimeout','localStorage','EXPLAIN','midEllipsis','textPopup','dstPopup','splitHostPort',
  inline + `return { render, ensureLayout, refreshTrend, renderTrend, load, setBlocks: v => { trendBlocks = v; },
    hidden: () => [...hiddenGroup], els: () => connEls,
    setConns: v => { allConnections = v; },
    toggleSort, sortConns,
    sortState: () => ({ key: sortKey, dir: sortDir }),
    visibleOrder: () => sortConns(allConnections.filter(matches)).map(c => c.id),
    conns: () => allConnections,
    applyDelta, startConnStream, restartConnStream,
    closedAt: id => { const v = closedConns.get(id); return v ? { at: v.at, up: v.c.up, down: v.c.down } : null; },
    setFold, trendFolded: () => trendFolded,
    trackClosed, closedCount: () => closedConns.size,
    closedVisibleCount: () => closedVisible().length,
    setShowClosed: (v) => { showClosed = v; },
    setPrev: (v) => { prevConns = v; },
    explainRequestFrom, explainSubtitle };`);
const explainOpens = [];
const EXPLAIN = {
  open(opts) { explainOpens.push(opts); },
  fail(sub, msg) { explainOpens.push({ failed: msg, sub }); },
  close() {},
};
let apiStub = async () => ({ ok: true, status: 200, json: async () => ({ status: 'closed' }) });
const alerts = [];
const alertStub = (m) => { alerts.push(String(m)); };
const pageArgs = [win, doc, (k, v) => win.I18N.t(k, v), win.I18N, win.HIST, win.CHART, win.RANGE, win.THEME,
  alertStub, (url, opts) => apiStub(url, opts), apiJSON, apiText, apiStream, (h) => clientStub(h), (h, mac) => clientStub2(h, mac),
  () => { clientsLoaded++; return Promise.resolve({}); },
  (el, cell, mac) => { popups.push([cell, mac]); },
  (txt) => (/^\[?[0-9a-f:.]+\]?:?\d*$/.test(String(txt)) && String(txt).indexOf(':') > 0 ? String(txt).replace(/^\[/, '').split(']')[0].split(':')[0] : ''),
  apiMod.onPageVisible,
  () => 0, () => {}, console, () => {}, () => {}, localStorage, EXPLAIN, apiMod.midEllipsis, apiMod.textPopup,
  apiMod.dstPopup, apiMod.splitHostPort];
const mod = fn(...pageArgs);

// 真正触发一次页面启动 (注册 visibilitychange / 起定时器), 再继续手工驱动
if (doc._ev && doc._ev.DOMContentLoaded) doc._ev.DOMContentLoaded();

let fail = 0;
const eq = (label, got, want) => {
  const ok = JSON.stringify(got) === JSON.stringify(want);
  if (!ok) fail++;
  console.log(`${ok ? 'ok  ' : 'FAIL'} ${label}: ${JSON.stringify(got)}${ok ? '' : ' want ' + JSON.stringify(want)}`);
};

mod.ensureLayout();
const main = byId['main'];
eq('main 里有趋势卡片 + #body 两个子节点', main.children.length, 2);
eq('第一个子节点是趋势卡片', main.children[0].className, 'card');
eq('#body 存在', !!byId['body'], true);

// 每秒刷新只重建 #body, 趋势卡片对象不变
mod.render();
const trendSvgBefore = byId['trend-chart'];
mod.render();
eq('刷新后趋势图元素是同一个', byId['trend-chart'] === trendSvgBefore, true);

// 行复用: 同一批数据 render 两次, 行对象不重建 (每秒轮询不该产生 400 个节点)
mod.setConns([
  { id: 1, network: 'tcp', src: '192.168.16.14:51553', dst: '1.1.1.1:443', domain: 'a.example',
    outbound: 'mix', dialer: 'evo', up: 1024, down: 2048, start_unix_ms: Date.now() - 5000 },
  { id: 2, network: 'udp', src: '192.168.16.14:51554', dst: '8.8.8.8:53', domain: '',
    outbound: 'us', dialer: 'ddo', up: 0, down: 64, start_unix_ms: Date.now() - 3000 },
]);
mod.render();
const connTable = mod.els();
eq('表格有 2 行', connTable.tbody.children.length, 2);
eq('每行 10 个单元格 (第 9 格是 RTT, 第 10 格是关闭按钮)', connTable.tbody.children[0].children.length, 10);
const rowsBefore = connTable.tbody.children.slice();
mod.render();
eq('数据不变时行对象复用', connTable.tbody.children[0] === rowsBefore[0], true);
eq('单元格文本已更新', connTable.tbody.children[0].children[5].textContent, '1.00 KiB');

// 趋势数据: 按 outbound|subtag 分组, us|ddo 求和 3+4=7 → 5+6=11 → 6+8=14
setTimeout(async () => {
  await mod.refreshTrend();
  const per = win.HIST.groupedSeries(win.HIST.blocks(historyText), 'dae_active_connections', id => win.HIST.groupKey(id));
  eq('分组键 (all 不在此列)', [...per.keys()].sort(), ['mix|evo', 'us|ddo']);
  const allSeries = win.HIST.series(win.HIST.blocks(historyText), 'dae_active_connections', { sum: true });
  eq('all 序列 = 每点求和', allSeries.map(p => p.v), [14, 20, 25]);
  eq('us|ddo 末值(3+4=7 起始, 6+8=14)', per.get('us|ddo')[2].v, 14);

  const svg = byId['trend-chart'];
  const paths = () => svg.children.filter(c => c.tagName === 'path').length;
  const legendVal = (name) => {
    const rows = byId['trend-legend'].children;
    const row = rows.find(c => c.querySelector('.name') && c.querySelector('.name').textContent === name);
    const v = row && row.querySelector('.val');
    return v ? v.textContent : null;
  };
  // 默认只显示 all: 一条线 = 面积 + 描边
  eq('默认只有 all 一条线', paths(), 2);
  eq('图例 = all + 2 个分组', byId['trend-legend'].children.length, 3);
  eq('分组默认隐藏', mod.hidden().sort(), ['mix|evo', 'us|ddo']);
  // all = 每个时间点所有组的和: 末值 (6+8) + 11 = 25
  eq('图例"全部" = 连接总数', legendVal('全部'), '25');

  // 打开 us|ddo: 两条线, all 仍可见, 右上角仍是总数(不重复计算)
  byId['trend-legend'].children[2]._click();
  eq('打开一个分组后两条线', paths(), 4);
  eq('all 可见时图例"全部"仍是总数', legendVal('全部'), '25');
  eq('隐藏集合只剩 mix|evo', mod.hidden().sort(), ['mix|evo']);
  eq('选择写入 localStorage', JSON.parse(store['dae.connHidden']).sort(), mod.hidden().sort());

  // 关掉 all: 只剩 us|ddo, 右上角 = 该组末值
  byId['trend-legend'].children[0]._click();
  eq('关掉 all 后只剩一条线', paths(), 2);
  eq('关掉 all 后该组图例 = 末值', legendVal('us|ddo'), '14');
  eq('all 的图例项带 off', /\boff\b/.test(byId['trend-legend'].children[0].className), true);

  // ---- 每秒的列表刷新不该重建趋势图/图例 (否则点图例会"点不动") ----
  const legendNode = byId['trend-legend'].children[1];
  const svgNode = byId['trend-chart'];
  mod.render();            // 模拟 1s 一次的列表刷新
  mod.render();
  eq('图例节点跨刷新保持不变', byId['trend-legend'].children[1] === legendNode, true);
  eq('趋势图节点也保持不变', byId['trend-chart'] === svgNode, true);
  await mod.refreshTrend();   // 真正的新数据到了才重画
  eq('刷新数据后仍复用图例节点', byId['trend-legend'].children[1] === legendNode, true);
  legendNode._click();   // 第 2 项是 mix|evo: 点它 = 打开
  eq('刷新之后点击仍然生效', mod.hidden().sort(), ['__all__']);

  // ---- 某组在最后的采样里消失 (连接归零) ----
  // 换成一份最后一段没有 us|ddo 的历史: 图例不能还挂着 14, 而要归零
  const tailText = [
    '#schema 3',
    'dae_active_connections{outbound="us",subtag="ddo",dialer="d1",network="tcp4"}',
    'dae_active_connections{outbound="us",subtag="ddo",dialer="d1",network="tcp6"}',
    'dae_active_connections{outbound="mix",subtag="evo",dialer="d2",network="tcp4"}',
    '#samples', '1000 3 4 7', '1030 5 6 9', '1060 6 8 11',
    '#schema 1',
    'dae_active_connections{outbound="mix",subtag="evo",dialer="d2",network="tcp4"}',
    '#samples', '1090 12',
  ].join('\n');
  mod.setBlocks(win.HIST.blocks(tailText));
  mod.renderTrend();
  const rows2 = byId['trend-legend'].children;
  const valueOf = n => {
    const row = rows2.find(c => c.querySelector('.name').textContent === n);
    return row ? row.querySelector('.val').textContent : null;
  };
  eq('消失的组读数归零 (不是 14)', valueOf('us|ddo'), '0');
  eq('仍在的组照常', valueOf('mix|evo'), '12');
  eq('图例"全部" = 总数 (12 + 0)', legendVal('全部'), '12');

  // src 列: 有名字就显示名字, title 仍是完整地址
clientStub = (h) => (String(h).includes('2408:') ? 'Pixel-9-Pro-XL' : '');
mod.setConns([{ id: 1, src: '[2408::1]:5000', dst: '1.1.1.1:443', network: 'tcp6', outbound: 'p', dialer: 'd', up: 0, down: 0, start_unix_ms: 0 }]);
mod.render();
{
  const rows = mod.els().tbody.children.map(tr => tr.children.map(td => td.textContent));
  const titled = mod.els().tbody.children[0].children.map(td => td.title);
  eq('src 显示设备名', rows[0][1], 'Pixel-9-Pro-XL');
  eq('src 不再依赖 title', titled[1] || '', '');
}
clientStub = () => '';
mod.setConns([{ id: 2, src: '[2408::2]:5000', dst: '1.1.1.1:443', network: 'tcp6', outbound: 'p', dialer: 'd', up: 0, down: 0, start_unix_ms: 0 }]);
mod.render();
eq('没有名字时显示原地址', mod.els().tbody.children[0].children[1].textContent, '2408::2:5000');

// 点 src 用共用 popup, 并把行里的 mac 传进去
{
  mod.setConns([{ id: 3, src: '[2408::9]:5000', dst: '1.1.1.1:443', network: 'tcp6', outbound: 'p', dialer: 'd', up: 0, down: 0, start_unix_ms: 0, mac: 'c0:1c:6a:79:06:11' }]);
  mod.render();
  popups = [];
  const cell = mod.els().tbody.children[0].children[1];
  cell._click({ stopPropagation() {} });
  eq('点 src 弹 popup', popups, [['[2408::9]:5000', 'c0:1c:6a:79:06:11']]);
}

// 搜索: 设备名和 MAC 也要能命中
{
  clientStub2 = (src) => (String(src).includes('2408::7') ? { addr: '', mac: 'c0:1c:6a:79:06:11', name: 'Pixel-9-Pro-XL' } : { addr: '', mac: '', name: '' });
  mod.setConns([
    { id: 11, src: '[2408::7]:5000', dst: 'a.example:443', network: 'tcp6', outbound: 'p', dialer: 'd', up: 0, down: 0, start_unix_ms: 0, mac: 'c0:1c:6a:79:06:11' },
    { id: 12, src: '192.168.16.10:6000', dst: 'b.example:443', network: 'tcp4', outbound: 'p', dialer: 'd', up: 0, down: 0, start_unix_ms: 0, mac: 'e4:3a:6e:61:c4:27' },
  ]);
  const search = mod.els().search;
  search.value = 'pixel';
  search.oninput();
  mod.render();
  eq('按设备名过滤', mod.els().tbody.children.length, 1);
  eq('留下的是那台设备', mod.els().tbody.children[0].children[1]._conn.id, 11);

  clientStub2 = () => ({ addr: '', mac: '', name: '' });
  search.value = 'e4:3a:6e';
  search.oninput();
  mod.render();
  eq('按 MAC 过滤', mod.els().tbody.children.length, 1);
  eq('留下的是那个 MAC', mod.els().tbody.children[0].children[1]._conn.id, 12);

  // 多关键字 (空格分隔) = AND: 每个关键字都要命中某个字段
  clientStub2 = (src) => (String(src).includes('2408::7') ? { addr: '', mac: 'c0:1c:6a:79:06:11', name: 'Pixel-9-Pro-XL' } : { addr: '', mac: '', name: '' });
  search.value = 'pixel tcp6';
  search.oninput();
  mod.render();
  eq('多关键字 AND: 设备名 + 协议', mod.els().tbody.children.length, 1);
  eq('多关键字 AND 留下 id 11', mod.els().tbody.children[0].children[1]._conn.id, 11);
  search.value = 'pixel tcp4';
  search.oninput();
  mod.render();
  eq('多关键字 AND: 有一个不命中就没了', mod.els().tbody.children.length, 0);
  search.value = '  tcp4   e4:3a  ';
  search.oninput();
  mod.render();
  eq('多关键字: 多余空格 / 首尾空格不影响', [mod.els().tbody.children.length, mod.els().tbody.children[0].children[1]._conn.id], [1, 12]);
  search.value = 'e4:3a b.example';
  search.oninput();
  mod.render();
  eq('多关键字 AND: MAC + 域名', [mod.els().tbody.children.length, mod.els().tbody.children[0].children[1]._conn.id], [1, 12]);
  search.value = 'tcp deb';
  search.oninput();
  mod.render();
  eq('多关键字 AND: 一个关键字谁都不含就没了', mod.els().tbody.children.length, 0);

  search.value = '';
  search.oninput();
}

// ---- RTT 列: 每条连接首写→首读的往返, 来自 rtt_ms (snapshot 或 delta 的 changes) ----
{
  mod.setConns([
    { id: 41, network: 'tcp', src: '192.168.16.14:1234', dst: 'a.example:443', domain: 'a.example',
      outbound: 'us', dialer: 'd', up: 0, down: 0, start_unix_ms: 0, rtt_ms: 83 },
    { id: 42, network: 'tcp', src: '192.168.16.14:1235', dst: 'b.example:443', domain: 'b.example',
      outbound: 'us', dialer: 'd', up: 0, down: 0, start_unix_ms: 0 },
  ]);
  mod.render();
  eq('RTT 列: 有样本显示 ms, 没有样本显示破折号',
     [mod.els().rows.get(41).cells[8].textContent, mod.els().rows.get(42).cells[8].textContent], ['83ms', '—']);
  // 首写→首读的样本在行加进来之后才到: delta 的 changes 带着 rtt_ms
  mod.applyDelta({ added: [], changes: [{ id: 42, up: 0, down: 0, rtt_ms: 88 }], removed: [] });
  eq('delta 的 rtt_ms 更新 RTT 列', mod.els().rows.get(42).cells[8].textContent, '88ms');
  mod.toggleSort('rtt');
  eq('按 RTT 升序排序', mod.visibleOrder(), [41, 42]);
  mod.toggleSort('rtt'); mod.toggleSort('rtt');
  mod.setConns([]);
  mod.setPrev(new Map());
  mod.render();
  const htmlRTT = fs.readFileSync(UI + '/dae_conn.html', 'utf8');
  eq('表头有 RTT 列 (可排序)', /data-sort="rtt"[^>]*>[^<]*conn\.col\.rtt/.test(htmlRTT), true);
  eq('窄屏表格加宽容纳 10 列', /\.scroll table \{ min-width: 780px/.test(htmlRTT), true);
}

// dst: 是 IP 时点开反查域名
{
  mod.setConns([
    { id: 21, src: '1.2.3.4:5', dst: '93.184.216.34:443', network: 'tcp4', outbound: 'p', dialer: 'd',
      up: 0, down: 0, start_unix_ms: 0, mac: '', domain: '' },
  ]);
  mod.render();
  const textOf = (el) => (el.textContent || '') + (el.children || []).map(textOf).join('');
  const popup = () => (doc.body.children || []).filter(c => c.id === 'client-popup').pop();
  const dstCell = mod.els().rows.get(21).cells[2];
  dstCell._click({ stopPropagation() {} });
  eq('IP 目标弹 IP:端口', popup() ? textOf(popup()).indexOf('93.184.216.34:443') >= 0 : false, true);
  eq('IP 目标标记可查', dstCell.classList.contains('lookup-cell'), true);
  dstCell._click({ stopPropagation() {} });

  // 已经嗅探到域名的连接: 域名和 IP 都显示
  mod.setConns([
    { id: 22, src: '1.2.3.4:5', dst: '93.184.216.34:8443', network: 'tcp4', outbound: 'p', dialer: 'd',
      up: 0, down: 0, start_unix_ms: 0, mac: '', domain: 'example.com' },
  ]);
  mod.render();
  const dst2 = mod.els().rows.get(22).cells[2];
  dst2._click({ stopPropagation() {} });
  eq('域名目标弹 域名:端口', popup() ? textOf(popup()).indexOf('example.com:8443') >= 0 : false, true);
  eq('域名目标弹 IP:端口', popup() ? textOf(popup()).indexOf('93.184.216.34:8443') >= 0 : false, true);
  dst2._click({ stopPropagation() {} });
}

// 切回页面: 重开连接流 (拿一份新 snapshot), 不再整表轮询
{
  const before = streams.length;
  doc.hidden = false;
  await doc._ev.visibilitychange();
  await new Promise(r => setTimeout(r, 10));
  eq('回到页面重开连接流', streams.length > before, true);
  eq('流地址', streams[streams.length - 1].url, '/api/connections?stream=1');
}

// 目标列: 中间省略但保留端口; 流量两列不被省略 (CSS 层)
{
  const longHost = 'b2607f8b048001000006895d8ac110feba61f000000f4d0ffff3300.proxy.googlers.com';
  const longDst = longHost + ':443';
  mod.setConns([{ id: 9, network: 'tcp', src: '192.168.16.14:51553', dst: '203.0.113.9:443',
    domain: longHost,
    outbound: 'mix', dialer: 'd', up: 123456789, down: 987654321, start_unix_ms: 0 }]);
  mod.render();
  const cells = mod.els().rows.get(9) ? mod.els().rows.get(9).cells : null;
  if (cells) {
    eq('目标列中间省略', cells[2].textContent.indexOf('…') > 0, true);
    eq('目标列保留端口', /:443$/.test(cells[2].textContent), true);
    eq('目标列全文进 title', cells[2].title || '', '');
    eq('目标列不撑宽', cells[2].textContent.length <= 34, true);
    eq('上行流量不省略', cells[5].textContent.indexOf('…'), -1);
    eq('下行流量不省略', cells[6].textContent.indexOf('…'), -1);
    // 手机没有 hover: 被省略的目标列点一下弹全文
    eq('省略的目标列可点', cells[2].classList.contains('text-toggle'), true);
    cells[2]._click({ stopPropagation() {} });
    const textOf2 = (el) => (el.textContent || '') + (el.children || []).map(textOf2).join('');
    const pop = (doc.body.children || []).filter(c => c.id === 'client-popup').pop();
    eq('点击弹域名:端口', pop ? textOf2(pop).indexOf(longDst) >= 0 : false, true);
    eq('点击弹 IP:端口', pop ? textOf2(pop).indexOf('203.0.113.9:443') >= 0 : false, true);
    cells[2]._click({ stopPropagation() {} });
  }
}

// 最近关闭的连接: 面板自己 diff 上一秒的 id 集合 (API 不提供)
{
  const realNow = Date.now;
  let fake = 1000000;
  Date.now = () => fake;
  const live = (id) => ({ id, src: '1.2.3.4:1', dst: '9.9.9.9:443', network: 'tcp4',
    outbound: 'o', dialer: 'd', up: 100, down: 200, start_unix_ms: 0 });

  mod.trackClosed([live(41)]);
  mod.setConns([live(41)]);
  mod.render();
  eq('关闭前没有已关闭行', mod.closedCount(), 0);

  // 下一秒 41 消失 -> 记为刚关闭
  fake += 1000;
  mod.trackClosed([]);
  mod.setConns([]);
  mod.render();
  eq('消失的连接记为已关闭', mod.closedCount(), 1);
  const row = mod.els().rows.get(41);
  eq('已关闭行置灰', !!row && row.tr.classList.contains('closed-row'), true);
  eq('时长列写明已关闭', !!row && /已关闭|closed/.test(row.cells[7].textContent), true);
  eq('表头带上已关闭计数', /已关闭|closed/.test(mod.els().meta.textContent), true);

  // 60s 后过期消失
  fake += 61000;
  mod.trackClosed([]);
  mod.render();
  eq('60s 后消失', mod.closedCount(), 0);

  // 开关关掉 -> 不再渲染已关闭行
  fake += 1000;
  mod.trackClosed([live(42)]);
  mod.trackClosed([]);
  mod.render();
  eq('开关打开时显示', mod.closedCount(), 1);
  mod.setShowClosed(false);
  eq('开关关掉后隐藏', mod.closedVisibleCount(), 0);
  mod.setShowClosed(true);
  mod.setPrev(new Map());
  Date.now = realNow;
  mod.trackClosed([]);   // 生产里由每秒的 delta/重连快照做过期清理
}

// 连接列表: 最多一屏高 —— 页面上滚时折线图被推走, 列表顶端到顶后自己滚
{
  const scrollEl = mod.els().scroll;
  win.innerHeight = 800;
  mod.render();
  eq('列表最多一屏', scrollEl.style.maxHeight, '784px');
  win.innerHeight = 120;            // 极矮的视口
  mod.render();
  eq('有下限', scrollEl.style.maxHeight, '180px');
  win.innerHeight = 800;
  mod.render();
}

// 折叠趋势图: 收起后列表拿到整屏高度, 状态写入 localStorage
{
  const scrollEl = mod.els().scroll;
  const card = doc.getElementById('trend-card');
  win.innerHeight = 800;
  scrollEl._top = 300;
  mod.render();
  const withChart = parseInt(scrollEl.style.maxHeight, 10);
  eq('未折叠时列表按剩余空间', withChart < 800, true);
  mod.setFold(true);
  eq('收起后卡片标记 folded', card.classList.contains('folded'), true);
  eq('收起状态被记住', store['dae.connTrendFolded'], '1');
  scrollEl._top = 130;              // 图收起来后列表顶端更高
  mod.render();
  eq('列表变高', parseInt(scrollEl.style.maxHeight, 10), withChart + 170);
  // 收起状态下刷新: 状态还在, 但不该按 0 宽度画图; 展开后立刻按可见宽度重画
  // (重画会重建 SVG 的子节点, 用对象身份判断)
  const svg = doc.getElementById('trend-chart');
  const drawnWhileOpen = svg.children[0];
  mod.renderTrend();
  eq('收起时不画图', svg.children[0] === drawnWhileOpen, true);
  // 收起期间图例仍跟着数据更新 (总连接数在图例"全部"里, 标题行不再单列)
  mod.setBlocks(win.HIST.blocks('#schema 1\ndae_active_connections{outbound="us",subtag="q"}\n#samples\n2000 99\n'));
  mod.renderTrend();
  const allRow = byId['trend-legend'].children.find(c => c.querySelector('.name') && c.querySelector('.name').textContent === '全部');
  eq('收起时图例更新 (全部 = 99)', allRow && allRow.querySelector('.val').textContent, '99');
  mod.setFold(false);
  eq('展开后立刻重画', svg.children[0] !== drawnWhileOpen, true);
  eq('再点展开', card.classList.contains('folded'), false);
  eq('展开状态被记住', store['dae.connTrendFolded'], '0');
  scrollEl._top = 300;
  mod.render();
}

// 图例选择持久化: 关掉的项记下来, 重新打开页面仍然关着
{
  store['dae.connHidden'] = JSON.stringify(['mix|evo']);
  const mod2 = fn(...pageArgs);     // 重新执行页面脚本 = 刷新
  eq('加载时恢复上次关掉的分组', mod2.hidden().sort(), ['mix|evo']);
  eq('有记忆时不套用默认(只显示 all)', mod2.hidden().indexOf('us|ddo'), -1);
  delete store['dae.connHidden'];
}

// 名字表必须在拉连接之前加载 (否则 clientLabel 永远为空, src 只显示地址)
{
  const before = clientsLoaded;
  await mod.load();
  eq('load() 会加载名字表', clientsLoaded > before, true);
}

// ---- 路由解释: 点"出口" = 把这一行交给 /api/explain, 弹窗展示快照 ----
{
  // 请求只带已知字段; 不知道的留空 (不编默认值)
  const v4 = mod.explainRequestFrom({ network: 'tcp', mac: 'aa:bb:cc:dd:ee:ff',
    src: '192.168.16.14:51553', dst: '1.1.1.1:443', domain: 'a.example' });
  eq('解释请求: v4', v4, {
    context: { source_ip: '192.168.16.14', source_port: 51553, mac: 'aa:bb:cc:dd:ee:ff' },
    flow: { protocol: 'tcp', destination: { ip: '1.1.1.1', port: 443 }, domain: 'a.example' },
  });

  const v6 = mod.explainRequestFrom({ network: 'udp', src: '[2408:8207::1]:59647',
    dst: '[2607:f8b0::81]:443', domain: '', mac: '' });
  eq('解释请求: v6 去方括号, 无域名/MAC 时省略字段', v6, {
    context: { source_ip: '2408:8207::1', source_port: 59647 },
    flow: { protocol: 'udp', destination: { ip: '2607:f8b0::81', port: 443 } },
  });

  // 点出口单元格 → 打开弹窗; 行数据来自连接表那一行
  mod.setConns([
    { id: 31, network: 'tcp', src: '192.168.16.14:51553', dst: '1.1.1.1:443', domain: 'a.example',
      outbound: 'mix', dialer: 'evo', up: 1, down: 2, start_unix_ms: Date.now() - 1000, mac: 'aa:bb:cc:dd:ee:ff' },
  ]);
  mod.render();
  const outCell = mod.els().tbody.children[0].children[3];
  eq('出口单元格标记为可解释', outCell.classList.contains('explain-mark'), true);

  explainOpens.length = 0;
  outCell._click({ stopPropagation() {} });
  eq('点击后交给 EXPLAIN.open 一次', explainOpens.length, 1);
  eq('请求来自这一行', explainOpens[0].request, {
    context: { source_ip: '192.168.16.14', source_port: 51553, mac: 'aa:bb:cc:dd:ee:ff' },
    flow: { protocol: 'tcp', destination: { ip: '1.1.1.1', port: 443 }, domain: 'a.example' },
  });
  eq('副标题带协议/目标/来源', String(explainOpens[0].sub).indexOf('tcp') === 0, true);
  eq('出口单元格带 explain-mark', outCell.classList.contains('explain-mark'), true);
}

// ---- 实时连接流: snapshot + delta (added 完整新行 / changes 只改计数 / removed 只有 id) ----
{
  const c0 = connCalls.length;
  await mod.load();
  eq('load() 不再轮询 /api/connections', connCalls.length, c0);
  const s0 = streams.length;
  mod.restartConnStream();
  eq('重开一条连接流', streams.length > s0 && streams[streams.length - 1].url === '/api/connections?stream=1', true);

  const h = streams[streams.length - 1].handlers;
  h.onMessage({ type: 'snapshot', connections: [
    { id: 101, network: 'tcp', src: '1.1.1.1:1', dst: '2.2.2.2:2', outbound: 'o', dialer: 'n1', up: 10, down: 20, start_unix_ms: 0, mac: '' },
  ] });
  eq('snapshot 填表', mod.conns().map(c => c.id), [101]);
  eq('普通行不带 retired 标记', mod.els().rows.get(101).cells[4].classList.contains('retired-dialer'), false);

  h.onMessage({ type: 'delta', added: [
    { id: 102, network: 'udp', src: '1.1.1.1:2', dst: '3.3.3.3:3', outbound: 'o', dialer: 'n2', dialer_retired: true, up: 0, down: 5, start_unix_ms: 0, mac: '' },
  ], changes: [{ id: 101, up: 90, down: 200, dialer_retired: true }] });
  eq('added 插入完整新行 (不用再取详情)', mod.conns().map(c => c.id), [101, 102]);
  eq('新行字段齐全', mod.conns().find(c => c.id === 102).dst, '3.3.3.3:3');
  eq('changes 更新计数', [mod.conns().find(c => c.id === 101).up, mod.conns().find(c => c.id === 101).down], [90, 200]);
  eq('changes 应用 dialer_retired', mod.conns().find(c => c.id === 101).dialer_retired, true);
  eq('新行进了表格', !!mod.els().rows.get(102), true);
  eq('added 的 dialer_retired 保留', mod.conns().find(c => c.id === 102).dialer_retired, true);
  eq('新行的 dialer 列带 retired 标记 (class)', mod.els().rows.get(102).cells[4].classList.contains('retired-dialer'), true);
  eq('changes 后的行 dialer 列带 retired 标记 (class)', mod.els().rows.get(101).cells[4].classList.contains('retired-dialer'), true);
  // 标记不增加字面长度: 文本仍然是纯 dialer 名, 没有 "retired" 徽标
  eq('拨号器列文本仍是纯 dialer 名', mod.els().rows.get(102).cells[4].textContent, 'n2');
  eq('普通行的拨号器列文本是纯 dialer 名', mod.els().rows.get(101).cells[4].textContent, 'n1');
  eq('retired 标记只在拨号器格上 (橙字 + 点状下划线 + 淡底)',
     /\.retired-dialer\s*\{[^}]*color:\s*var\(--orange\)/.test(require('fs').readFileSync(require('path').join(__dirname, '..', 'dae_conn.html'), 'utf8')) &&
     /td\.retired-dialer/.test(require('fs').readFileSync(require('path').join(__dirname, '..', 'dae_conn.html'), 'utf8')), true);

  const upBefore = mod.conns().find(c => c.id === 102).up;
  h.onMessage({ type: 'delta', removed: [102] });
  eq('removed 把行移出活表', mod.conns().map(c => c.id), [101]);
  eq('已关闭行留用 UI 自己存的终值', mod.closedAt(102) && [mod.closedAt(102).up, mod.closedAt(102).down], [upBefore, 5]);
  eq('关闭计数', mod.closedCount(), 1);

  // 重连: 新 snapshot 覆盖全表 (旧 id 消失也记入已关闭)
  h.onMessage({ type: 'snapshot', connections: [
    { id: 103, network: 'tcp', src: '1.1.1.1:3', dst: '4.4.4.4:4', outbound: 'o', up: 1, down: 2, start_unix_ms: 0, mac: '' },
  ] });
  eq('新 snapshot 覆盖表', mod.conns().map(c => c.id), [103]);
  eq('snapshot 丢失的行记为已关闭', mod.closedCount() >= 2, true);
}

// ---- 列头点击排序: 升序 -> 降序 -> 取消 (默认顺序 = 服务端顺序) ----
{
  mod.setShowClosed(false);
  mod.setConns([
    { id: 1, network: 'tcp', src: '192.168.16.20:1', mac: '', dst: 'b.example:80', domain: 'b.example', outbound: 'us', dialer: 'd2', up: 50, down: 70, start_unix_ms: 1000 },
    { id: 2, network: 'udp', src: '192.168.16.10:2', mac: '', dst: 'a.example:53', domain: 'a.example', outbound: 'mix', dialer: 'd1', up: 90, down: 20, start_unix_ms: 3000 },
    { id: 3, network: 'tcp', src: '192.168.16.30:3', mac: '', dst: 'c.example:443', domain: 'c.example', outbound: 'direct', dialer: 'd3', up: 10, down: 90, start_unix_ms: 2000 },
  ]);
  mod.render();
  const order0 = mod.visibleOrder();
  eq('默认保持服务端顺序', order0, [1, 2, 3]);

  // 点"出口"表头 (经 thead 的点击处理): 升序
  const thead = mod.els().thead;
  const fireSort = (key) => thead._click({ target: { closest: (sel) => (sel === 'th[data-sort]' ? { getAttribute: () => key } : null) } });
  fireSort('out');
  eq('点列头 -> 升序', [mod.sortState().key, mod.sortState().dir], ['out', 'asc']);
  eq('按出口升序', mod.visibleOrder(), [3, 2, 1]);   // direct < mix < us
  fireSort('out');
  eq('再点 -> 降序', [mod.sortState().key, mod.sortState().dir], ['out', 'desc']);
  eq('按出口降序', mod.visibleOrder(), [1, 2, 3]);
  fireSort('out');
  eq('第三次 -> 取消排序', mod.sortState().key, null);
  eq('回到默认顺序', mod.visibleOrder(), order0);

  // 数字列 (↑): 升序/降序
  mod.toggleSort('up');
  eq('按上传升序', mod.visibleOrder(), [3, 1, 2]);   // 10, 50, 90
  mod.toggleSort('up');
  eq('按上传降序', mod.visibleOrder(), [2, 1, 3]);

  // 时长 (age): 升序 = 时长最短 (最新 start) 在前
  mod.toggleSort('age');
  eq('按时长升序 (最新在前)', mod.visibleOrder(), [2, 3, 1]);  // start 3000, 2000, 1000
  mod.toggleSort('age');
  eq('按时长降序 (最旧在前)', mod.visibleOrder(), [1, 3, 2]);
  mod.toggleSort('age');   // 取消

  // 表头带 data-sort 且 CSS 可点
  const src = require('fs').readFileSync(require('path').join(__dirname, '..', 'dae_conn.html'), 'utf8');
  eq('表头有 data-sort', (src.match(/data-sort="/g) || []).length >= 8, true);
  eq('表头可点样式', /thead th\[data-sort\]\s*\{[^}]*cursor:\s*pointer/.test(src), true);
  eq('排序箭头 (paintSort)', /function paintSort\(\)/.test(src) && /' ▲' : ' ▼'/.test(src), true);
}

// ---- 排序选择记住: 刷新/换页回来还是同一列、同一方向 ----
{
  eq('取消排序后清掉偏好', store['dae.connSort'] === undefined || store['dae.connSort'] === '', true);
  mod.toggleSort('up');
  eq('排序写入偏好', JSON.parse(store['dae.connSort']), { key: 'up', dir: 'asc' });
  mod.toggleSort('up');
  eq('方向变化也写回', JSON.parse(store['dae.connSort']), { key: 'up', dir: 'desc' });

  // 新实例 = 刷新页面: 恢复同列同方向
  const mod2 = fn(...pageArgs);
  mod2.setConns([
    { id: 1, network: 'tcp', src: '192.168.16.20:1', mac: '', dst: 'b.example:80', domain: 'b.example', outbound: 'us', dialer: 'd2', up: 50, down: 70, start_unix_ms: 1000 },
    { id: 2, network: 'udp', src: '192.168.16.10:2', mac: '', dst: 'a.example:53', domain: 'a.example', outbound: 'mix', dialer: 'd1', up: 90, down: 20, start_unix_ms: 3000 },
    { id: 3, network: 'tcp', src: '192.168.16.30:3', mac: '', dst: 'c.example:443', domain: 'c.example', outbound: 'direct', dialer: 'd3', up: 10, down: 90, start_unix_ms: 2000 },
  ]);
  eq('刷新后恢复排序', mod2.sortState(), { key: 'up', dir: 'desc' });
  eq('刷新后仍按该列排序', mod2.visibleOrder(), [2, 1, 3]);

  // 坏偏好忽略 (别把页面搞坏)
  store['dae.connSort'] = '{oops';
  const mod3 = fn(...pageArgs);
  eq('坏偏好按默认排序', mod3.sortState(), { key: null, dir: 'asc' });
  delete store['dae.connSort'];
}

// 过滤栏和连接列表在同一张卡片里 (原来工具栏是独立的一张卡)
{
  const html = require('fs').readFileSync(require('path').join(__dirname, '..', 'dae_conn.html'), 'utf8');
  eq('工具栏在列表卡片的模板里', /card\.innerHTML = `\s*<div class="toolbar" id="connBar"><\/div>\s*<div class="meta"/.test(html), true);
  eq('工具栏不再是独立卡片', /className = 'card toolbar'/.test(html), false);
  eq('ensureTable 不再新建卡片 (卡就是 #body)', /body\.appendChild\(card\)/.test(html), false);
  eq('#body 本身就是卡片 (class + data-card-id)', /body\.className = 'card'/.test(html) &&
     /body\.setAttribute\('data-card-id', 'conns'\)/.test(html), true);
  eq('工具栏和统计行留间距', /\.toolbar\s*\{[^}]*margin-bottom:\s*10px/.test(html), true);
}

// ---- 卡片拖动: 趋势卡和连接列表卡可拖动排序 ----
{
  const html = require('fs').readFileSync(require('path').join(__dirname, '..', 'dae_conn.html'), 'utf8');
  eq('趋势卡带 data-card-id', /trend\.setAttribute\('data-card-id', 'trend'\)/.test(html), true);
  eq('页面引入 cards.js', html.includes('<script src="cards.js"></script>'), true);
  eq('render 后初始化拖动 (#main / dae.cardOrder.conn)', /CARDS\.init\(\{ container: '#main', orderKey: 'dae\.cardOrder\.conn'/.test(html), true);
  eq('拖动只初始化一次 (不是每次 render)', /if \(!cardsReady\) \{[^}]*cardsReady = true;/.test(html), true);
  // 断言运行时: 用 CARDS 桩重跑一次新实例
  const calls = [];
  win.CARDS = { init: (o) => calls.push(o) };
  const modX = fn(...pageArgs);
  modX.render();
  modX.render();
  eq('新实例 render 两次只初始化一次', calls.length, 1);
  eq('初始化参数', calls[0], { container: '#main', orderKey: 'dae.cardOrder.conn', title: win.I18N.t('card.dragTitle') });
  delete win.CARDS;
}

// ---- 趋势卡: 时间范围在右上角, 不再重复写"最近 1 小时" ----
{
  const html = fs.readFileSync(UI + '/dae_conn.html', 'utf8');
  eq('趋势卡: 没有重复的时间范围文字', !/id="trend-range"/.test(html) && !/trend-range/.test(html), true);
  eq('趋势卡: 标题/时间范围/折叠同一行 (.range-bar 已并入 .hd, 无 trend-now)', !/class="range-bar"/.test(html) && !/id="trend-now"/.test(html) &&
     /<div class="hd">\s*<span class="k" data-i18n="conn\.trendTitle">连接数趋势<\/span>\s*<span class="range-k"[^>]*>时间范围<\/span>\s*<div class="range-dd" id="rangeWindow">/.test(html), true);
  eq('趋势卡: 正文从折线图开始', /<div class="trend-body" id="trend-body">\s*<svg id="trend-chart"/.test(html), true);
  eq('趋势卡: 收起只隐藏正文, 时间范围行保留 (折叠后抓手还在)', /#trend-card\.folded #trend-body\s*\{[^}]*display:\s*none/.test(html) &&
     !/#trend-card\.folded \.range-bar/.test(html), true);
  eq('resize 时重画趋势图 (拖卡片改宽度)', /addEventListener\('resize'[\s\S]{0,300}?if \(trendBlocks\) renderTrend\(\)/.test(html), true);
  eq('趋势卡: 抓手进时间范围行 (cards.js 候选顺序)', /querySelector\('\.range-bar'\) \|\| card\.querySelector\('\.hd'\)/.test(fs.readFileSync(UI + '/cards.js', 'utf8')), true);
  eq('趋势卡: 折叠按钮方向同其它卡 (展开 ▴ / 折叠 ▾)', /btn\.textContent = trendFolded \? '▾' : '▴'/.test(html) &&
     !/'▸'/.test(html), true);
}

// ---- 单条关闭: 第一次点变"确认?" (3 秒内), 再点才真的 DELETE; 关闭后行置灰 ----
{
  const calls = [];
  mod.setShowClosed(true);
  apiStub = async (url, opts) => {
    calls.push([String(url), opts && opts.method]);
    return { ok: true, status: 200, json: async () => ({ status: 'closed' }) };
  };
  mod.setConns([
    { id: 51, network: 'tcp4', src: '192.168.16.10:1000', dst: 'a.example:443', domain: 'a.example',
      outbound: 'p', dialer: 'd', up: 10, down: 20, start_unix_ms: 0, mac: '' },
  ]);
  mod.render();
  const row = mod.els().rows.get(51);
  eq('行有单条关闭按钮 (✕)', [!!row.closeBtn, row.closeBtn.textContent], [true, '✕']);
  row.closeBtn._click({ stopPropagation() {} });
  eq('第一次点只进入确认态, 不发请求', [calls.length, row.closeBtn.textContent], [0, win.I18N.t('conn.closeConfirm')]);
  eq('确认态加 armed 类', row.closeBtn.classList.contains('armed'), true);
  row.closeBtn._click({ stopPropagation() {} });
  await new Promise(r => setTimeout(r, 0));
  eq('第二次点发 DELETE /api/connections/51', calls, [['/api/connections/51', 'DELETE']]);
  eq('关闭后立刻本地标成已关闭 (行还在, 置灰)', [mod.els().rows.has(51), row.closed], [true, true]);
  eq('关闭后的行不再显示关闭按钮', row.closeBtn.style.display, 'none');
  eq('关闭的行被移出存活列表', mod.conns().map(c => c.id), []);

  // 3 秒窗口过期后恢复 ✕
  apiStub = async () => ({ ok: true, status: 200, json: async () => ({}) });
  mod.setConns([
    { id: 52, network: 'tcp4', src: '192.168.16.10:1001', dst: 'b.example:443', domain: 'b.example',
      outbound: 'p', dialer: 'd', up: 0, down: 0, start_unix_ms: 0, mac: '' },
  ]);
  mod.render();
  const row2 = mod.els().rows.get(52);
  row2.closeBtn._click({ stopPropagation() {} });
  eq('第二行进入确认态', row2.closeBtn.textContent, win.I18N.t('conn.closeConfirm'));
  row2.armUntil = 0;                     // 模拟 3 秒窗口过期
  mod.render();
  eq('窗口过期后恢复 ✕', [row2.closeBtn.textContent, row2.closeBtn.classList.contains('armed')], ['✕', false]);

  // 409: 还没建立 -> 行还在, 不算关闭, 给提示
  alerts.length = 0;
  apiStub = async () => ({ ok: false, status: 409, json: async () => ({ error: 'not_established', message: 'x' }) });
  row2.closeBtn._click({ stopPropagation() {} });
  row2.closeBtn._click({ stopPropagation() {} });
  await new Promise(r => setTimeout(r, 0));
  eq('409 后行还在 (没被当成已关闭)', [mod.els().rows.has(52), row2.closed], [true, false]);
  eq('409 给出"尚未建立"提示', alerts, [win.I18N.t('conn.closeNotEstablished')]);

  // 404: 已经没了, 当作已关闭
  apiStub = async () => ({ ok: false, status: 404, json: async () => ({ error: 'not_found', message: 'no such connection' }) });
  row2.closeBtn._click({ stopPropagation() {} });
  row2.closeBtn._click({ stopPropagation() {} });
  await new Promise(r => setTimeout(r, 0));
  eq('404 当作已关闭 (行置灰)', [mod.els().rows.has(52), row2.closed], [true, true]);

  mod.setConns([]);
  mod.render();
  apiStub = async () => ({ ok: true, status: 200, json: async () => ({}) });

  // ---- 批量关闭 ("关闭全部/关闭筛选"): 不弹 confirm, 改用按钮上的两次点击"确认?" ----
  {
    mod.setConns([
      { id: 61, network: 'tcp4', src: '192.168.16.10:1001', dst: 'a.example:443', domain: 'a.example',
        outbound: 'us', dialer: 'd1', up: 0, down: 0, start_unix_ms: 0, mac: '' },
      { id: 62, network: 'tcp4', src: '192.168.16.10:1002', dst: 'b.example:443', domain: 'b.example',
        outbound: 'us', dialer: 'd1', up: 0, down: 0, start_unix_ms: 0, mac: '' },
    ]);
    mod.render();
    const btn = mod.els().btn;
    eq('关闭全部按钮初始文案', btn.textContent, win.I18N.t('conn.closeAll'));
    alerts.length = 0;
    const n0 = delCalls.length;
    btn.onclick();                 // 第一次: 进入确认态
    eq('第一次点: 按钮变"确认?" + armed',
       [btn.textContent, btn.classList.contains('armed')], [win.I18N.t('conn.closeConfirm'), true]);
    eq('第一次点不发请求', delCalls.length, n0);
    mod.render();                  // 每秒的 render 不能把"确认?"刷回原样
    eq('render 保留确认态', btn.textContent, win.I18N.t('conn.closeConfirm'));
    btn.onclick();                 // 第二次: 真的关闭
    await new Promise(r => setTimeout(r, 0));
    eq('第二次点: DELETE /api/connections?all=true', delCalls.slice(n0), ['/api/connections?all=true']);
    eq('成功关闭不弹 alert', alerts, []);

    // 有失败才弹 (成功条数 + 失败条数)
    bulkReply = { closed: 1, failed: 1 };
    alerts.length = 0;
    btn.onclick(); btn.onclick();
    await new Promise(r => setTimeout(r, 0));
    eq('有失败才弹 alert', alerts,
       [win.I18N.t('conn.closed', { n: 1 }) + win.I18N.t('conn.closedFailed', { n: 1 })]);
    bulkReply = null;

    // 过滤: 按钮变"关闭筛选 (n)", 只关筛选出来的; 改筛选会作废已进入的确认态
    const search = mod.els().search;
    search.value = 'a.example';
    search.oninput();
    eq('过滤后按钮文案', btn.textContent, win.I18N.t('conn.closeFiltered', { n: 1 }));
    btn.onclick();
    eq('过滤后进入确认态', btn.textContent, win.I18N.t('conn.closeConfirm'));
    search.value = 'b.example';    // 改筛选 -> 确认态作废
    search.oninput();
    eq('改筛选后确认态作废', [btn.textContent, btn.classList.contains('armed')],
       [win.I18N.t('conn.closeFiltered', { n: 1 }), false]);
    const n1 = delCalls.length;
    btn.onclick(); btn.onclick();
    await new Promise(r => setTimeout(r, 0));
    eq('过滤后只关筛选出来的 (ids=)', delCalls.slice(n1), ['/api/connections?ids=62']);
    search.value = '';
    search.oninput();
  }

  // ---- 时钟偏差: start_unix_ms 略晚于浏览器 Date.now() 时时长钳位到 0s, 不显示 -1s ----
  {
    mod.setConns([
      { id: 71, network: 'tcp4', src: '192.168.16.10:1003', dst: 'skew.example:443', domain: 'skew.example',
        outbound: 'us', dialer: 'd1', up: 0, down: 0, start_unix_ms: Date.now() + 500, mac: '' },
    ]);
    mod.render();
    eq('时钟超前时时长显示 0s 而非 -1s', mod.els().rows.get(71).cells[7].textContent, '0s');
    mod.setConns([]);
    mod.render();
  }

  const html = fs.readFileSync(UI + '/dae_conn.html', 'utf8');
  eq('单条关闭用 DELETE /api/connections/<id>', /api\('\/api\/connections\/' \+ encodeURIComponent\(c\.id\), \{ method: 'DELETE' \}\)/.test(html), true);
  eq('批量关闭不再用 confirm 对话框', /confirm\(/.test(html), false);
  eq('关闭全部按钮也走"确认?" (3 秒) + armed 样式',
     /btn\.onclick = onBulkCloseClick/.test(html) && /paintBulkClose\(\)/.test(html) &&
     /button\.danger\.armed/.test(html), true);
  eq('关闭按钮在操作列 + 窄屏 sticky 右侧 + 二次确认 3 秒', /\.close-one \{[^}]*cursor: pointer/.test(html) &&
     /th\.act, td\.act \{[^}]*position: sticky[^}]*right: 0/.test(html) &&
     /CLOSE_ARM_MS = 3000/.test(html) && /row\.armUntil/.test(html), true);
}

// ---- 搜索框过滤内容记住: 刷新/换页回来仍保持原过滤条件 ----
{
  const search = mod.els().search;
  search.value = 'mypc tcp';
  search.oninput();
  eq('输入搜索词写入 localStorage', store['dae.connSearch'], 'mypc tcp');

  search.value = '   ';
  search.oninput();
  eq('纯空白搜索词清掉偏好', store['dae.connSearch'] === undefined || store['dae.connSearch'] === '', true);

  search.value = 'mypc tcp';
  search.oninput();
  search.value = '';
  search.oninput();
  eq('清空搜索词清掉偏好', store['dae.connSearch'] === undefined || store['dae.connSearch'] === '', true);

  // 新实例 = 刷新页面: 恢复搜索词并按它过滤、回填输入框和批量关闭按钮
  store['dae.connSearch'] = 'b.example tcp';
  const mod2 = fn(...pageArgs);
  mod2.setConns([
    { id: 81, network: 'tcp4', src: '192.168.16.10:1001', dst: 'a.example:443', domain: 'a.example',
      outbound: 'us', dialer: 'd1', up: 0, down: 0, start_unix_ms: 0, mac: '' },
    { id: 82, network: 'tcp4', src: '192.168.16.10:1002', dst: 'b.example:443', domain: 'b.example',
      outbound: 'us', dialer: 'd1', up: 0, down: 0, start_unix_ms: 0, mac: '' },
    { id: 83, network: 'udp4', src: '192.168.16.10:1003', dst: 'b.example:443', domain: 'b.example',
      outbound: 'us', dialer: 'd1', up: 0, down: 0, start_unix_ms: 0, mac: '' },
  ]);
  eq('刷新后按记忆的搜索词过滤', mod2.visibleOrder(), [82]);
  mod2.render();
  eq('刷新后回填搜索框', mod2.els().search.value, 'b.example tcp');
  eq('刷新后批量关闭按钮为关闭筛选', mod2.els().btn.textContent, win.I18N.t('conn.closeFiltered', { n: 1 }));
  delete store['dae.connSearch'];
}

console.log(fail ? 'FAIL' : 'ok   全部通过');
  process.exit(fail ? 1 : 0);
}, 20);
