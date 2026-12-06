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
  addEventListener(ev, fn) { (doc._ev = doc._ev || {})[ev] = fn; }, body: el('body'),
  querySelector: () => null, querySelectorAll: () => [],
};
const store = {};
const localStorage = { getItem: k => store[k] ?? null, setItem: (k, v) => { store[k] = v; } };
const win = {
  document: doc, localStorage,
  location: { pathname: '/ui/dae_conn.html', search: '', href: '', reload() {} },
  navigator: { languages: ['zh-CN'] },
  matchMedia: () => ({ matches: false, addEventListener() {} }),
  history: { replaceState() {} },
  URLSearchParams, URL, scrollY: 0, scrollTo() {},
};
win.window = win;
for (const f of ['theme.js', 'i18n.js', 'chart.js']) {
  new Function('window','document','navigator','localStorage','location','history','URL','URLSearchParams','matchMedia',
    fs.readFileSync(UI + '/' + f, 'utf8'))(
    win, doc, win.navigator, localStorage, win.location, win.history, URL, URLSearchParams, win.matchMedia);
}

const historyText = [
  '#schema 3',
  'dae_active_connections{outbound="us",subtag="ddo",dialer="d1",network="tcp4"}',
  'dae_active_connections{outbound="us",subtag="ddo",dialer="d1",network="tcp6"}',
  'dae_active_connections{outbound="mix",subtag="evo",dialer="d2",network="tcp4"}',
  '#samples', '1000 3 4 7', '1030 5 6 9', '1060 6 8 11',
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
const apiJSON = async (url, opts) => {
  if (String(url) === '/api/explain') {
    explainCalls.push(JSON.parse(opts.body));
    return EXPLAIN_FIXTURE;
  }
  if (String(url).includes('/api/connections') && !String(url).includes('DELETE')) {
    connCalls.push(String(url));
    return { connections: [] };
  }
  return { closed: 0 };
};
const apiText = async () => historyText;
let clientStub =() => '';
let clientStub2 = () => ({ addr: '', mac: '', name: '' });
let clientsLoaded = 0;
let popups = [];
let lookups = [];
// onPageVisible 用 api.js 的真实实现 (它只是注册一个 visibilitychange 监听)
const apiMod = new Function('window','document','fetch','localStorage','location','console','setTimeout','clearTimeout',
  fs.readFileSync(UI + '/api.js', 'utf8') + '\nreturn { onPageVisible };')(
  win, doc, async () => ({ ok: true, json: async () => ({}) }), localStorage, win.location, console, () => 0, () => {});

const fn = new Function('window','document','t','I18N','HIST','CHART','RANGE','THEME',
  'apiJSON','apiText','clientLabel','describeClient','loadClients','clientPopup','lookupPopup','lookupIPOf','onPageVisible',
  'setInterval','clearInterval','console','setTimeout','clearTimeout','localStorage',
  inline + `return { render, ensureLayout, refreshTrend, renderTrend, load, setBlocks: v => { trendBlocks = v; },
    hidden: () => [...hiddenGroup], els: () => connEls,
    setConns: v => { allConnections = v; },
    explainRequestFrom, openExplain, closeExplain,
    explainState: () => ({ json: explainJSON, el: explainEl }) };`);
const pageArgs = [win, doc, (k, v) => win.I18N.t(k, v), win.I18N, win.HIST, win.CHART, win.RANGE, win.THEME,
  apiJSON, apiText, (h) => clientStub(h), (h, mac) => clientStub2(h, mac),
  () => { clientsLoaded++; return Promise.resolve({}); },
  (el, cell, mac) => { popups.push([cell, mac]); },
  (el, cell, ip) => { lookups.push([cell, ip]); },
  (txt) => (/^\[?[0-9a-f:.]+\]?:?\d*$/.test(String(txt)) && String(txt).indexOf(':') > 0 ? String(txt).replace(/^\[/, '').split(']')[0].split(':')[0] : ''),
  apiMod.onPageVisible,
  () => 0, () => {}, console, () => {}, () => {}, localStorage];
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
eq('每行 8 个单元格', connTable.tbody.children[0].children.length, 8);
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
  // 默认只显示 all: 一条线 = 面积 + 描边
  eq('默认只有 all 一条线', paths(), 2);
  eq('图例 = all + 2 个分组', byId['trend-legend'].children.length, 3);
  eq('分组默认隐藏', mod.hidden().sort(), ['mix|evo', 'us|ddo']);
  // all = 每个时间点所有组的和: 末值 (6+8) + 11 = 25
  eq('右上角 = 连接总数', byId['trend-now'].textContent, '25');

  // 打开 us|ddo: 两条线, all 仍可见, 右上角仍是总数(不重复计算)
  byId['trend-legend'].children[2]._click();
  eq('打开一个分组后两条线', paths(), 4);
  eq('all 可见时右上角仍是总数', byId['trend-now'].textContent, '25');
  eq('隐藏集合只剩 mix|evo', mod.hidden().sort(), ['mix|evo']);
  eq('选择写入 localStorage', JSON.parse(store['dae.connHidden']).sort(), mod.hidden().sort());

  // 关掉 all: 只剩 us|ddo, 右上角 = 该组末值
  byId['trend-legend'].children[0]._click();
  eq('关掉 all 后只剩一条线', paths(), 2);
  eq('关掉 all 后右上角是该组末值', byId['trend-now'].textContent, '14');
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
  eq('右上角仍是总数 (12 + 0)', byId['trend-now'].textContent, '12');

  // src 列: 有名字就显示名字, title 仍是完整地址
clientStub = (h) => (String(h).includes('2408:') ? 'Pixel-9-Pro-XL' : '');
mod.setConns([{ id: 1, src: '[2408::1]:5000', dst: '1.1.1.1:443', network: 'tcp6', outbound: 'p', dialer: 'd', up: 0, down: 0, start_unix_ms: 0 }]);
mod.render();
{
  const rows = mod.els().tbody.children.map(tr => tr.children.map(td => td.textContent));
  const titled = mod.els().tbody.children[0].children.map(td => td.title);
  eq('src 显示设备名', rows[0][1], 'Pixel-9-Pro-XL');
  eq('src 的 title 仍是地址', titled[1], '[2408::1]:5000');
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

  search.value = '';
  search.oninput();
}

// dst: 是 IP 时点开反查域名
{
  mod.setConns([
    { id: 21, src: '1.2.3.4:5', dst: '93.184.216.34:443', network: 'tcp4', outbound: 'p', dialer: 'd',
      up: 0, down: 0, start_unix_ms: 0, mac: '', domain: '' },
  ]);
  mod.render();
  lookups = [];
  const dstCell = mod.els().tbody.children[0].children[2];
  dstCell._click({ stopPropagation() {} });
  eq('IP 的 dst 可反查', [lookups.length, dstCell.classList.contains('lookup-cell')], [1, true]);

  // 已经嗅探到域名的连接: 不需要反查
  mod.setConns([
    { id: 22, src: '1.2.3.4:5', dst: 'example.com:443', network: 'tcp4', outbound: 'p', dialer: 'd',
      up: 0, down: 0, start_unix_ms: 0, mac: '', domain: 'example.com' },
  ]);
  mod.render();
  lookups = [];
  const dst2 = mod.els().tbody.children[0].children[2];
  dst2._click({ stopPropagation() {} });
  eq('已知域名的 dst 不反查', [lookups.length, dst2.classList.contains('lookup-cell')], [0, false]);
}

// 切回页面: 立刻取一次连接列表 (后台标签页的定时器会被节流, 不能等它醒)
{
  const before = connCalls.length;
  doc.hidden = false;
  await doc._ev.visibilitychange();
  await new Promise(r => setTimeout(r, 10));
  eq('回到页面立刻刷新', connCalls.length > before, true);
}

// 图例选择持久化: 关掉的项记下来, 重新打开页面仍然关着
{
  store['dae.connHidden'] = JSON.stringify(['mix|evo']);
  const mod2 = fn(...pageArgs);     // 重新执行页面脚本 = 刷新
  mod2.render();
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
  eq('出口单元格标记为可解释', outCell.classList.contains('explainable'), true);
  eq('出口单元格带提示', outCell.title, win.I18N.t('conn.explain.hint'));

  explainCalls.length = 0;
  outCell._click({ stopPropagation() {} });
  await new Promise(r => setTimeout(r, 10));
  eq('点击后调用了一次 /api/explain', explainCalls.length, 1);
  eq('请求来自这一行', explainCalls[0], {
    context: { source_ip: '192.168.16.14', source_port: 51553, mac: 'aa:bb:cc:dd:ee:ff' },
    flow: { protocol: 'tcp', destination: { ip: '1.1.1.1', port: 443 }, domain: 'a.example' },
  });

  const st = mod.explainState();
  eq('弹窗可见', st.el.over.hidden, false);
  eq('记下了这次响应', st.json && st.json.generation, 7);

  // 弹窗内容: 决策徽章 / 命中规则 / 步骤数 / 说明
  const texts = [];
  const walkNode = (n) => {
    if (!n || typeof n !== 'object') return;
    if (typeof n.textContent === 'string' && n.textContent) texts.push(n.textContent);
    (n.children || []).forEach(walkNode);
  };
  walkNode(st.el.body);
  const has = (x) => texts.some(s2 => s2.includes(x));
  eq('徽章 = 用户态转发', has(win.I18N.t('conn.explain.verdict.userspace')), true);
  eq('显示生效出口', has('us'), true);
  eq('命中规则带参数', has('mac(84:2f:57:96:08:94) -> mix'), true);
  eq('未命中规则也在', has('ip(10.0.0.0/8) -> direct'), true);
  eq('条件行', has('mac_set(#2)'), true);
  eq('输入来源表', has(win.I18N.t('conn.explain.source.request')), true);
  eq('未知输入显示未知', has(win.I18N.t('conn.explain.source.unknown')), true);
  eq('说明', has('runtime redirect'), true);
  let badgeClass = '';
  const findBadge = (n) => {
    if (!n || typeof n !== 'object') return;
    if (typeof n.className === 'string' && n.className.indexOf('ex-badge') === 0) badgeClass = n.className;
    (n.children || []).forEach(findBadge);
  };
  findBadge(st.el.body);
  eq('徽章 class 跟着 verdict', badgeClass, 'ex-badge userspace');

  mod.closeExplain();
  eq('关闭后隐藏', st.el.over.hidden, true);
  eq('关闭后恢复页面滚动', doc.body.style.overflow, '');
}

console.log(fail ? 'FAIL' : 'ok   全部通过');
  process.exit(fail ? 1 : 0);
}, 20);
