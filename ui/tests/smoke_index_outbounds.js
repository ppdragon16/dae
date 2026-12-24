// index 的出口行: 每个出口显示"第一个被选中 dialer"的 current latency + network 覆盖
const path = require('path');
const fs = require('fs');
const UI = path.join(__dirname, '..');

function el(tag) {
  const n = {
    tagName: tag, children: [], attrs: {}, style: {}, textContent: '', className: '', id: '',
    _width: 800, _height: 150,
    setAttribute(k, v) { this.attrs[k] = v; }, getAttribute(k) { return this.attrs[k]; },
    appendChild(c) { this.children.push(c); return c; },
    removeChild(c) { this.children = this.children.filter(x => x !== c); },
    get clientWidth() { return this._width; }, get clientHeight() { return this._height; },
    get parentElement() { return { clientWidth: this._width }; },
    set innerHTML(v) { if (v === '') this.children = []; this._html = v; },
    get innerHTML() { return this._html || ''; },
    querySelector() { return this._q || (this._q = el('span')); },
    querySelectorAll: () => [],
    addEventListener() {},
    classList: { _s: new Set(), add(c) { this._s.add(c); }, remove(c) { this._s.delete(c); }, toggle(c, on) { on ? this._s.add(c) : this._s.delete(c); }, contains(c) { return this._s.has(c); } },
  };
  Object.defineProperty(n, 'firstChild', { get() { return this.children[0] || null; } });
  return n;
}

const gid = {};
const doc = {
  hidden: false,
  documentElement: { style: {}, setAttribute() {}, classList: { add() {}, remove() {} } },
  getElementById: id => (gid[id] = gid[id] || el('div')),
  createElement: el, createElementNS: (_, t) => el(t), createTextNode: t => ({ t: t }),
  addEventListener() {}, body: el('body'),
  querySelector: () => null, querySelectorAll: () => [],
};
const store = {};
const localStorage = { getItem: k => (k in store ? store[k] : null), setItem: (k, v) => { store[k] = String(v); } };
const win = {
  document: doc, localStorage,
  location: { pathname: '/ui/index.html', search: '', href: '', reload() {} },
  navigator: { languages: ['zh-CN'] }, matchMedia: () => ({ matches: false, addEventListener() {} }),
  history: { replaceState() {} }, URLSearchParams, URL, addEventListener() {},
};
win.window = win;
for (const f of ['theme.js', 'i18n.js', 'chart.js']) {
  new Function('window','document','navigator','localStorage','location','history','URL','URLSearchParams','matchMedia',
    fs.readFileSync(UI + '/' + f, 'utf8'))(
    win, doc, win.navigator, localStorage, win.location, win.history, URL, URLSearchParams, win.matchMedia);
}

const src = fs.readFileSync(UI + '/index.html', 'utf8');
const inline = [...src.matchAll(/<script(?![^>]*\bsrc=)[^>]*>([\s\S]*?)<\/script>/g)].map(m => m[1])[0];
const fn = new Function('document','window','t','I18N','apiText','api','apiJSON','setInterval','clearInterval','console',
  'setTimeout','clearTimeout','localStorage','HIST','CHART','RANGE','PROM', inline + `
  return { renderOutbounds, parseLatency, parseRealtime, coverageOf, firstSelected, pollOutbounds, pollLive,
    groups: () => outboundGroups };`);
let prioritiesCalls = 0;
// 每秒的 /api/realtime：RTT 样本按 (outbound, dialer, dialer_id) 给出
const realtime = {
  connections: [],
  traffic: { up: 0, down: 0, by_outbound: [] },
  memory: { rss_kb: 0, heap_inuse_kb: 0, mem_limit_bytes: 0 },
  rtt: [
    { outbound: 'mix', ms: 40 },
    { outbound: 'us', ms: 120 },
    { outbound: 'v4', ms: 88 },
  ],
};
const apiJSONStub = async (url) => {
  if (String(url) === '/api/realtime') return realtime;
  prioritiesCalls++;
  return groups;
};
const mod = fn(doc, win, (k, v) => win.I18N.t(k, v), win.I18N,
  async () => metrics, async () => ({}), apiJSONStub,
  () => 0, () => {}, console, () => {}, () => {}, localStorage, win.HIST, win.CHART, win.RANGE, win.PROM);

let fail = 0;
const eq = (label, got, want) => {
  const ok = JSON.stringify(got) === JSON.stringify(want);
  if (!ok) fail++;
  console.log(`${ok ? 'ok  ' : 'FAIL'} ${label}: ${JSON.stringify(got)}${ok ? '' : ' want ' + JSON.stringify(want)}`);
};

const metrics = [
  'dae_check_latency{outbound="mix",subtag="a",dialer="evo",network="tcp4"} 45',
  'dae_check_latency{outbound="mix",subtag="a",dialer="evo",network="tcp6"} 40',
  'dae_check_latency{outbound="us",subtag="b",dialer="btf",network="tcp4"} 120',
  // v4 的 t4 dialer (A) 只有 udp4 的采样: 用来验证"没有对应 network 就兜底"
  'dae_check_latency{outbound="v4",subtag="c",dialer="A",network="udp4"} 88',
].join('\n');

const groups = [
  // t6/t4/u6/u4 全是同一个 dialer -> 覆盖 t64u64, 延迟取 t6
  { outbound: 'mix', selected: { tcp4: 'evo', tcp6: 'evo', udp4: 'evo', udp6: 'evo' },
    dialers: [{ name: 'evo', alive: true }] },
  // 只有 t4: 取 t4 的延迟
  { outbound: 'us', selected: { tcp4: 'btf' }, dialers: [{ name: 'btf', alive: true }] },
  // t4 选中 A, u4 选中 B: 按顺序取 A, 覆盖 t4u4
  { outbound: 'v4', selected: { tcp4: 'A', udp4: 'B' }, dialers: [{ name: 'A', alive: true }, { name: 'B', alive: true }] },
  // direct 出口不显示
  { outbound: 'work', selected: { tcp4: 'direct' }, dialers: [{ name: 'direct', alive: true }] },
];

mod.renderOutbounds(groups, mod.parseLatency(metrics));
const rows = gid['v-outbounds'].children.map(c => ({
  k: c.children[0].textContent,
  v: c.children[1].textContent,
  cls: c.children[1].className,
  sub: c.children[2].textContent,
}));
eq('三个真出口 (direct 不显示)', rows.map(r => r.k), ['MIX', 'US', 'V4']);
eq('覆盖串 t64u64', rows[0].sub, 't64u64');
eq('延迟取 t6 的那条', rows[0].v, '40ms');
eq('只有 t4 时覆盖 t4', rows[1].sub, 't4');
eq('t4 的延迟', rows[1].v, '120ms');
eq('t4/u4 两个 dialer -> 覆盖 t4u4', rows[2].sub, 't4u4');
// v4 的 A 没有 tcp4 采样: 兜底用该 dialer 的任意 network (udp4=88)
eq('取 t4 选中的 dialer (没有对应采样则兜底)', rows[2].v, '88ms');

// 出口行的 RTT 来自 /api/realtime (每出口一条, 服务端给的是当前选中的 dialer 的)
mod.renderOutbounds([
  { outbound: 'us', selected: { tcp4: 'btf' }, dialers: [{ name: 'btf', alive: true }] },
], mod.parseRealtime({ rtt: [{ outbound: 'us', ms: 15 }] }));
eq('用 realtime 的每出口 RTT', gid['v-outbounds'].children[0].children[1].textContent, '15ms');

// 延迟配色与 dialer 面板一致: <100 绿, <200 橙, >=200 红
eq('40ms 绿色', rows[0].cls, 'v lat-good');
eq('120ms 橙色', rows[1].cls, 'v lat-mid');
eq('88ms 绿色', rows[2].cls, 'v lat-good');

// 偏好顺序: t6 > t4 > u6 > u4
eq('t6 优先', mod.firstSelected({ tcp6: 'a', tcp4: 'b', udp6: 'c', udp4: 'd' }).net, 'tcp6');
eq('没有 t6 取 t4', mod.firstSelected({ tcp4: 'b', udp6: 'c', udp4: 'd' }).net, 'tcp4');
eq('没有 t64 取 u6', mod.firstSelected({ udp6: 'c', udp4: 'd' }).net, 'udp6');
eq('只剩 u4', mod.firstSelected({ udp4: 'd' }).net, 'udp4');
eq('全空', mod.firstSelected({}), null);

// 覆盖串的拼法
eq('t6', mod.coverageOf({ tcp6: 'x' }), 't6');
eq('t64', mod.coverageOf({ tcp6: 'x', tcp4: 'y' }), 't64');
eq('u4', mod.coverageOf({ udp4: 'y' }), 'u4');
eq('t4u4', mod.coverageOf({ tcp4: 'x', udp4: 'y' }), 't4u4');
eq('全空', mod.coverageOf({}), '');

// 掉线 / 没有样本 -> 破折号
mod.renderOutbounds([
  { outbound: 'us', selected: { tcp4: 'btf' }, dialers: [{ name: 'btf', alive: false }] },
  { outbound: 'v4', selected: { tcp4: 'hk04' }, dialers: [{ name: 'hk04', alive: true }] },
], mod.parseLatency('dae_check_latency{outbound="us",subtag="b",dialer="btf",network="tcp4"} 99'));
const dead = gid['v-outbounds'].children.map(c => c.children[1].textContent);
eq('掉线显示破折号, 没样本也显示', dead, ['—', '—']);
eq('破折号不上色', gid['v-outbounds'].children.map(c => c.children[1].className), ['v none', 'v none']);

// 230ms 属于"慢" (红)
mod.renderOutbounds([{ outbound: 'us', selected: { tcp4: 'btf' }, dialers: [{ name: 'btf', alive: true }] }],
  mod.parseLatency('dae_check_latency{outbound="us",subtag="b",dialer="btf",network="tcp4"} 230'));
eq('230ms 红色', gid['v-outbounds'].children[0].children[1].className, 'v lat-bad');

// 全挂了: 显示 "故障" 而不是把出口整行藏起来
mod.renderOutbounds([
  { outbound: 'v4', selected: {}, dialers: [{ name: 'hk04', alive: false }, { name: 'hk05', alive: false }] },
  { outbound: 'mix', selected: { tcp4: 'evo' }, dialers: [{ name: 'evo', alive: true }] },
], mod.parseLatency('dae_check_latency{outbound="mix",subtag="a",dialer="evo",network="tcp4"} 40'));
const brokenRow = gid['v-outbounds'].children.map(c => ({
  name: c.children[0].textContent,
  value: c.children[1].textContent,
  cls: c.children[1].className,
  title: c.title,
}));
eq('全挂的出口仍然出现', brokenRow.map(r => r.name), ['V4', 'MIX']);
eq('显示故障文案 + 图标', brokenRow[0].value, '⚠ ' + win.I18N.t('live.outBroken'));
eq('故障用红色样式', brokenRow[0].cls, 'v broken');
eq('tooltip 列出挂掉的 dialer', /hk04, hk05/.test(brokenRow[0].title), true);
eq('正常的出口不受影响', brokenRow[1].value, '40ms');

// 还有活着的 dialer 只是还没选中 (首次探测): 不标故障, 等下一轮
mod.renderOutbounds([
  { outbound: 'v4', selected: {}, dialers: [{ name: 'hk04', alive: true }] },
], null);
eq('探测中不标故障', gid['v-outbounds'].children[0].textContent, win.I18N.t('live.noSelection'));

// 没有 dialer 的出口也算故障
mod.renderOutbounds([{ outbound: 'empty', selected: {}, dialers: [] }], null);
eq('没有 dialer 也算故障', gid['v-outbounds'].children[0].children[1].textContent,
   '⚠ ' + win.I18N.t('live.outBroken'));

// 一个都没有 -> 空态提示
mod.renderOutbounds([], null);
eq('空态', gid['v-outbounds'].children[0].textContent, win.I18N.t('live.noSelection'));

// 结构: 实时卡片的三行都是"标签 | 内容"两列 (右边内容从同一条竖线开始)
{
  const style = src.match(/<style>([\s\S]*?)<\/style>/)[1];
  const card = src.slice(src.indexOf('class="live-card"'), src.indexOf('id="liveErr"'));
  eq('三个标签列', [...card.matchAll(/class="live-key[^"]*"/g)].length, 3);
  eq('三个内容列', [...card.matchAll(/class="live-vals[^"]*"/g)].length, 3);
  eq('标签在前, 内容紧跟其后 (自动排进两列)',
     /live-key[^>]*>内存<\/span>\s*<div class="live-vals">/.test(card), true);
  eq('卡片是两列网格', /grid-template-columns:\s*max-content minmax\(0, 1fr\)/.test(style), true);
  // 分隔线是横跨两列的一条元素, 两行宽度必然一致
  eq('分隔线横跨两列', /\.live-sep\s*\{[^}]*grid-column:\s*1 \/ -1[^}]*border-top/.test(style), true);
  eq('两行各有一条分隔元素', [...card.matchAll(/class="live-sep"/g)].length, 2);
}

// 选中关系单独轮询: 取到后缓存下来, 供每秒的延迟刷新复用
(async () => {
  // 1) 10s 的 priorities 轮询: 此时还没有延迟样本 -> 先显示破折号
  await mod.pollOutbounds();
  eq('pollOutbounds 取了一次 priorities', prioritiesCalls, 1);
  eq('缓存的选中关系', mod.groups().length, 4);
  eq('刚取到选中关系时还没有延迟', gid['v-outbounds'].children.map(c => c.children[1].textContent),
     ['—', '—', '—']);

  // 2) 每秒的 /api/realtime 轮询补上延迟
  await mod.pollLive();
  eq('每秒轮询后有延迟', gid['v-outbounds'].children.map(c => c.children[1].textContent),
     ['40ms', '120ms', '88ms']);

  // 3) 再过 10s 重取 priorities: 重画必须带上刚才的延迟, 不能先闪成 "—"
  await mod.pollOutbounds();
  eq('pollOutbounds 又取了一次', prioritiesCalls, 2);
  eq('重画后延迟仍在 (不闪成 —)', gid['v-outbounds'].children.map(c => c.children[1].textContent),
     ['40ms', '120ms', '88ms']);
  eq('重画后顺序不变', gid['v-outbounds'].children.map(c => c.children[0].textContent),
     ['MIX', 'US', 'V4']);

  console.log(fail ? 'FAIL' : 'ok   全部通过');
  process.exit(fail ? 1 : 0);
})();
