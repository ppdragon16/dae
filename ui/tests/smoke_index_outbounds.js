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
  'setTimeout','clearTimeout','localStorage','HIST','CHART','RANGE', inline + `
  return { renderOutbounds, historyCheckLatency, parseRealtime, pollLive };`);
// 每秒的 /api/realtime：outbound 行 (daemon 已按 outbound 聚合, 最近一次真实连接/竞速胜出
// RTT 优先，空闲回退选中 dialer 的 RTT)
const realtime = {
  memory: { rss_kb: 0, heap_inuse_kb: 0, mem_limit_bytes: 0 },
  traffic: { down: 0, up: 0 },
  outbound: [
    { outbound: 'mix', connection: 2, rtt: 40, dialer: 'evo', network: 'tcp6', cover: 't64u64', alive: true },
    { outbound: 'us', connection: 1, rtt: 120, dialer: 'btf', network: 'tcp4', cover: 't4', alive: true },
    { outbound: 'v4', connection: 1, rtt: 88, dialer: 'A', network: 'tcp4', cover: 't4u4', alive: true },
    { outbound: 'work', connection: 0, dialer: 'direct', network: 'tcp4', cover: 't64u64', alive: true },
  ],
};
const apiJSONStub = async (url) => (String(url) === '/api/realtime' ? realtime : {});
const mod = fn(doc, win, (k, v) => win.I18N.t(k, v), win.I18N,
  async () => metrics, async () => ({}), apiJSONStub,
  () => 0, () => {}, console, () => {}, () => {}, localStorage, win.HIST, win.CHART, win.RANGE);

let fail = 0;
const eq = (label, got, want) => {
  const ok = JSON.stringify(got) === JSON.stringify(want);
  if (!ok) fail++;
  console.log(`${ok ? 'ok  ' : 'FAIL'} ${label}: ${JSON.stringify(got)}${ok ? '' : ' want ' + JSON.stringify(want)}`);
};

// 检查时延现在来自历史块 (/api/metrics/history 的最新采样), 用一个最小的历史文本
// 构造 HIST.blocks 的输入。
function histCheck(entries) {
  const lines = ['#schema ' + entries.length];
  for (const [id] of entries) lines.push(id);
  lines.push('1000 ' + entries.map(e => e[1]).join(' '));
  return win.HIST.blocks(lines.join('\n'));
}
const metrics = mod.historyCheckLatency(histCheck([
  ['dae_check_latency{outbound="mix",subtag="a",dialer="evo",network="tcp4"}', 45],
  ['dae_check_latency{outbound="mix",subtag="a",dialer="evo",network="tcp6"}', 40],
  ['dae_check_latency{outbound="us",subtag="b",dialer="btf",network="tcp4"}', 120],
  // v4 的 t4 dialer (A) 只有 udp4 的采样: 用来验证"没有对应 network 就兜底"
  ['dae_check_latency{outbound="v4",subtag="c",dialer="A",network="udp4"}', 88],
]));

// 出口行现在由 /api/realtime 的 outbound 行驱动: dialer/network/cover/alive 由
// daemon 算好 (按 t6->t4->u6->u4 取第一个选中的槽位); 前端只做渲染 + 检查时延兜底.
mod.renderOutbounds(realtime.outbound, metrics);
const rows = gid['v-outbounds'].children.map(c => ({
  k: c.children[0].textContent,
  v: c.children[1].textContent,
  cls: c.children[1].className,
  sub: c.children[2].textContent,
}));
eq('三个真出口 (direct 不显示)', rows.map(r => r.k), ['MIX', 'US', 'V4']);
eq('覆盖串 t64u64', rows[0].sub, 't64u64');
eq('延迟取行里的 RTT', rows[0].v, '40ms');
eq('只有 t4 时覆盖 t4', rows[1].sub, 't4');
eq('t4 的延迟', rows[1].v, '120ms');
eq('t4/u4 两个 dialer -> 覆盖 t4u4', rows[2].sub, 't4u4');
eq('取 t4 选中的 dialer', rows[2].v, '88ms');

// 行里没有 RTT 样本时退回检查时延 (按 outbound\0dialer 精确到 network, 再兜底)
mod.renderOutbounds([
  { outbound: 'us', dialer: 'btf', network: 'tcp4', cover: 't4', alive: true },
  { outbound: 'v4', dialer: 'A', network: 'tcp4', cover: 't4', alive: true },
], metrics);
const fb = gid['v-outbounds'].children.map(c => c.children[1].textContent);
eq('没有 RTT 时退回检查时延', [fb[0], fb[1]], ['120ms', '88ms']);   // v4 的 A 只有 udp4 采样 -> 兜底

// 行里 RTT 优先于检查时延
mod.renderOutbounds([
  { outbound: 'us', rtt: 15, dialer: 'btf', network: 'tcp4', cover: 't4', alive: true },
], metrics);
eq('用 realtime 的每出口 RTT', gid['v-outbounds'].children[0].children[1].textContent, '15ms');

// 延迟配色与 dialer 面板一致: <100 绿, <200 橙, >=200 红
eq('40ms 绿色', rows[0].cls, 'v lat-good');
eq('120ms 橙色', rows[1].cls, 'v lat-mid');
eq('88ms 绿色', rows[2].cls, 'v lat-good');

// 掉线 / 没有样本 -> 破折号
mod.renderOutbounds([
  { outbound: 'us', rtt: 99, dialer: 'btf', network: 'tcp4', cover: 't4', alive: false },
  { outbound: 'v4', dialer: 'hk04', network: 'tcp4', cover: 't4', alive: true },
], mod.historyCheckLatency(histCheck([['dae_check_latency{outbound="us",subtag="b",dialer="btf",network="tcp4"}', 99]])));
const dead = gid['v-outbounds'].children.map(c => c.children[1].textContent);
eq('掉线显示破折号, 没样本也显示', dead, ['—', '—']);
eq('破折号不上色', gid['v-outbounds'].children.map(c => c.children[1].className), ['v none', 'v none']);

// 230ms 属于"慢" (红)
mod.renderOutbounds([{ outbound: 'us', dialer: 'btf', network: 'tcp4', cover: 't4', alive: true }],
  mod.historyCheckLatency(histCheck([['dae_check_latency{outbound="us",subtag="b",dialer="btf",network="tcp4"}', 230]])));
eq('230ms 红色', gid['v-outbounds'].children[0].children[1].className, 'v lat-bad');

// 全挂了: 显示 "故障" 而不是把出口整行藏起来
mod.renderOutbounds([
  { outbound: 'v4', broken: true, dialers: ['hk04', 'hk05'] },
  { outbound: 'mix', dialer: 'evo', network: 'tcp4', cover: 't4', alive: true },
], mod.historyCheckLatency(histCheck([['dae_check_latency{outbound="mix",subtag="a",dialer="evo",network="tcp4"}', 40]])));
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

// 没有 dialer 的行 (daemon 不给: 首次探测中 / 内置出口) 直接跳过 -> 空态
mod.renderOutbounds([
  { outbound: 'v4', cover: 't64u64', alive: true },
], null);
eq('没选中的出口跳过 (空态)', gid['v-outbounds'].children[0].textContent, win.I18N.t('live.noSelection'));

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

// 每秒的 /api/realtime 轮询: outbound 行直接驱动出口行, 不再轮询 /api/dialers
(async () => {
  await mod.pollLive();
  eq('realtime 轮询后出口行有延迟', gid['v-outbounds'].children.map(c => c.children[1].textContent),
     ['40ms', '120ms', '88ms']);
  eq('轮询后顺序与覆盖串不变', gid['v-outbounds'].children.map(c => c.children[0].textContent + c.children[2].textContent),
     ['MIXt64u64', 'USt4', 'V4t4u4']);

  console.log(fail ? 'FAIL' : 'ok   全部通过');
  process.exit(fail ? 1 : 0);
})();
