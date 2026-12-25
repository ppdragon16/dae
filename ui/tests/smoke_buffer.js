// dae_buffer: 汇总卡 (Retained / In use)、按档位表 (在用 vs 缓存)、QUIC 表
const path = require('path');
const fs = require('fs');
const UI = path.join(__dirname, '..');

function el(tag) {
  const n = {
    tagName: tag, children: [], attrs: {}, style: {}, textContent: '', className: '', id: '',
    hidden: false, _parent: null, _classes: new Set(),
    setAttribute(k, v) { this.attrs[k] = v; }, getAttribute(k) { return this.attrs[k]; },
    appendChild(c) { c._parent = n; n.children.push(c); return c; },
    removeChild(c) { n.children = n.children.filter(x => x !== c); },
    querySelector(sel) { this._q = this._q || {}; return this._q[sel] = this._q[sel] || el(sel); },
    querySelectorAll: () => [],
    addEventListener(ev, fn) { this._handlers = this._handlers || {}; this._handlers[ev] = fn; },
    classList: {
      add(c) { n._classes.add(c); }, remove(c) { n._classes.delete(c); },
      toggle(c, on) { on ? n._classes.add(c) : n._classes.delete(c); }, contains(c) { return n._classes.has(c); },
    },
    set innerHTML(v) { if (v === '') this.children = []; this._html = v; },
    get innerHTML() { return this._html || ''; },
  };
  return n;
}

const gid = {};
const doc = {
  hidden: false, head: el('head'), body: el('body'),
  documentElement: { style: {}, setAttribute() {}, classList: { add() {}, remove() {} } },
  getElementById: id => (gid[id] = gid[id] || el('div')),
  createElement: el, createElementNS: (_, t) => el(t), createTextNode: t => ({ textContent: t }),
  addEventListener(ev, fn) { doc._handlers = doc._handlers || {}; doc._handlers[ev] = fn; },
  querySelector: () => null, querySelectorAll: () => [],
};
gid['main'] = el('div');
gid['main'].id = 'main';

const store = { 'dae.bufferShowTiny': '1' };   // 从展开状态开始, 后面用例再验证折叠
const win = {
  document: doc,
  localStorage: {
    getItem: k => (k in store ? store[k] : null),
    setItem: (k, v) => { store[k] = String(v); },
  },
  location: { pathname: '/ui/dae_buffer.html', search: '', href: '', reload() {} },
  navigator: { languages: ['zh-CN'] }, matchMedia: () => ({ matches: false, addEventListener() {} }),
  history: { replaceState() {} }, URLSearchParams, URL, addEventListener() {},
};
win.window = win;
// CARDS 桩: 记录每次 render 后的初始化调用 (页面用它注入抓手 + 恢复顺序)
const cardCalls = [];
win.CARDS = { init: (o) => { cardCalls.push(o); } };
for (const f of ['theme.js', 'i18n.js', 'chart.js']) {
  new Function('window','document','navigator','localStorage','location','history','URL','URLSearchParams','matchMedia',
    fs.readFileSync(UI + '/' + f, 'utf8'))(
    win, doc, win.navigator, win.localStorage, win.location, win.history, URL, URLSearchParams, win.matchMedia);
}

// 响应里没有 in_use: 面板要用 gets/puts 自己算
const DATA = {
  retained: { buffers: 2535, bytes: 8524340, userspace_bytes: 8450624, quic_bytes: 73716 },
  budget: { total_bytes: 16 * 1024 * 1024, reserved_bytes: 65536, actual_bytes: 8524340 },
  total: { gets: 8072659, puts: 8066071, L1_hit: 6500000, L2_hit: 500000, pool_hit: 44000, alloc: 78772, demoted: 23339, occupancy: 2491 },
  pools: [
    { class: '4096B', gets: 23568, puts: 18606, L1_hit: 18000, L2_hit: 602, pool_hit: 0, alloc: 4966, demoted: 0, occupancy: 4, l1_occupancy: 1, l2_occupancy: 3, l1_cap: 128, max: 128, bytes: 16384 },
    { class: '16B', gets: 40174, puts: 43930, L1_hit: 0, L2_hit: 0, pool_hit: 39997, alloc: 177, demoted: 0, occupancy: 0, l1_occupancy: 0, l2_occupancy: 0, l1_cap: 0, max: 32, bytes: 0 },
  ],
  quic: [
    { name: 'quic_buffer', stats: { Gets: 1213276, Puts: 1213252, RingHit: 1211205, PoolHit: 79, Alloc: 1992, Demoted: 2044, Occupancy: 3, Max: 4096, ByteSize: 1492 } },
  ],
};

const apiJSON = async () => DATA;
const src = fs.readFileSync(UI + '/dae_buffer.html', 'utf8');
const inline = [...src.matchAll(/<script(?![^>]*\bsrc=)[^>]*>([\s\S]*?)<\/script>/g)].map(m => m[1])[0];
// 页面里的 togglePopup 来自 api.js: 这里把 api.js 的真实实现注入同样的 scope
const apiMod = new Function('window','document','fetch','localStorage','location','console','setTimeout','clearTimeout','I18N',
  fs.readFileSync(UI + '/api.js', 'utf8') + '\nreturn { togglePopup };')(
  win, doc, async () => ({ ok: true, json: async () => ({}) }), win.localStorage, win.location, console, () => 0, () => {}, win.I18N);
const fn = new Function('document','window','t','I18N','CHART','apiJSON','setTimeout','clearTimeout',
  'setInterval','clearInterval','console','localStorage','togglePopup', inline + 'return { render };');
const mod = fn(doc, win, (k, v) => win.I18N.t(k, v), win.I18N, win.CHART, apiJSON,
  setTimeout, clearTimeout, () => 0, () => {}, console, win.localStorage, apiMod.togglePopup);

let fail = 0;
const eq = (label, got, want) => {
  const ok = JSON.stringify(got) === JSON.stringify(want);
  if (!ok) fail++;
  console.log(`${ok ? 'ok  ' : 'FAIL'} ${label}: ${JSON.stringify(got)}${ok ? '' : ' want ' + JSON.stringify(want)}`);
};
const t = (k, v) => win.I18N.t(k, v);

mod.render(DATA);
const cards = gid['main'].children;
eq('卡片: 汇总 / 中转 / QUIC (刷新按钮在汇总卡标题行里, Total 在表尾)', cards.length, 3);
eq('不再有独立的刷新按钮', cards.some(c => c.tagName === 'button'), false);

// 页面用 innerHTML 拼静态表格, 桩不解析 HTML: 断言落在 innerHTML 字符串上
const cellsOf = html => (html.match(/<td[^>]*>([\s\S]*?)<\/td>/g) || [])
  .map(x => x.replace(/<[^>]+>/g, '').trim());

// ---- 汇总卡: Retained 与 In use 并排 ----
const summaryHtml = cards[0].innerHTML;
eq('汇总卡标题', summaryHtml.includes(t('buffer.summary')), true);
// 刷新按钮与标题同一行、靠右: 标题 h3 和按钮都在 .card-head 里
eq('标题行含刷新按钮', /<div class="card-head">[\s\S]*?<h3>[^<]*<\/h3>[\s\S]*?<button class="refresh" id="refreshBtn"/.test(summaryHtml), true);
eq('两个分栏标题', [summaryHtml.includes(t('buffer.retained')), summaryHtml.includes(t('buffer.inUse'))], [true, true]);
// 只显示总字节数 (buffer 个数不再显示)
eq('Retained 只显示字节数', /8\.13 MiB/.test(summaryHtml) && !/2,535/.test(summaryHtml), true);
// 4962*4096 + 24*1492 = 20,360,960 B ≈ 19.4 MiB (面板自己算的)
eq('In use 只显示字节数', /19\.4 MiB/.test(summaryHtml) && !/4,986/.test(summaryHtml), true);
eq('没有 buffers 计数与圆点', /summary-count|class="label"|class="sep"|>buffers</.test(summaryHtml), false);
eq('左右两侧字节数用颜色区分',
   /class="value" style="color:var\(--primary-color\)">8\.13 MiB/.test(summaryHtml) &&
   /class="value" style="color:var\(--orange\)">19\.4 MiB/.test(summaryHtml), true);
{
  // 汇总卡不再单独列出中转池/QUIC 池 (上部太高): 两栏都没有那行 meta
  eq('汇总卡不再有中转池/QUIC 池拆分行',
     /userspacePart|quicPart|class="meta/.test(summaryHtml), false);
  // 预算挂在 Retained 标题行上
  eq('预算在 Retained 标题行',
     /<div class="summary-title">[^<]*<span class="summary-budget">[^<]*预算/.test(summaryHtml), true);
  // In use 栏标题行没有预算
  eq('预算只在 Retained 栏',
     summaryHtml.split('class="summary-budget"').length - 1, 1);
}

// ---- 中转表: 档位 | 在用 | L1 cache | L2 cache | 命中% | alloc | 降级 (7 列, 已删 cap 列) ----
const poolHtml = cards[1].innerHTML;
const inUseAt = poolHtml.indexOf(t('buffer.col.inUse'));
const l1At = poolHtml.indexOf(t('buffer.col.l1Cache'));
const l2At = poolHtml.indexOf(t('buffer.col.l2Cache'));
const hitAt = poolHtml.indexOf(t('buffer.col.hitPct'));
eq('列序: 在用 < L1 cache < L2 cache < 命中%', inUseAt > 0 && l1At > inUseAt && l2At > l1At && hitAt > l2At, true);
// ring/pool 原始计数不再单独成列 (点击命中%看弹窗)
eq('不再有 ring/pool 列', poolHtml.includes(t('buffer.col.ringHit')) || poolHtml.includes(t('buffer.col.poolHit')), false);
const poolRows = cards[1].querySelector('tbody').children.map(r => cellsOf(r.innerHTML));
eq('表头 7 列 -> 行 7 列 (含表尾 Total)', [poolRows[0].length, poolRows[1].length, poolRows[2].length], [7, 7, 7]);
eq('档位列: >=1024 显示紧凑单位 K, 小于 1024 原样', [poolRows[0][0], poolRows[1][0]], ['4K', '16B']);
eq('4 KiB 在用 (个数+字节)', poolRows[0][1], '4,962(19.4 MiB)');
eq('4 KiB L1 cache (count(bytes) / cap)', poolRows[0][2], '1(4.00 KiB) / 128');
eq('4 KiB L2 cache (count(bytes) / cap)', poolRows[0][3], '3(12.0 KiB) / 128');
eq('第 5 列是命中率', poolRows[0][4], '78.9%');
eq('4 KiB alloc / 降级 分两列', [poolRows[0][5], poolRows[0][6]], ['4,966', '0']);
eq('puts>gets 的在用显示 0', poolRows[1][1], '0(0 B)');
eq('16B L1 / L2 cache', [poolRows[1][2], poolRows[1][3]], ['0(0 B) / 0', '0(0 B) / 32']);
eq('16B 命中率在第 5 列', poolRows[1][4], '99.6%');
// 表尾 Total 行: 各列分别合计 (上限不可比, Total 行只显示总数与字节)
eq('Total 行首格', poolRows[2][0], t('buffer.total'));
eq('Total 在用合计', poolRows[2][1], '4,962(19.4 MiB)');
eq('Total L1 / L2 cache 合计', [poolRows[2][2], poolRows[2][3]], ['1(4.00 KiB)', '3(12.0 KiB)']);
eq('Total 命中率', poolRows[2][4], '91.9%');
eq('Total alloc / demoted', [poolRows[2][5], poolRows[2][6]], ['5,143', '0']);
eq('Total 是最后一行', cards[1].querySelector('tbody').children[2].className, 'total-row');

// "在用"格子弹 gets/puts; 命中% 格子弹 ring/pool
{
  const tbody = cards[1].querySelector('tbody');
  const rowHtml = tbody.children[0].innerHTML;
  eq('在用格子可点', /<td class="pair fit iu tap"/.test(rowHtml), true);
  eq('L1/L2 cache 列按内容收紧', /<td class="pair fit l1"/.test(rowHtml) && /<td class="pair fit l2"/.test(rowHtml), true);
  eq('列宽由数据决定 (合计行也计入)', cards[1].querySelector('table').getAttribute('style'), '--nw-iu:5ch;--nw-l1:1ch;--cw-l1:3ch;--nw-l2:1ch;--cw-l2:3ch');
  eq('命中% 格子可点', /<td class="hitcell tap .*data-l1-hit="18000" data-l2-hit="602" data-pool="0"/.test(rowHtml), true);

  const handlers = tbody._handlers.click;
  const popupText = () => {
    const pop = (doc.body.children || []).filter(c => c.id === 'client-popup').pop();
    const textOf = (el) => (el.textContent || '') + (el.children || []).map(textOf).join('');
    return pop ? textOf(pop) : '';
  };
  const fakeTd = (vals) => ({ getAttribute: (k) => (k in vals ? vals[k] : null) });

  const pairTd = fakeTd({ 'data-name': '4096B', 'data-gets': '23568', 'data-puts': '18606' });
  handlers({ target: { closest: (sel) => (sel === 'td.pair.tap' ? pairTd : null) }, stopPropagation() {} });
  eq('在用弹出 gets/puts', [popupText().includes('gets'), popupText().includes('23,568'), popupText().includes('18,606')], [true, true, true]);

  const hitTd = fakeTd({ 'data-name': '4096B', 'data-l1-hit': '18000', 'data-l2-hit': '602', 'data-pool': '0' });
  handlers({ target: { closest: (sel) => (sel === 'td.hitcell.tap' ? hitTd : null) }, stopPropagation() {} });
  eq('命中% 弹出 L1 hit / L2 hit / Pool hit', [
    popupText().includes('L1 hit'), popupText().includes('18,000'),
    popupText().includes('L2 hit'), popupText().includes('602'),
    popupText().includes('Pool hit'),
  ], [true, true, true, true, true]);
}

// ---- QUIC 表: 6 列 (缓存列合并了 cap: count / cap (bytes)) ----
const quicHtml = cards[2].innerHTML;
eq('QUIC 表头 6 列', (quicHtml.match(/<th>/g) || []).length, 6);
const quicRows = cards[2].querySelector('tbody').children.map(r => cellsOf(r.innerHTML));
eq('QUIC 首列是名称', quicRows[0][0], 'quic_buffer');
eq('QUIC 在用 (个数+字节)', quicRows[0][1], '24(35.0 KiB)');
eq('QUIC 缓存 (count(bytes) / cap, 大上限压缩)', quicRows[0][2], '3(4.37 KiB) / 4K');
eq('QUIC 第 4 列是命中率', quicRows[0][3], '99.8%');
eq('QUIC alloc / 降级 分两列', [quicRows[0][4], quicRows[0][5]], ['1,992', '2,044']);

// 窄屏不要把 table 撑到固定宽度: 列宽按内容自适应, 再窄就停在最小宽度,
// 由 .table-wrap 横向滚动 (以前有 min-width: 720px, 窗口缩到阈值时列会突然变宽)
{
  const narrow = /@media \(max-width: 620px\)[\s\S]*?table \{[^}]*min-width/.test(src);
  eq('窄屏不强制 table 最小宽度', narrow, false);
  eq('横向滚动交给 table-wrap', /\.table-wrap \{[^}]*overflow-x: auto/.test(src), true);
}


  // ---- 小档位 (1B~16B): 一键折叠/展开, 状态记在 localStorage 里 ----
  {
    const main = gid['main'];
    const rowsNow = () => main.children[1].querySelector('tbody').children
      .map(r => cellsOf(r.innerHTML)[0]);
    eq('默认折叠 (无偏好时 showTiny=false)',
       /let showTiny = false;/.test(src) &&
       /localStorage\.getItem\(TINY_KEY\) === '1'/.test(src) &&
       /localStorage\.setItem\(TINY_KEY, showTiny \? '1' : '0'\)/.test(src), true);
    eq('展开时含 16B', rowsNow(), ['4K', '16B', t('buffer.total')]);
    const tbtn = main.children[1].querySelector('.tiny-toggle');
    eq('展开态按钮显示收起文案', gid['main'].children[1].innerHTML.includes(t('buffer.tinyHide', {n: 1})), true);
    tbtn.onclick();
    eq('收起后只剩 4K + Total', rowsNow(), ['4K', t('buffer.total')]);
    eq('收起状态写入偏好', store['dae.bufferShowTiny'], '0');
    eq('收起态按钮显示展开文案', gid['main'].children[1].innerHTML.includes(t('buffer.tinyShow', {n: 1})), true);
    gid['main'].children[1].querySelector('.tiny-toggle').onclick();
    eq('再展开恢复 16B', rowsNow(), ['4K', '16B', t('buffer.total')]);
    eq('展开状态写入偏好', store['dae.bufferShowTiny'], '1');
  }

// ---- 卡片可拖动排序: 三张卡有稳定 id, 每次重画都会重新注入抓手并恢复顺序 ----
{
  eq('三张卡有稳定 id', cards.map(c => c.getAttribute('data-card-id')), ['summary', 'transit', 'quic']);
  eq('render 后初始化拖动 (挂到 #main, 记在 dae.cardOrder.buffer)',
     cardCalls.length > 0 ? cardCalls[cardCalls.length - 1] : null,
     { container: '#main', orderKey: 'dae.cardOrder.buffer', title: t('card.dragTitle') });
  // QUIC 卡也有标题行, 抓手才能落在标题行尾 (原来只有裸 <h3>)
  eq('QUIC 卡标题行是 .card-head', /^\s*<div class="card-head"><h3>/.test(cards[2].innerHTML), true);
  // 再次 render (刷新/折叠小档位) 会重新调用 init
  const n0 = cardCalls.length;
  mod.render(DATA);
  eq('重画后再初始化一次', cardCalls.length, n0 + 1);

  const html = fs.readFileSync(path.join(__dirname, '..', 'dae_buffer.html'), 'utf8');
  eq('页面引入 cards.js', html.includes('<script src="cards.js"></script>'), true);
  eq('.card-head h3 撑开让抓手靠右', /\.card-head h3\s*\{[^}]*flex:\s*1 1 auto/.test(html), true);
}

// ---- 新字段: 半档位 (6144B)、L1/L2 cache 拆分列、总预算显示 ----
{
  const DATA2 = {
    retained: { buffers: 10, bytes: 61440, userspace_bytes: 61440, quic_bytes: 0 },
    budget: { total_bytes: 16 * 1024 * 1024, reserved_bytes: 65536, actual_bytes: 61440 },
    total: { gets: 20, puts: 20, L1_hit: 15, L2_hit: 3, pool_hit: 0, alloc: 2, demoted: 0, occupancy: 10, l1_occupancy: 4, l2_occupancy: 6 },
    pools: [
      { class: '6144B', gets: 20, puts: 20, L1_hit: 15, L2_hit: 3, pool_hit: 0, alloc: 2, demoted: 0, occupancy: 10, l1_occupancy: 4, l2_occupancy: 6, l1_cap: 128, max: 32, bytes: 61440 },
    ],
    quic: [],
  };
  mod.render(DATA2);
  const c0 = gid['main'].children[0];
  const c1 = gid['main'].children[1];
  eq('汇总卡显示预算', c0.innerHTML.includes(t('buffer.budgetPart', { v: '16.0 MiB' })), true);
  const tbody = c1.querySelector('tbody');
  const row0 = cellsOf(tbody.children[0].innerHTML);
  const totRow = cellsOf(tbody.children[1].innerHTML);
  eq('半档位 6144B 精确展示 (6K)', row0[0], '6K');
  eq('6144B L1 cache (count(bytes) / cap)', row0[2], '4(24.0 KiB) / 128');
  eq('6144B L2 cache (count(bytes) / cap)', row0[3], '6(36.0 KiB) / 32');
  eq('Total 行 L1 / L2 cache 合计', [totRow[2], totRow[3]], ['4(24.0 KiB)', '6(36.0 KiB)']);
}

// 档位/上限换算: 1024 -> 1K, 1536 -> 1.5K, 512 -> 512, 2048 -> 2K
{
  const srcB = fs.readFileSync(UI + '/dae_buffer.html', 'utf8');
  const csSrc = srcB.match(/const classSize = [^\n]*/)[0];
  const chunk = srcB.match(/const compactSize = [\s\S]*?const fmtCap = [^\n]*/)[0];
  const fnB = new Function('fmtBytesHuman', 'fmt', csSrc + '\n' + chunk + '\nreturn { fmtClass, fmtCap };');
  const { fmtClass, fmtCap } = fnB((n) => win.CHART.fmtBytes(n), (n) => (n ?? 0).toLocaleString('en-US'));
  eq('fmtClass 换算 (>=1024 紧凑 K/M, 小的原样)',
     [fmtClass('1024B'), fmtClass('1536B'), fmtClass('4096B'), fmtClass('512B'), fmtClass('16B'), fmtClass('1048576B')],
     ['1K', '1.5K', '4K', '512B', '16B', '1M']);
  eq('上限 (cap) 也压缩: 2048 -> 2K, 小的原样', [fmtCap(2048), fmtCap(1024), fmtCap(1536), fmtCap(64), fmtCap(0)],
     ['2K', '1K', '1.5K', '64', '0']);
}

console.log(fail ? 'FAIL' : 'ok   全部通过');
process.exit(fail ? 1 : 0);
