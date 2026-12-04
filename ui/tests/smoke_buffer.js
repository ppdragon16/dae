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

const win = {
  document: doc,
  localStorage: { getItem: () => null, setItem() {} },
  location: { pathname: '/ui/dae_buffer.html', search: '', href: '', reload() {} },
  navigator: { languages: ['zh-CN'] }, matchMedia: () => ({ matches: false, addEventListener() {} }),
  history: { replaceState() {} }, URLSearchParams, URL, addEventListener() {},
};
win.window = win;
for (const f of ['theme.js', 'i18n.js', 'chart.js']) {
  new Function('window','document','navigator','localStorage','location','history','URL','URLSearchParams','matchMedia',
    fs.readFileSync(UI + '/' + f, 'utf8'))(
    win, doc, win.navigator, win.localStorage, win.location, win.history, URL, URLSearchParams, win.matchMedia);
}

// 响应里没有 in_use: 面板要用 gets/puts 自己算
const DATA = {
  retained: { buffers: 2535, bytes: 8524340, userspace_bytes: 8450624, quic_bytes: 73716 },
  total: { gets: 8072659, puts: 8066071, ring_hit: 7000000, pool_hit: 44000, alloc: 78772, demoted: 23339, occupancy: 2491 },
  pools: [
    { class: '4096B', gets: 23568, puts: 18606, ring_hit: 18602, pool_hit: 0, alloc: 4966, demoted: 0, occupancy: 4, max: 128, bytes: 16384 },
    { class: '16B', gets: 40174, puts: 43930, ring_hit: 0, pool_hit: 39997, alloc: 177, demoted: 0, occupancy: 0, max: 32, bytes: 0 },
  ],
  quic: [
    { name: 'quic_buffer', stats: { Gets: 1213276, Puts: 1213252, RingHit: 1211205, PoolHit: 79, Alloc: 1992, Demoted: 2044, Occupancy: 3, Max: 4096, ByteSize: 1492 } },
  ],
};

const apiJSON = async () => DATA;
const src = fs.readFileSync(UI + '/dae_buffer.html', 'utf8');
const inline = [...src.matchAll(/<script(?![^>]*\bsrc=)[^>]*>([\s\S]*?)<\/script>/g)].map(m => m[1])[0];
const fn = new Function('document','window','t','I18N','CHART','apiJSON','setTimeout','clearTimeout',
  'setInterval','clearInterval','console','localStorage', inline + 'return { render };');
const mod = fn(doc, win, (k, v) => win.I18N.t(k, v), win.I18N, win.CHART, apiJSON,
  setTimeout, clearTimeout, () => 0, () => {}, console, localStorage);

let fail = 0;
const eq = (label, got, want) => {
  const ok = JSON.stringify(got) === JSON.stringify(want);
  if (!ok) fail++;
  console.log(`${ok ? 'ok  ' : 'FAIL'} ${label}: ${JSON.stringify(got)}${ok ? '' : ' want ' + JSON.stringify(want)}`);
};
const t = (k, v) => win.I18N.t(k, v);

mod.render(DATA);
const cards = gid['main'].children;
eq('卡片: 汇总 / 总计 / 中转 / QUIC + 刷新按钮', cards.length, 5);
eq('最后是刷新按钮', cards[4].tagName, 'button');

// 页面用 innerHTML 拼静态表格, 桩不解析 HTML: 断言落在 innerHTML 字符串上
const cellsOf = html => (html.match(/<td[^>]*>([\s\S]*?)<\/td>/g) || [])
  .map(x => x.replace(/<[^>]+>/g, '').trim());

// ---- 汇总卡: Retained 与 In use 并排 ----
const summaryHtml = cards[0].innerHTML;
eq('汇总卡标题', summaryHtml.includes(t('buffer.summary')), true);
eq('两个分栏标题', [summaryHtml.includes(t('buffer.retained')), summaryHtml.includes(t('buffer.inUse'))], [true, true]);
eq('Retained 数值', /2,535/.test(summaryHtml) && /8\.13 MiB/.test(summaryHtml), true);
// 计数 + buffers + 圆点绑在一组里, 折行只会落在字节数之前
eq('计数与圆点成组', (summaryHtml.match(/class="summary-count"/g) || []).length, 2);
// 4962*4096 + 24*1492 = 20,360,960 B ≈ 19.4 MiB (面板自己算的)
eq('In use 数值', /4,986/.test(summaryHtml) && /19\.4 MiB/.test(summaryHtml), true);
{
  // 拆分行现在是两个 nowrap span, 中间是分隔符: 两栏各有一份
  const parts = (summaryHtml.match(/中转池|QUIC 池/g) || []);
  eq('两栏都有中转/QUIC 拆分', parts.length, 4);
}

// ---- 中转表: 在用 / 缓存 两列 ----
const poolHtml = cards[2].innerHTML;
const headStart = poolHtml.indexOf(t('buffer.col.inUse'));
eq('表头含在用与缓存', headStart > 0 && poolHtml.indexOf(t('buffer.col.occupancy')) > headStart, true);
const poolRows = cards[2].querySelector('tbody').children.map(r => cellsOf(r.innerHTML));
eq('表头 11 列 -> 行 12 列 (多出在用)', [poolRows[0].length, poolRows[1].length], [12, 12]);
// 列序: 档位 gets puts ring pool 命中 alloc 在用 缓存 驻留 上限 降级
eq('4 KiB 在用/缓存', [poolRows[0][7], poolRows[0][8]], ['4,962', '4']);
eq('puts>gets 的在用显示 0', poolRows[1][7], '0');
eq('16 B 缓存', poolRows[1][8], '0');

// ---- QUIC 表: 在用 + 块大小 ----
const quicHtml = cards[3].innerHTML;
eq('QUIC 表头含块大小', quicHtml.includes(t('buffer.col.blockSize')), true);
const quicRows = cards[3].querySelector('tbody').children.map(r => cellsOf(r.innerHTML));
// 列序: 名称 gets puts ring pool alloc 在用 缓存 上限 降级 块大小
eq('QUIC 在用', quicRows[0][6], '24');
eq('QUIC 缓存', quicRows[0][7], '3');
eq('QUIC 块大小 (不再是总字节)', quicRows[0][10], '1,492');

console.log(fail ? 'FAIL' : 'ok   全部通过');
process.exit(fail ? 1 : 0);
