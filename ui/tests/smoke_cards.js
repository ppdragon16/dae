// cards.js: 卡片拖动排序 —— 抓手注入 / 交换位置 (跨容器) / 顺序记住与恢复
const path = require('path');
const fs = require('fs');
const UI = path.join(__dirname, '..');

let fail = 0;
function eq(name, got, want) {
  const ok = JSON.stringify(got) === JSON.stringify(want);
  if (!ok) fail++;
  console.log((ok ? 'ok   ' : 'FAIL ') + name + (ok ? '' : ': ' + JSON.stringify(got) + ' want ' + JSON.stringify(want)));
}

// ---- 一个够用的最小 DOM: 只实现 cards.js 用到的部分, 但子节点顺序是真的 ----
function makeNode(tag) {
  const cls = new Set();
  const n = {
    tagName: tag, parentNode: null, children: [], attrs: {}, style: {}, textContent: '', title: '',
    setAttribute(k, v) { this.attrs[k] = v; },
    getAttribute(k) { return k in this.attrs ? this.attrs[k] : null; },
    appendChild(c) { return this.insertBefore(c, null); },
    insertBefore(c, ref) {
      if (c.parentNode) c.parentNode.removeChild(c);
      const i = ref ? this.children.indexOf(ref) : -1;
      if (ref && i < 0) throw new Error('ref node is not a child');
      if (i < 0) this.children.push(c); else this.children.splice(i, 0, c);
      c.parentNode = this;
      return c;
    },
    removeChild(c) {
      const i = this.children.indexOf(c);
      if (i >= 0) this.children.splice(i, 1);
      c.parentNode = null;
      return c;
    },
    querySelector(sel) { return queryAll(this, sel)[0] || null; },
    querySelectorAll(sel) { return queryAll(this, sel); },
    closest(sel) {
      for (let p = this; p; p = p.parentNode) if (match(p, sel)) return p;
      return null;
    },
    get nextSibling() {
      if (!this.parentNode) return null;
      const i = this.parentNode.children.indexOf(this);
      return i < 0 ? null : (this.parentNode.children[i + 1] || null);
    },
    getBoundingClientRect() {
      const r = this._rect || { left: 0, top: 0, width: 0, height: 0 };
      let dx = 0, dy = 0;
      const m = /translate\(([-\d.]+)px,\s*([-\d.]+)px\)/.exec(this.style.transform || '');
      if (m) { dx = parseFloat(m[1]); dy = parseFloat(m[2]); }
      return {
        left: r.left + dx, top: r.top + dy, width: r.width, height: r.height,
        right: r.left + r.width + dx, bottom: r.top + r.height + dy,
      };
    },
    addEventListener(ev, fn) { (this._ev = this._ev || {})[ev] = (this._ev[ev] || []).concat(fn); },
    removeEventListener(ev, fn) { this._ev = this._ev || {}; this._ev[ev] = (this._ev[ev] || []).filter(f => f !== fn); },
    fire(ev, payload) { for (const fn of ((this._ev || {})[ev] || []).slice()) fn(Object.assign({ preventDefault() {}, stopPropagation() {} }, payload)); },
    setPointerCapture() {}, releasePointerCapture() {},
    classList: {
      _s: cls,
      add(c) { cls.add(c); }, remove(c) { cls.delete(c); },
      toggle(c, on) { on ? cls.add(c) : cls.delete(c); }, contains(c) { return cls.has(c); },
    },
  };
  // className 与 classList 同步 (真实 DOM 里是同一份)
  Object.defineProperty(n, 'className', {
    get() { return [...cls].join(' '); },
    set(v) { cls.clear(); String(v).split(/\s+/).filter(Boolean).forEach(c => cls.add(c)); },
  });
  return n;
}

function match(el, sel) {
  if (!el || !el.tagName) return false;
  if (sel.includes(',')) return sel.split(',').some(x => match(el, x.trim()));
  if (sel === '[data-card-id]') return 'data-card-id' in el.attrs;
  if (sel === '[data-card-grip]') return 'data-card-grip' in el.attrs;
  if (sel === '[data-card-resize]') return 'data-card-resize' in el.attrs;
  if (sel[0] === '.') return String(el.className).split(/\s+/).includes(sel.slice(1));
  if (sel[0] === '#') return el.attrs.id === sel.slice(1);
  return el.tagName === sel;
}
function queryAll(root, sel) {
  const out = [];
  (function walk(n) { for (const c of n.children) { if (match(c, sel)) out.push(c); walk(c); } })(root);
  return out;
}
function makeComment() { const n = makeNode('#comment'); n.isComment = true; return n; }

const main = makeNode('div');
const mkCard = (id, parent) => {
  const card = makeNode('div');
  card.className = 'card';
  card.setAttribute('data-card-id', id);
  const hd = makeNode('div');
  hd.className = 'hd';
  const left = makeNode('span');
  left.className = 'hd-left';
  hd.appendChild(left);
  card.appendChild(hd);
  parent.appendChild(card);
  return card;
};
const mkSplit = (parent) => { const d = makeNode('div'); d.className = 'split'; parent.appendChild(d); return d; };
const splitA = mkSplit(main), splitB = mkSplit(main);
const liveCard = makeNode('div');
liveCard.className = 'live-card';
liveCard.setAttribute('data-card-id', 'live');
liveCard.appendChild((() => { const r = makeNode('div'); r.className = 'live-row'; return r; })());
main.appendChild(liveCard);
const rate = mkCard('rate', splitA), hit = mkCard('hit', splitA);
const qtype = mkCard('qtype', splitB), rejects = mkCard('rejects', splitB);
const latency = mkCard('latency', main), top = mkCard('top', main), stat = mkCard('static', main);
const cardById = { live: liveCard, rate, hit, qtype, rejects, latency, top, static: stat };

const store = {};
const localStorage = {
  getItem: k => (k in store ? store[k] : null),
  setItem: (k, v) => { store[k] = String(v); },
  removeItem: k => { delete store[k]; },
};
let hitCard = null;
const document = {
  head: makeNode('head'), body: makeNode('body'),
  querySelector(sel) { return sel === '#main' ? main : null; },
  createElement: makeNode, createComment: makeComment,
  elementFromPoint: () => hitCard,
  getElementById: (id) => (id === 'cards-style' ? styleNode : null),
};
let styleNode = null;
const win = {
  document, localStorage, innerHeight: 900, scrollBy() {},
  addEventListener(ev, fn) { (this._ev = this._ev || {})[ev] = (this._ev[ev] || []).concat(fn); },
  removeEventListener(ev, fn) { this._ev = this._ev || {}; this._ev[ev] = (this._ev[ev] || []).filter(f => f !== fn); },
  fire(ev, payload) { for (const fn of ((this._ev || {})[ev] || []).slice()) fn(Object.assign({ preventDefault() {}, stopPropagation() {} }, payload)); },
  dispatchEvent(ev) { (this._sent = this._sent || []).push(ev && ev.type); },
};
win.window = win;

const src = fs.readFileSync(UI + '/cards.js', 'utf8');
new Function('window', 'document', 'localStorage', src)(win, document, localStorage);
const CARDS = win.CARDS;

const ids = () => queryAll(main, '[data-card-id]').map(c => c.getAttribute('data-card-id'));

// ---- init: 加抓手, 放在 .hd 行尾 (无 .hd 放 .live-row) ----
const api = CARDS.init({ container: '#main', orderKey: 'dae.cardOrder.test', title: '拖动' });
eq('抓手插到每张卡的 .hd 行尾', [rate.querySelector('[data-card-grip]') !== null, hit.querySelector('[data-card-grip]') !== null], [true, true]);
eq('抓手是 .hd 的最后一个子节点', rate.querySelector('.hd').children[rate.querySelector('.hd').children.length - 1].getAttribute('data-card-grip'), '');
eq('实时卡 (无 .hd) 的抓手进 .live-row', liveCard.querySelector('.live-row').querySelector('[data-card-grip]') !== null, true);
eq('实时卡的抓手靠右 (margin-left:auto)', /\.live-row > \.card-grip[^{]*\{[^}]*margin-left:\s*auto/.test(src), true);
eq('指标条的抓手靠右 (margin-left:auto)', /\.metric-row > \.card-grip[^{]*\{[^}]*margin-left:\s*auto/.test(src), true);
eq('抓手文案是 ⠿ (U+283F, 不是 emoji)', rate.querySelector('[data-card-grip]').textContent, '\u283f');
eq('抓手带 tooltip', rate.querySelector('[data-card-grip]').title, '拖动');
eq('每张卡一个抓手', queryAll(main, '[data-card-grip]').length, 8);
eq('顺序还没动', ids(), ['rate', 'hit', 'qtype', 'rejects', 'live', 'latency', 'top', 'static']);

// 重复 init 不重复插抓手
CARDS.init({ container: '#main', orderKey: 'dae.cardOrder.test', title: '拖动' });
eq('重复 init 不重复插', queryAll(main, '[data-card-grip]').length, 8);

// ---- 交换: 同一容器内 / 跨容器 (网格分组 ↔ 主列) ----
eq('同容器交换返回值', api.swap(rate, hit), true);
eq('同容器交换', splitA.children.map(c => c.getAttribute('data-card-id')), ['hit', 'rate']);
eq('同容器交换后的整体顺序', ids(), ['hit', 'rate', 'qtype', 'rejects', 'live', 'latency', 'top', 'static']);
api.swap(rate, hit);
eq('同容器换回', splitA.children.map(c => c.getAttribute('data-card-id')), ['rate', 'hit']);

eq('跨容器交换返回值', api.swap(rate, latency), true);
eq('跨容器: rate 进主列、latency 进 split', [splitA.children.map(c => c.getAttribute('data-card-id')), main.children.map(c => c.getAttribute('data-card-id'))],
  [['latency', 'hit'], [null, null, 'live', 'rate', 'top', 'static']]);
eq('跨容器交换后的整体顺序', ids(), ['latency', 'hit', 'qtype', 'rejects', 'live', 'rate', 'top', 'static']);
api.swap(rate, latency);
eq('跨容器换回', ids(), ['rate', 'hit', 'qtype', 'rejects', 'live', 'latency', 'top', 'static']);

// ---- 保存 / 恢复 ----
api.swap(rate, top);
eq('换个顺序', ids(), ['top', 'hit', 'qtype', 'rejects', 'live', 'latency', 'rate', 'static']);
api.swap(hit, qtype);
eq('再换一个', ids(), ['top', 'qtype', 'hit', 'rejects', 'live', 'latency', 'rate', 'static']);
const saved = ids();
api.save();
eq('save() 写 localStorage (按行)', JSON.parse(store['dae.cardOrder.test']), api.rows());

// 打乱 DOM, 再 restore 应该回到保存的顺序 (标记按原槽位放, 跨 split 也回得去)
api.swap(hit, latency);
api.swap(top, liveCard);
eq('打乱', ids()[0], 'live');
eq('restore 返回值', api.restore(), true);
eq('restore 恢复保存的顺序', ids(), saved);
eq('restore 后各容器的槽位数不变', [splitA.children.length, splitB.children.length, main.children.length], [2, 2, 6]);
eq('恢复后 top 回到 splitA', splitA.children[0].getAttribute('data-card-id'), 'top');

// 坏/不匹配的偏好: 忽略, 顺序不变
store['dae.cardOrder.test'] = JSON.stringify(['rate', 'nope']);
const before = ids();
eq('未知 id 的偏好被忽略', api.restore(), false);
eq('忽略后顺序不变', ids(), before);
store['dae.cardOrder.test'] = '{oops';
eq('坏 JSON 被忽略', api.restore(), false);
eq('坏 JSON 后顺序不变', ids(), before);
delete store['dae.cardOrder.test'];

// ---- 拖动: 卡片跟着指针走, 原位虚线占位, 目标虚线高亮, 松手交换 ----
{
  // 回到初始顺序 (保存的顺序恢复)
  store['dae.cardOrder.test'] = JSON.stringify(['rate', 'hit', 'qtype', 'rejects', 'live', 'latency', 'top', 'static']);
  api.restore();
  eq('拖动前复位到初始顺序', ids(), ['rate', 'hit', 'qtype', 'rejects', 'live', 'latency', 'top', 'static']);

  // 视口坐标: rate 在左上, hit 在右边同一行, 其余卡片离得远
  rate._rect = { left: 0, top: 100, width: 300, height: 120 };
  hit._rect = { left: 320, top: 100, width: 300, height: 120 };
  for (const c of [qtype, rejects, latency, top, liveCard, stat]) {
    c._rect = { left: 0, top: 600, width: 300, height: 120 };
  }

  const grip = rate.querySelector('[data-card-grip]');
  const pd = (g, id, x, y) => g.fire('pointerdown', { pointerId: id, button: 0, clientX: x, clientY: y });
  const pm = (id, x, y) => win.fire('pointermove', { pointerId: id, clientX: x, clientY: y });
  const pu = (id) => win.fire('pointerup', { pointerId: id, type: 'pointerup' });

  const orderBefore = ids();
  eq('没拖时 dragging()=false', CARDS.dragging(), false);
  pd(grip, 1, 10, 110);
  eq('拖动中 dragging()=true', CARDS.dragging(), true);
  // 原位留虚线占位框 (同样大小)
  const ph = splitA.children.find(c => c.classList.contains('card-placeholder'));
  eq('拖动开始: 原位留下占位框', !!ph, true);
  eq('占位框尺寸跟卡片一样', [ph.style.width, ph.style.height], ['300px', '120px']);
  eq('占位框在原卡片前', splitA.children.indexOf(ph) < splitA.children.indexOf(rate), true);
  eq('被抓卡片跟随 (fixed + 原位置)', [rate.style.position, rate.style.left, rate.style.top, rate.style.width], ['fixed', '0px', '100px', '300px']);
  eq('被抓卡片带 class', [rate.classList.contains('card-dragging'), document.body.classList.contains('card-dragging')], [true, true]);
  eq('还没挪: 没有目标', hit.classList.contains('card-drop-target'), false);

  // 挪 100px: 还没到 hit 的允许交换范围
  pm(1, 110, 110);
  eq('卡片位置跟着指针 (transform)', rate.style.transform, 'translate(100px,0px)');
  eq('只挪一点: 没高亮目标', hit.classList.contains('card-drop-target'), false);

  // 挪 320px: 完全盖到 hit 上 -> 目标虚线高亮
  pm(1, 330, 110);
  eq('盖住目标 -> 目标虚线高亮', hit.classList.contains('card-drop-target'), true);
  eq('每次只有一个目标', queryAll(main, '.card-drop-target').length, 1);
  eq('松手前不交换', ids(), orderBefore);

  // 松手: 交换位置并清掉虚线
  pu(1);
  eq('松手后交换 (rate <-> hit)', [splitA.children[0].getAttribute('data-card-id'), splitA.children[1].getAttribute('data-card-id')], ['hit', 'rate']);
  eq('松手后清占位框', queryAll(main, '.card-placeholder').length, 0);
  eq('松手后清目标高亮', hit.classList.contains('card-drop-target'), false);
  eq('松手后卡片恢复内联样式', [rate.style.position, rate.style.left, rate.style.transform, rate.classList.contains('card-dragging')], ['', '', '', false]);
  eq('松手后写顺序 (按行)', JSON.parse(store['dae.cardOrder.test']), api.rows());
  eq('松手后 window 监听已清掉', [((win._ev || {}).pointermove || []).length, ((win._ev || {}).pointerup || []).length], [0, 0]);
  eq('松手后 dragging()=false', CARDS.dragging(), false);

  // 交换后 rect 也换边
  rate._rect = { left: 320, top: 100, width: 300, height: 120 };
  hit._rect = { left: 0, top: 100, width: 300, height: 120 };

  // 抓手还能用 (DOM 移动后捕获丢失导致状态卡住的问题): hit 仍在左边, 抓手照常开始拖动
  const gHit = hit.querySelector('[data-card-grip]');
  pd(gHit, 2, 10, 110);
  eq('换位后抓手仍可用 (新拖动开始了)', document.body.classList.contains('card-dragging'), true);
  pm(2, 330, 110);
  eq('第二张卡也能盖住目标并高亮', rate.classList.contains('card-drop-target'), true);
  pm(2, 10, 110);
  eq('移开就取消高亮', rate.classList.contains('card-drop-target'), false);
  const savedBefore = store['dae.cardOrder.test'];
  pu(2);
  eq('没有目标的松手: 不交换', ids().slice(0, 2), ['hit', 'rate']);
  eq('没有目标的松手: 不写偏好', store['dae.cardOrder.test'], savedBefore);
  eq('没有目标的松手: 清掉占位框', queryAll(main, '.card-placeholder').length, 0);

  // pointercancel / blur: 放回原位, 不交换
  for (const evName of ['pointercancel', 'blur']) {
    pd(hit.querySelector('[data-card-grip]'), 3, 10, 110);
    pm(3, 330, 110);
    eq(evName + ': 高亮目标', rate.classList.contains('card-drop-target'), true);
    win.fire(evName, { pointerId: 3, type: evName });
    eq(evName + ': 不交换', ids().slice(0, 2), ['hit', 'rate']);
    eq(evName + ': 清掉高亮与占位框', [rate.classList.contains('card-drop-target'), queryAll(main, '.card-placeholder').length], [false, 0]);
  }
}

// 尺寸不同也能交换: 矮卡 (live) 盖住高卡的一部分 (重叠 >= 较小卡片的 40%)
{
  store['dae.cardOrder.test'] = JSON.stringify(['hit', 'rate', 'qtype', 'rejects', 'live', 'latency', 'top', 'static']);
  api.restore();
  liveCard._rect = { left: 0, top: 200, width: 820, height: 60 };
  latency._rect = { left: 0, top: 200, width: 820, height: 300 };
  latency.classList.remove('card-drop-target');
  const g = liveCard.querySelector('[data-card-grip]');
  const before = ids();
  const iLive = before.indexOf('live'), iLat = before.indexOf('latency');
  g.fire('pointerdown', { pointerId: 4, button: 0, clientX: 10, clientY: 210 });
  // 往下挪 100px: 中心离开原位, 矮卡整个压在 300px 高的 latency 上 (重叠 = 矮卡面积)
  win.fire('pointermove', { pointerId: 4, clientX: 10, clientY: 310 });
  eq('矮卡压住高卡 40% 以上 -> 高亮', latency.classList.contains('card-drop-target'), true);
  eq('松手前未交换', ids(), before);
  win.fire('pointerup', { pointerId: 4, type: 'pointerup' });
  const after = ids();
  eq('不同尺寸也能交换', [after[iLive], after[iLat]], ['latency', 'live']);
  eq('交换后仍在原容器 (live 是 #main 直接子元素)', [main.children.indexOf(liveCard) >= 0, main.children.indexOf(latency) >= 0], [true, true]);
  eq('不同尺寸交换后写顺序 (按行)', JSON.parse(store['dae.cardOrder.test']), api.rows());
}

// 自动滚动: 贴近视口上下边缘时按距离给滚动速度
{
  eq('中间不滚', CARDS.edgeScrollDelta(400, 900), 0);
  eq('贴顶往上滚', CARDS.edgeScrollDelta(0, 900) < 0, true);
  eq('贴底往下滚', CARDS.edgeScrollDelta(899, 900) > 0, true);
  eq('越靠边越快', Math.abs(CARDS.edgeScrollDelta(2, 900)) >= Math.abs(CARDS.edgeScrollDelta(50, 900)), true);
  eq('边缘外 (指针出窗) 仍夹住速度', CARDS.edgeScrollDelta(-20, 900), CARDS.edgeScrollDelta(0, 900));
}

// 空白也算目标: 拖到最后一张下方 -> 换到最后; 拖到第一张上方 -> 换到最前; 点一下/没挪够不算拖
{
  const reset = () => {
    store['dae.cardOrder.test'] = JSON.stringify(['rate', 'hit', 'qtype', 'rejects', 'live', 'latency', 'top', 'static']);
    api.restore();
    rate._rect = { left: 0, top: 0, width: 390, height: 180 };
    hit._rect = { left: 410, top: 0, width: 390, height: 180 };
    qtype._rect = { left: 0, top: 200, width: 390, height: 180 };
    rejects._rect = { left: 410, top: 200, width: 390, height: 180 };
    liveCard._rect = { left: 0, top: 400, width: 800, height: 60 };
    latency._rect = { left: 0, top: 480, width: 800, height: 200 };
    top._rect = { left: 0, top: 700, width: 800, height: 48 };
    stat._rect = { left: 0, top: 760, width: 800, height: 48 };
    for (const c of [rate, hit, qtype, rejects, liveCard, latency, top, stat]) c.classList.remove('card-drop-target');
  };
  reset();
  eq('复位后顺序', ids(), ['rate', 'hit', 'qtype', 'rejects', 'live', 'latency', 'top', 'static']);

  // 点一下 (没挪): 没有目标, 不换位
  rate.querySelector('[data-card-grip]').fire('pointerdown', { pointerId: 5, button: 0, clientX: 10, clientY: 10 });
  eq('点一下 (没动): 无高亮目标', queryAll(main, '.card-drop-target').length, 0);
  win.fire('pointerup', { pointerId: 5, type: 'pointerup' });
  eq('点一下: 不换位', ids(), ['rate', 'hit', 'qtype', 'rejects', 'live', 'latency', 'top', 'static']);

  // 挪不到 12px: 也不算拖
  rate.querySelector('[data-card-grip]').fire('pointerdown', { pointerId: 6, button: 0, clientX: 10, clientY: 10 });
  win.fire('pointermove', { pointerId: 6, clientX: 14, clientY: 13 });   // 4²+3²=25 < 144
  eq('挪不到 12px: 无高亮目标', queryAll(main, '.card-drop-target').length, 0);
  win.fire('pointerup', { pointerId: 6, type: 'pointerup' });
  eq('挪不到 12px: 不换位', ids(), ['rate', 'hit', 'qtype', 'rejects', 'live', 'latency', 'top', 'static']);

  // 拖到最后一张下方 (空白): 出现绿色虚线空框 (同高) 插在最后一行后, 松手是"插入到末尾"
  latency.querySelector('[data-card-grip]').fire('pointerdown', { pointerId: 7, button: 0, clientX: 10, clientY: 490 });
  win.fire('pointermove', { pointerId: 7, clientX: 10, clientY: 1300 });  // 卡片落到所有卡片下方
  const slot = queryAll(main, '.card-insert-slot')[0];
  eq('底部空白: 显示插入虚线空框', [!!slot, queryAll(main, '.card-drop-target').length], [true, 0]);
  eq('插入空框高度跟被拖卡片一样', slot.style.height, '200px');
  eq('插入空框在最后一行之后', main.children.indexOf(slot) === main.children.indexOf(stat) + 1, true);
  win.fire('pointerup', { pointerId: 7, type: 'pointerup' });
  eq('插入空框在松手后消失', queryAll(main, '.card-insert-slot').length, 0);
  eq('拖到末尾: latency 插到最后 (其余顺序不变)', ids(), ['rate', 'hit', 'qtype', 'rejects', 'live', 'top', 'static', 'latency']);
  eq('拖到末尾后写顺序 (按行)', JSON.parse(store['dae.cardOrder.test']), api.rows());

  // 拖到第一张上方 (空白): 虚线空框插到第一行前 + 松手插到最前 (其余顺序不变)
  reset();
  top.querySelector('[data-card-grip]').fire('pointerdown', { pointerId: 8, button: 0, clientX: 10, clientY: 710 });
  win.fire('pointermove', { pointerId: 8, clientX: 10, clientY: -290 });  // 卡片拖到所有卡片上方
  eq('顶部空白: 显示插入空框, 不高亮卡片',
     [queryAll(main, '.card-insert-slot').length, queryAll(main, '.card-drop-target').length], [1, 0]);
  eq('插入空框在第一行之前', main.children.indexOf(queryAll(main, '.card-insert-slot')[0]) === main.children.indexOf(splitA) - 1, true);
  eq('顶部插入空框高度', queryAll(main, '.card-insert-slot')[0].style.height, '48px');
  win.fire('pointerup', { pointerId: 8, type: 'pointerup' });
  eq('拖到开头: top 插到最前 (其余顺序不变)', ids(), ['top', 'rate', 'hit', 'qtype', 'rejects', 'live', 'latency', 'static']);

  // 卡片重叠仍然是"交换" (不是插入)
  reset();
  rate.querySelector('[data-card-grip]').fire('pointerdown', { pointerId: 10, button: 0, clientX: 10, clientY: 10 });
  win.fire('pointermove', { pointerId: 10, clientX: 420, clientY: 10 });   // 完全盖住 hit
  eq('盖住卡片: 高亮目标 + 无插入空框', [hit.classList.contains('card-drop-target'), queryAll(main, '.card-insert-slot').length], [true, 0]);
  win.fire('pointerup', { pointerId: 10, type: 'pointerup' });
  eq('盖住卡片松手: 交换', ids().slice(0, 2), ['hit', 'rate']);

  // 回到自己的槽位 (中心落在原位里): 没有目标, 松手放回
  reset();
  const gHit = hit.querySelector('[data-card-grip]');
  gHit.fire('pointerdown', { pointerId: 9, button: 0, clientX: 420, clientY: 10 });
  win.fire('pointermove', { pointerId: 9, clientX: 470, clientY: 40 });   // 还在原位里 (虽已算拖)
  eq('回到原位无目标', queryAll(main, '.card-drop-target').length, 0);
  win.fire('pointerup', { pointerId: 9, type: 'pointerup' });
  eq('原位松手不换位', ids(), ['rate', 'hit', 'qtype', 'rejects', 'live', 'latency', 'top', 'static']);

  // 源码: 空白是插入点 (不再找最近卡片), 且要求真的移动过
  const cardsSrc = fs.readFileSync(UI + '/cards.js', 'utf8');
  eq('空白时计算插入点 (中心点不在任何卡上)', /zoneAt\(rect, drag\.cards, drag\.card\)/.test(cardsSrc) &&
     /ins = insertionPoint\(drag\.container, drag\.cards, drag\.card, rect\)/.test(cardsSrc), true);
  eq('中段才交换, 上/下段插入', /z\.zone === 'mid'/.test(cardsSrc) && /z\.zone === 'top' \? \{ before: row, after: null \}/.test(cardsSrc) &&
     /\{ before: null, after: row \}/.test(cardsSrc), true);
  eq('不再按面积重叠判交换', /SWAP_OVERLAP/.test(cardsSrc), false);
  eq('插入点按"行"算', /function rowOf\(card, container\)/.test(cardsSrc) && /function insertionPoint\(/.test(cardsSrc), true);
  eq('松手插入 (不交换)', /else if \(commit && d\.ins\)/.test(cardsSrc) && /ins\.before\.parentNode\.insertBefore\(d\.card, ins\.before\)/.test(cardsSrc), true);
  eq('插入提示是流里的虚线空框', /function paintInsertSlot\(/.test(cardsSrc) && /\.card-insert-slot/.test(cardsSrc), true);
  eq('移动阈值 12px', /dx \* dx \+ dy \* dy >= 144/.test(cardsSrc), true);
  eq('原位内不算目标', /function inHome\(home, rect\)/.test(cardsSrc), true);
}

// split 里的第二张卡 (hit) 拖到末尾空白 -> 插入到末尾 (列内卡片一样能插入)
{
  store['dae.cardOrder.test'] = JSON.stringify(['rate', 'hit', 'qtype', 'rejects', 'live', 'latency', 'top', 'static']);
  api.restore();
  rate._rect = { left: 0, top: 0, width: 390, height: 180 };
  hit._rect = { left: 410, top: 0, width: 390, height: 180 };
  qtype._rect = { left: 0, top: 200, width: 390, height: 180 };
  rejects._rect = { left: 410, top: 200, width: 390, height: 180 };
  liveCard._rect = { left: 0, top: 400, width: 800, height: 60 };
  latency._rect = { left: 0, top: 480, width: 800, height: 200 };
  top._rect = { left: 0, top: 700, width: 800, height: 48 };
  stat._rect = { left: 0, top: 760, width: 800, height: 48 };
  hit.querySelector('[data-card-grip]').fire('pointerdown', { pointerId: 11, button: 0, clientX: 420, clientY: 10 });
  win.fire('pointermove', { pointerId: 11, clientX: 420, clientY: 2000 });
  eq('hit 拖到最后空白: 有插入空框', queryAll(main, '.card-insert-slot').length, 1);
  win.fire('pointerup', { pointerId: 11, type: 'pointerup' });
  eq('hit 插到最后', ids(), ['rate', 'qtype', 'rejects', 'live', 'latency', 'top', 'static', 'hit']);
}

// 分组空位: 拖到 .split 的空格子里插回分组 -> 还是半宽的窄卡 (形状可还原)
{
  const reset2 = () => {
    store['dae.cardOrder.test'] = JSON.stringify(['rate', 'hit', 'qtype', 'rejects', 'live', 'latency', 'top', 'static']);
    api.restore();
    splitA._rect = { left: 0, top: 0, width: 800, height: 180 };
    splitB._rect = { left: 0, top: 200, width: 800, height: 180 };
    rate._rect = { left: 0, top: 0, width: 390, height: 180 };
    hit._rect = { left: 410, top: 0, width: 390, height: 180 };
    qtype._rect = { left: 0, top: 200, width: 390, height: 180 };
    rejects._rect = { left: 410, top: 200, width: 390, height: 180 };
    liveCard._rect = { left: 0, top: 400, width: 800, height: 60 };
    latency._rect = { left: 0, top: 480, width: 800, height: 200 };
    top._rect = { left: 0, top: 700, width: 800, height: 48 };
    stat._rect = { left: 0, top: 760, width: 800, height: 48 };
  };
  // 前面的用例把卡片在各容器间搬过了: 这里手动摆回初始结构
  splitA.appendChild(rate); splitA.appendChild(hit);
  splitB.appendChild(qtype); splitB.appendChild(rejects);
  for (const c of [splitA, splitB, liveCard, latency, top, stat]) main.appendChild(c);
  eq('结构复位后的行', api.rows(), [['rate', 'hit'], ['qtype', 'rejects'], ['live'], ['latency'], ['top'], ['static']]);
  reset2();

  // 把 hit 拖到末尾空白 -> 插成整行, splitA 只剩 rate
  hit.querySelector('[data-card-grip]').fire('pointerdown', { pointerId: 20, button: 0, clientX: 420, clientY: 10 });
  win.fire('pointermove', { pointerId: 20, clientX: 420, clientY: 2000 });
  win.fire('pointerup', { pointerId: 20, type: 'pointerup' });
  eq('hit 移到末尾', ids(), ['rate', 'qtype', 'rejects', 'live', 'latency', 'top', 'static', 'hit']);
  eq('splitA 只剩 rate', splitA.children.map(c => c.getAttribute('data-card-id')), ['rate']);

  // 再把 hit 拖回 splitA 的空格子 (指针在 splitA 右半, 不在 rate 上)
  hit.querySelector('[data-card-grip]').fire('pointerdown', { pointerId: 21, button: 0, clientX: 800, clientY: 10 });
  win.fire('pointermove', { pointerId: 21, clientX: 600, clientY: 90 });
  const spSlot = splitA.children.find(c => c.classList.contains('card-insert-slot'));
  eq('分组空位: 虚线框插进分组里', [!!spSlot, spSlot && spSlot.style.height], [true, '180px']);
  eq('分组空位: 不高亮卡片目标', queryAll(main, '.card-drop-target').length, 0);
  win.fire('pointerup', { pointerId: 21, type: 'pointerup' });
  eq('hit 插回 splitA', splitA.children.map(c => c.getAttribute('data-card-id')), ['rate', 'hit']);
  eq('形状还原 (回到原来的半宽顺序)', ids(), ['rate', 'hit', 'qtype', 'rejects', 'live', 'latency', 'top', 'static']);
  eq('分组里不再留空框', queryAll(main, '.card-insert-slot').length, 0);

  // 两张卡都搬走: 空的 .split 直接删掉 (不留虚线占位行)
  hit.querySelector('[data-card-grip]').fire('pointerdown', { pointerId: 22, button: 0, clientX: 420, clientY: 10 });
  win.fire('pointermove', { pointerId: 22, clientX: 420, clientY: 2000 });
  win.fire('pointerup', { pointerId: 22, type: 'pointerup' });
  rate.querySelector('[data-card-grip]').fire('pointerdown', { pointerId: 23, button: 0, clientX: 10, clientY: 10 });
  win.fire('pointermove', { pointerId: 23, clientX: 10, clientY: 2000 });
  win.fire('pointerup', { pointerId: 23, type: 'pointerup' });
  eq('splitA 空了', splitA.children.map(c => c.getAttribute('data-card-id')), []);
  eq('空分组直接移除 (不留虚线占位行)', [main.children.indexOf(splitA), splitA.parentNode],
     [-1, null]);
  eq('没有空的 .split 残留', queryAll(main, '.split').filter(sp => sp.querySelectorAll('[data-card-id]').length === 0).length, 0);

  // 源码: 分组用 auto-fill (只剩一张卡时保持半宽), 空分组删掉而不是留占位
  const dnsSrc = fs.readFileSync(UI + '/dae_dns.html', 'utf8');
  eq('DNS 分组用 auto-fill 保持半宽', /\.split\s*\{[^}]*repeat\(auto-fill,\s*minmax\(300px, 1fr\)\)/.test(dnsSrc), true);
  const c2 = fs.readFileSync(UI + '/cards.js', 'utf8');
  eq('空分组直接删掉 (没有 .split-empty 占位)', !/split-empty/.test(c2) && /function pruneEmptySplits\(/.test(c2) &&
     /function emptySplitAt\(/.test(c2) && /ins\.split\.appendChild\(d\.card\)/.test(c2), true);
}

// 保存/恢复布局结构: 并排的分组和整行的卡刷新后保持不变 (不只是卡片顺序)
{
  // 摆一个混合布局: 第一行只有 rate (半宽单卡, 右边留空), 第二行 qtype+rejects 并排, 后面是整行的卡
  for (const c of [rate, hit, qtype, rejects]) main.appendChild(c);
  splitA.appendChild(rate);
  splitB.appendChild(qtype); splitB.appendChild(rejects);
  for (const c of [splitA, splitB, liveCard, latency, top, stat, hit]) main.appendChild(c);
  eq('混合布局的行 (半宽单卡记 [id, null])', api.rows(), [['rate', null], ['qtype', 'rejects'], ['live'], ['latency'], ['top'], ['static'], ['hit']]);

  api.save();
  eq('save 写行结构', JSON.parse(store['dae.cardOrder.test']), [['rate', null], ['qtype', 'rejects'], ['live'], ['latency'], ['top'], ['static'], ['hit']]);

  // 直接改 DOM 打乱结构 (不经过拖动)
  splitB.appendChild(rate);              // rate 变成并排
  hit.parentNode.appendChild(qtype);     // qtype 变成整行, 还塞到别的容器
  eq('打乱后结构变了', JSON.stringify(api.rows()) !== JSON.stringify([['rate', null], ['qtype', 'rejects'], ['live'], ['latency'], ['top'], ['static'], ['hit']]), true);

  eq('restore 结构', api.restore(), true);
  eq('结构恢复原样', api.rows(), [['rate', null], ['qtype', 'rejects'], ['live'], ['latency'], ['top'], ['static'], ['hit']]);
  eq('恢复后 rate 仍是半宽单卡 (在 .split 里, 右侧留空)', rate.parentNode !== main && /^split\b/.test(rate.parentNode.className), true);
  eq('恢复后 qtype/rejects 并排 (同一分组)', qtype.parentNode === rejects.parentNode && qtype.parentNode !== main, true);

  // 旧格式 (只有一个顺序数组) 仍然认: 按现有槽位排
  store['dae.cardOrder.test'] = JSON.stringify(['hit', 'rate', 'qtype', 'rejects', 'live', 'latency', 'top', 'static']);
  eq('旧格式仍可恢复', api.restore(), true);
  eq('旧格式恢复后的顺序', ids().slice(0, 4), ['hit', 'rate', 'qtype', 'rejects']);
}

// 中心点判定: 中段 = 交换, 顶部/底部 30% = 插入 (窄卡从上往下拖过整行卡也能插入)
{
  for (const c of [rate, hit, qtype, rejects]) main.appendChild(c);
  splitA.appendChild(rate); splitA.appendChild(hit);
  splitB.appendChild(qtype); splitB.appendChild(rejects);
  for (const c of [splitA, splitB, latency, liveCard, top, stat]) main.appendChild(c);
  splitA._rect = { left: 0, top: 0, width: 800, height: 180 };
  rate._rect = { left: 0, top: 0, width: 390, height: 180 };
  hit._rect = { left: 410, top: 0, width: 390, height: 180 };
  latency._rect = { left: 0, top: 200, width: 800, height: 200 };
  splitB._rect = { left: 0, top: 420, width: 800, height: 120 };
  qtype._rect = { left: 0, top: 420, width: 390, height: 120 };
  rejects._rect = { left: 410, top: 420, width: 390, height: 120 };
  liveCard._rect = { left: 0, top: 600, width: 800, height: 60 };
  top._rect = { left: 0, top: 800, width: 800, height: 48 };
  stat._rect = { left: 0, top: 860, width: 800, height: 48 };
  for (const c of [rate, hit, qtype, rejects, liveCard, latency, top, stat]) {
    c.classList.remove('card-drop-target');
  }

  const g = hit.querySelector('[data-card-grip]');
  g.fire('pointerdown', { pointerId: 30, button: 0, clientX: 420, clientY: 10 });
  // hit 中心 y = 90 + dy; latency 是 200..400 (高 200)
  // dy=140 -> 中心 230 = latency 顶部 15% -> 插入到 latency 行前
  win.fire('pointermove', { pointerId: 30, clientX: 420, clientY: 150 });
  eq('中心在顶部 30%: 插入区 (不高亮交换)', [latency.classList.contains('card-drop-target'), queryAll(main, '.card-insert-slot').length], [false, 1]);
  eq('顶部区: 虚线框在 latency 行前', main.children.indexOf(queryAll(main, '.card-insert-slot')[0]) === main.children.indexOf(latency) - 1, true);
  // dy=210 -> 中心 300 = latency 中段 -> 交换区
  win.fire('pointermove', { pointerId: 30, clientX: 420, clientY: 220 });
  eq('中心在中段: 交换目标高亮', [latency.classList.contains('card-drop-target'), queryAll(main, '.card-insert-slot').length], [true, 0]);
  // dy=280 -> 中心 370 = latency 底部 15% -> 插入区 (latency 行后)
  win.fire('pointermove', { pointerId: 30, clientX: 420, clientY: 290 });
  eq('中心在底部 30%: 插入区', [latency.classList.contains('card-drop-target'), queryAll(main, '.card-insert-slot').length], [false, 1]);
  const slots = queryAll(main, '.card-insert-slot');
  eq('底部区: 虚线框在 latency 行后', main.children.indexOf(slots[0]) === main.children.indexOf(latency) + 1, true);
  win.fire('pointerup', { pointerId: 30, type: 'pointerup' });
  eq('底部区松手: 插到 latency 后 (splitA 只剩 rate)', [ids(), splitA.children.map(c => c.getAttribute('data-card-id'))],
     [['rate', 'qtype', 'rejects', 'latency', 'hit', 'live', 'top', 'static'], ['rate']]);
}

// 高目标卡 (buffer 的表格卡): 还在卡中间 (下面的 20%) 应算"交换"而不是"插入" ——
// 插入带按两张卡里较小的高度算, 不只看目标卡的比例
{
  for (const c of [rate, hit, qtype, rejects]) main.appendChild(c);
  splitA.appendChild(rate); splitA.appendChild(hit);
  splitB.appendChild(qtype); splitB.appendChild(rejects);
  for (const c of [splitA, splitB, latency, liveCard, top, stat]) main.appendChild(c);
  splitA._rect = { left: 0, top: 0, width: 800, height: 180 };
  splitB._rect = { left: 0, top: 1000, width: 800, height: 120 };
  rate._rect = { left: 0, top: 0, width: 390, height: 180 };
  hit._rect = { left: 410, top: 0, width: 390, height: 180 };
  qtype._rect = { left: 0, top: 1000, width: 390, height: 120 };
  rejects._rect = { left: 410, top: 1000, width: 390, height: 120 };
  latency._rect = { left: 0, top: 200, width: 800, height: 500 };
  liveCard._rect = { left: 0, top: 800, width: 800, height: 60 };
  top._rect = { left: 0, top: 1200, width: 800, height: 48 };
  stat._rect = { left: 0, top: 1260, width: 800, height: 48 };
  for (const c of [rate, hit, qtype, rejects, liveCard, latency, top, stat]) c.classList.remove('card-drop-target');

  const g = hit.querySelector('[data-card-grip]');
  g.fire('pointerdown', { pointerId: 40, button: 0, clientX: 420, clientY: 10 });
  // hit 高 180 (band = min(150, 54) = 54px); latency 200..700 高 500
  // 中心 y=600 = 距 latency 顶 400 (80% 处) 但离底还有 100 -> 还在卡中间 -> 交换
  win.fire('pointermove', { pointerId: 40, clientX: 420, clientY: 520 });
  eq('高卡中间(离底 100px)仍算交换', [latency.classList.contains('card-drop-target'), queryAll(main, '.card-insert-slot').length], [true, 0]);
  // 中心 y=670 = 离底 30px -> 进入底部边缘带 -> 插入
  win.fire('pointermove', { pointerId: 40, clientX: 420, clientY: 590 });
  eq('真正靠近底边(30px)才是插入', [latency.classList.contains('card-drop-target'), queryAll(main, '.card-insert-slot').length], [false, 1]);
  win.fire('pointerup', { pointerId: 40, type: 'pointerup' });

  const c2 = fs.readFileSync(UI + '/cards.js', 'utf8');
  eq('插入带 = min(目标30%, 被抓30%)', /const band = Math\.min\(ZONE_EDGE \* r\.height, ZONE_EDGE \* rect\.height\)/.test(c2), true);
}

// direct 模式: 容器的直接子卡片 (容器里还混着别的卡片容器, 比如 dialers 的 #groups)
{
  const box = makeNode('div');
  const a = mkCard('a', box), b = mkCard('b', box);
  const wrap = makeNode('div');
  box.appendChild(wrap);
  const inner = mkCard('inner', wrap);
  const api3 = CARDS.init({ container: box, orderKey: 'dae.cardOrder.direct', title: '拖动', direct: true });
  eq('direct: 只认直接子卡片', api3.ids(), ['a', 'b']);
  api3.swap(a, b);
  eq('direct: 换位后', api3.ids(), ['b', 'a']);
  api3.save();
  eq('direct: 保存不含嵌套卡', JSON.parse(store['dae.cardOrder.direct']), [['b'], ['a']]);
  CARDS.init({ container: box, orderKey: 'dae.cardOrder.direct', title: '拖动', direct: true });
  eq('direct: 恢复顺序', api3.ids(), ['b', 'a']);
  eq('direct: 嵌套卡片留在原容器', [wrap.children.length, inner.parentNode === wrap], [1, true]);
  eq('direct: 恢复时不动别的包裹容器', box.children.indexOf(wrap) >= 0, true);
  delete store['dae.cardOrder.direct'];

  // 集合变了 (加了一张卡): 记住的顺序整份作废, 回到当前顺序 (不再保留不在场的 id)
  const c3 = mkCard('c3', box);
  CARDS.init({ container: box, orderKey: 'dae.cardOrder.direct', title: '拖动', direct: true });
  eq('direct: 集合变了就按当前顺序', api3.ids(), ['b', 'a', 'c3']);
  store['dae.cardOrder.direct'] = JSON.stringify([['b'], ['a'], ['c3']]);
  CARDS.init({ container: box, orderKey: 'dae.cardOrder.direct', title: '拖动', direct: true });
  eq('direct: 集合一致时恢复顺序', api3.ids(), ['b', 'a', 'c3']);
  delete store['dae.cardOrder.direct'];
  const src3 = fs.readFileSync(UI + '/cards.js', 'utf8');
  eq('没有 dynamic 模式了', /dynamic/.test(src3), false);
}

// 抓手上的 click 不冒泡 (折叠卡的标题行可点)
let bubbled = 0;
const hdOfTop = top.querySelector('.hd');
hdOfTop.addEventListener('click', () => bubbled++);
top.querySelector('[data-card-grip]').fire('click', {});
eq('点抓手不触发卡片点击', bubbled, 0);

// 源码: 样式是注入的, 不依赖页面另外写 CSS
eq('cards.js 注入样式 (#cards-style)', /STYLE_ID = 'cards-style'/.test(src) && /\.card-grip/.test(src), true);
eq('交换用注释标记占位', /createComment\('card-slot'\)/.test(src), true);

// 半宽插入提示: 整行提示出现后向左拖过阈值 -> 提示变左半行 (右边留空), 向右不变
{
  const box = makeNode('div');
  const a = mkCard('a', box), b = mkCard('b', box), c = mkCard('c', box);
  a._rect = { left: 0, top: 0, width: 800, height: 100 };
  b._rect = { left: 0, top: 200, width: 800, height: 100 };
  c._rect = { left: 0, top: 400, width: 800, height: 100 };
  const api = CARDS.init({ container: box, orderKey: 'dae.cardOrder.half', title: '拖动' });
  const g = a.querySelector('[data-card-grip]');
  g.fire('pointerdown', { pointerId: 60, button: 0, clientX: 400, clientY: 50 });
  win.fire('pointermove', { pointerId: 60, clientX: 400, clientY: 215 });   // b 顶部区: 整行提示在 b 前
  let slot = queryAll(box, '.card-insert-slot')[0];
  eq('半宽: 先给整行提示 (框在 b 前)', [!!slot, slot.parentNode === box, box.children.indexOf(slot)], [true, true, box.children.indexOf(b) - 1]);
  eq('半宽: 还没有临时分组', queryAll(box, '.card-insert-split').length, 0);
  win.fire('pointermove', { pointerId: 60, clientX: 280, clientY: 215 });   // 往左 120 = 800 * 0.15
  const sp = queryAll(box, '.card-insert-split')[0];
  slot = queryAll(box, '.card-insert-slot')[0];
  eq('半宽: 往左过阈值 -> 临时 .split, 空框在左边那格 (组里还没有卡)', [!!sp, !!slot, slot.parentNode === sp,
    sp && sp.children.filter(x => x.getAttribute('data-card-id')).length, box.children.indexOf(sp)],
    [true, true, true, 0, box.children.indexOf(b) - 1]);
  win.fire('pointermove', { pointerId: 60, clientX: 400, clientY: 215 });   // 拖回中线
  eq('半宽: 拖回中线恢复整行 (临时组拆掉)', [queryAll(box, '.card-insert-split').length,
    queryAll(box, '.card-insert-slot')[0].parentNode === box], [0, true]);
  win.fire('pointermove', { pointerId: 60, clientX: 560, clientY: 215 });   // 往右 160
  eq('半宽: 往右拖不变半宽 (还是整行提示)', [queryAll(box, '.card-insert-split').length,
    queryAll(box, '.card-insert-slot')[0].parentNode === box], [0, true]);
  // 再往左 -> 左半, 松手: 新建 .split 里只有 a (半宽), 右边留空, 行顺序不变
  win.fire('pointermove', { pointerId: 60, clientX: 250, clientY: 215 });
  win.fire('pointerup', { pointerId: 60, type: 'pointerup' });
  eq('半宽: 松手后 a 单独占一行的左半 (.split 里 1 张卡, 右边空着)', [a.parentNode !== box, /^split\b/.test(a.parentNode.className),
    a.parentNode.children.length, api.ids()], [true, true, 1, ['a', 'b', 'c']]);
  eq('半宽: 临时标记已去掉', /card-insert-split/.test(a.parentNode.className), false);
  eq('拖完派发 resize (让页面按新宽度重画图表)', (win._sent || []).includes('resize'), true);
  // 保存/恢复: 半宽单卡记 [id, null], 刷新/重建后仍是半宽 (右边还空着)
  api.save();
  eq('半宽单卡保存为 [id, null]', JSON.parse(store['dae.cardOrder.half']), [['a', null], ['b'], ['c']]);
  api.restore();
  eq('恢复后半宽单卡仍在 .split 里 (右格空着)', [a.parentNode !== box, /^split\b/.test(a.parentNode.className),
    a.parentNode.children.length], [true, true, 1]);
  // 之后可以把别的半宽卡拖到右边空格: 点空洞 -> emptySplitAt -> 插进这个 .split
  const sp2 = a.parentNode;
  sp2._rect = { left: 0, top: 0, width: 800, height: 100 };
  a._rect = { left: 0, top: 0, width: 390, height: 100 };
  b._rect = { left: 0, top: 200, width: 800, height: 100 };
  c._rect = { left: 0, top: 400, width: 800, height: 100 };
  const gc = c.querySelector('[data-card-grip]');
  gc.fire('pointerdown', { pointerId: 61, button: 0, clientX: 600, clientY: 440 });
  win.fire('pointermove', { pointerId: 61, clientX: 600, clientY: 50 });    // 右半空格
  eq('半宽: 拖到右边空格 -> 提示框在这个 .split 里', [queryAll(box, '.card-insert-slot')[0].parentNode === sp2,
    queryAll(box, '.card-insert-split').length], [true, 0]);
  win.fire('pointerup', { pointerId: 61, type: 'pointerup' });
  eq('半宽: 松手后两张并排 (a | c)', [sp2.parentNode === box, sp2.children.map(x => x.getAttribute('data-card-id'))],
     [true, ['a', 'c']]);
  delete store['dae.cardOrder.half'];

  const src2 = fs.readFileSync(UI + '/cards.js', 'utf8');
  eq('半宽只向左: withHalfLeft 用 ref - thr, 没有向右分支', /function withHalfLeft/.test(src2) &&
     /cx <= drag\.half\.ref - thr/.test(src2) && /ref \+ thr/.test(src2) === false, true);
  eq('半宽提示: 临时 .split + 空框, 松手保留组', /card-insert-split/.test(src2) && /ins\.half/.test(src2) &&
     /halfSplit = null;\s*\n\s*moved = true/.test(src2), true);
}

// 抓手优先放进 .range-bar (conns/dialers 折线图卡: 显示在时间范围选择器右边)
{
  const box = makeNode('div');
  const c = makeNode('div'); c.className = 'card'; c.setAttribute('data-card-id', 'rc');
  const rb = makeNode('div'); rb.className = 'range-bar'; c.appendChild(rb);
  const hd = makeNode('div'); hd.className = 'hd'; c.appendChild(hd);
  box.appendChild(c);
  CARDS.init({ container: box, orderKey: 'dae.cardOrder.rangebar', title: '拖动' });
  eq('抓手在 .range-bar 里 (不在 .hd 里)', [!!rb.querySelector('[data-card-grip]'), hd.querySelector('[data-card-grip]') === null],
     [true, true]);
  delete store['dae.cardOrder.rangebar'];
}

// 半宽提示是通用的: 每个用卡片拖动的页面都要有 .split 网格样式 (auto-fill), dialers 不再用 direct
{
  const pages = ['index.html', 'dae_dns.html', 'dae_traffic.html', 'dae_conn.html', 'dae_dialer.html', 'dae_buffer.html'];
  const noSplit = pages.filter(f => !/\.split\s*\{[^}]*display:\s*grid[^}]*repeat\(auto-fill,\s*minmax\(/.test(fs.readFileSync(UI + '/' + f, 'utf8')));
  eq('每个可拖动页面都有 auto-fill 的 .split 网格', noSplit, []);
  const dialerSrc = fs.readFileSync(UI + '/dae_dialer.html', 'utf8');
  eq('dialers: #main 实例去掉 direct (.split 里的卡也能拖)', !/orderKey: 'dae\.cardOrder\.dialer'[^}]*direct:\s*true/.test(dialerSrc), true);
}

// 触摸长按才开始拖 (手机上滚动页面碰到抓手不误拖); 手指挪动就取消; 鼠标直接开始
{
  const box = makeNode('div');
  const a = mkCard('a', box), b = mkCard('b', box);
  a._rect = { left: 0, top: 0, width: 400, height: 100 };
  b._rect = { left: 0, top: 200, width: 400, height: 100 };
  CARDS.init({ container: box, orderKey: 'dae.cardOrder.hold', title: '拖动' });
  const g = a.querySelector('[data-card-grip]');
  const hasPh = () => box.children.some(c => c.classList.contains('card-placeholder'));

  const realSet = global.setTimeout, realClear = global.clearTimeout;
  let holdCb = null;
  global.setTimeout = (fn) => { holdCb = fn; return 1; };
  global.clearTimeout = () => {};
  g.fire('pointerdown', { pointerId: 70, pointerType: 'touch', button: 0, clientX: 20, clientY: 10 });
  eq('触摸按下: 先不起拖 (没有占位框)', hasPh(), false);
  eq('触摸按下就挂上 touchmove 拦截 (浏览器才会等主线程)', (win._ev.touchmove || []).length, 1);
  win.fire('pointermove', { pointerId: 70, clientX: 20, clientY: 60 });   // 手指挪动 = 想滚动
  if (holdCb) holdCb();
  eq('手指挪动后取消长按 (不拖)', hasPh(), false);
  eq('取消长按后摘掉 touchmove 拦截 (让浏览器滚)', (win._ev.touchmove || []).length, 0);
  holdCb = null;
  g.fire('pointerdown', { pointerId: 71, pointerType: 'touch', button: 0, clientX: 20, clientY: 10 });
  if (holdCb) holdCb();
  eq('长按到点后开始拖 (占位框出现)', hasPh(), true);
  eq('拖动开始时 touchmove 拦截在 (拖的时候浏览器不接管)', (win._ev.touchmove || []).length, 1);
  win.fire('pointerup', { pointerId: 71, type: 'pointerup' });
  eq('松手收尾 (占位框移除)', hasPh(), false);
  eq('松手后摘掉 touchmove 拦截', (win._ev.touchmove || []).length, 0);
  global.setTimeout = realSet; global.clearTimeout = realClear;

  g.fire('pointerdown', { pointerId: 72, pointerType: 'mouse', button: 0, clientX: 20, clientY: 10 });
  eq('鼠标按下直接开始拖', hasPh(), true);
  win.fire('pointerup', { pointerId: 72, type: 'pointerup' });

  const holdSrc = fs.readFileSync(UI + '/cards.js', 'utf8');
  eq('长按 350ms / 挪 8px 取消 / 抓手 pan-y / 拖动时挡 touchmove 滚动',
     /HOLD_MS = 350/.test(holdSrc) && /HOLD_MOVE = 8/.test(holdSrc) && /touch-action: pan-y/.test(holdSrc) &&
     /blockTouchScroll/.test(holdSrc) && /addEventListener\('touchmove', blockTouchScroll, \{ passive: false \}\)/.test(holdSrc), true);
  delete store['dae.cardOrder.hold'];
}

// 图类卡片 (含 svg/canvas 图表) 底边有高度抓手: 上下拖只改高度并记住; 表类卡片没有
{
  const box = makeNode('div');
  const chart = makeNode('div'); chart.className = 'card'; chart.setAttribute('data-card-id', 'c1');
  chart._rect = { left: 0, top: 0, width: 400, height: 200 };
  chart.appendChild(makeNode('svg'));
  box.appendChild(chart);
  const table = makeNode('div'); table.className = 'card'; table.setAttribute('data-card-id', 't1');
  table._rect = { left: 0, top: 220, width: 400, height: 120 };
  box.appendChild(table);
  CARDS.init({ container: box, orderKey: 'dae.cardOrder.rsz', title: '拖动' });
  const handle = chart.querySelector('[data-card-resize]');
  eq('图类卡片有底边抓手 + 可调高度标记; 表类卡片没有',
     [!!handle, chart.classList.contains('card-resizable'), table.querySelector('[data-card-resize]') === null],
     [true, true, true]);
  handle.fire('pointerdown', { pointerId: 80, button: 0, clientX: 5, clientY: 200 });
  eq('按下不改高度 (box-sizing: border-box, height = 实测高度)', [chart.style.boxSizing, chart.style.height], ['border-box', '200px']);
  win.fire('pointermove', { pointerId: 80, clientX: 5, clientY: 260 });
  eq('下拉 60px: 卡片高度加 60', chart.style.height, '260px');
  eq('拖高度时派发 resize (图按新高度重画)', (win._sent || []).includes('resize'), true);
  win.fire('pointerup', { pointerId: 80, type: 'pointerup' });
  eq('松手记住高度', JSON.parse(store['dae.cardHeights.rsz']), { c1: 260 });

  chart.style.height = '';
  CARDS.init({ container: box, orderKey: 'dae.cardOrder.rsz', title: '拖动' });
  eq('重新初始化按记住的高度 (height 不是 min-height)', chart.style.height, '260px');

  chart._rect.height = 260;   // 浏览器里 min-height 撑开后，getBoundingClientRect 就是 260
  const h2 = chart.querySelector('[data-card-resize]');
  h2.fire('pointerdown', { pointerId: 81, button: 0, clientX: 5, clientY: 260 });
  win.fire('pointermove', { pointerId: 81, clientX: 5, clientY: 340 });
  win.fire('pointercancel', { pointerId: 81, type: 'pointercancel' });
  eq('取消拖高度: 回到记着的高度', chart.style.height, '260px');

  // 刷新后还能缩小: 记着的是 height, 不是下限; 下限是 RESIZE_MIN_H (120)
  chart._rect.height = 260;
  chart.querySelector('[data-card-resize]').fire('pointerdown', { pointerId: 82, button: 0, clientX: 5, clientY: 260 });
  win.fire('pointermove', { pointerId: 82, clientX: 5, clientY: 60 });   // 往上拖 200
  eq('往上拖能缩小 (到下限 120)', chart.style.height, '120px');
  win.fire('pointerup', { pointerId: 82, type: 'pointerup' });
  eq('缩小后的高度被记住', JSON.parse(store['dae.cardHeights.rsz']).c1, 120);

  // 拖动中页面滚动/滚动条变化让卡片在视口里跳了 40px: 高度要补偿, 抓手仍贴着鼠标
  chart._rect.height = 200;
  chart._rect.top = 0;
  chart.querySelector('[data-card-resize]').fire('pointerdown', { pointerId: 83, button: 0, clientX: 5, clientY: 200 });
  chart._rect.top = -40;   // 页面滚动被夹回, 卡片在视口里上移 40
  win.fire('pointermove', { pointerId: 83, clientX: 5, clientY: 200 });
  eq('拖动中内容跳位时高度补偿 (186 -> 网格上移 40 时 +40)', chart.style.height, '240px');
  win.fire('pointercancel', { pointerId: 83, type: 'pointercancel' });
  chart._rect.top = 0;

  // 宽度只靠卡片布局, 高度抓手不改宽度
  eq('高度抓手只动 height (不改宽度)', chart.style.width, undefined);

  const flexPages = ['dae_dns.html', 'dae_conn.html', 'dae_dialer.html', 'dae_traffic.html']
    .map(f => [f, fs.readFileSync(UI + '/' + f, 'utf8')]);
  eq('图类内容随卡片高度撑开 (.card:has(> .chart/.trend-body/canvas))',
     flexPages.every(([, t]) => /\.card:has\(> (\.chart|\.trend-body|canvas)/.test(t)), true);
  const rszSrc = fs.readFileSync(UI + '/cards.js', 'utf8');
  eq('分类: 只有含 svg/canvas 的卡片加抓手; 高度记在 dae.cardHeights.<page>',
     /querySelector\('svg, canvas'\)/.test(rszSrc) && /card-resize/.test(rszSrc) &&
     /'dae\.cardHeights\.'/.test(rszSrc) && /card-resizable \{ position: relative/.test(rszSrc), true);
  eq('拖过高度的饼图卡: 饼图按高度等比放大 (.card-resized .pie-body svg)',
     /\.card-resized \.pie-body\s*\{[^}]*flex:\s*1 1 auto/.test(rszSrc) &&
     /\.card-resized \.pie-body > svg\s*\{[^}]*height:\s*100%[^}]*width:\s*auto/.test(rszSrc), true);
  eq('饼图不挤掉图例 (max-width 60%) + 能缩回 (min-height 0)',
     /\.card-resized \.pie-body > svg\s*\{[^}]*max-width:\s*60%[^}]*min-height:\s*0/.test(rszSrc), true);
  eq('折叠的图类卡片: 不显示高度抓手 + 不保留拖出来的高度',
     /\.card-resizable\.folded > \.card-resize\s*\{[^}]*display:\s*none/.test(rszSrc) &&
     /\.card-resizable\.folded\s*\{[^}]*height:\s*auto !important[^}]*min-height:\s*0 !important/.test(rszSrc), true);
  eq('高度用 height + 合理下限 (RESIZE_MIN_H = 120)',
     /RESIZE_MIN_H = 120/.test(rszSrc) && /\.style\.height = /.test(rszSrc) &&
     /\.style\.minHeight = /.test(rszSrc) === false, true);
  eq('拖高度时补偿内容跳位 (top0 + scrollbar-gutter: stable)',
     /top0/.test(rszSrc) && /- \(top - resize\.top0\)/.test(rszSrc) && /scrollbar-gutter:\s*stable/.test(rszSrc), true);
  eq('被拖过高度的卡片: 能往小拖 (内容跟着缩, 放不下就裁掉: overflow hidden + 图 min-height 0)',
     /\.card-resized\s*\{[^}]*overflow:\s*hidden/.test(rszSrc) &&
     /\.card-resized svg, \.card-resized canvas\s*\{[^}]*min-height:\s*0 !important/.test(rszSrc) &&
     !/fit-content/.test(rszSrc), true);
  delete store['dae.cardHeights.rsz'];
}

// 半宽卡片 (.split 里) 拖高度: 高度设到整行上, 同行的另一张卡跟着变高 (grid stretch)
{
  const box = makeNode('div');
  const split = makeNode('div'); split.className = 'split';
  box.appendChild(split);
  const c1 = makeNode('div'); c1.className = 'card'; c1.setAttribute('data-card-id', 'c1');
  c1._rect = { left: 0, top: 0, width: 380, height: 200 };
  c1.appendChild(makeNode('svg'));
  const c2 = makeNode('div'); c2.className = 'card'; c2.setAttribute('data-card-id', 'c2');
  c2._rect = { left: 400, top: 0, width: 380, height: 200 };
  c2.appendChild(makeNode('svg'));
  split.appendChild(c1); split.appendChild(c2);
  CARDS.init({ container: box, orderKey: 'dae.cardOrder.rszrow', title: '拖动' });
  const h = c1.querySelector('[data-card-resize]');
  h.fire('pointerdown', { pointerId: 90, button: 0, clientX: 5, clientY: 200 });
  win.fire('pointermove', { pointerId: 90, clientX: 5, clientY: 280 });
  eq('半宽行: 高度设在整行 (.split) 上, 两张卡自己不设高度 (由 stretch 跟随)',
     [split.style.height, c1.style.height || '', c2.style.height || ''], ['280px', '', '']);
  eq('半宽行: 同行两张卡都标 card-resized (内容跟着缩/裁, 不溢出盖住下一行)',
     [c1.classList.contains('card-resized'), c2.classList.contains('card-resized')], [true, true]);
  win.fire('pointerup', { pointerId: 90, type: 'pointerup' });
  eq('半宽行: 整行的高度记到行里每张卡上', JSON.parse(store['dae.cardHeights.rszrow']), { c1: 280, c2: 280 });
  split.style.height = '';
  CARDS.init({ container: box, orderKey: 'dae.cardOrder.rszrow', title: '拖动' });
  eq('半宽行: 重新初始化把高度恢复到整行', split.style.height, '280px');
  delete store['dae.cardHeights.rszrow'];
  const rowSrc = fs.readFileSync(UI + '/cards.js', 'utf8');
  eq('高度设在行上 (.split 或整行卡), 同行的卡由 grid stretch 跟着变',
     /function resizeTarget\(card, container\)/.test(rowSrc) && /splitIsOneRow/.test(rowSrc), true);
}

// 窄屏 .split 变成一列 (卡片上下堆叠): 这时高度设在卡片自己身上, 不能压到整组
{
  const box = makeNode('div');
  const split = makeNode('div'); split.className = 'split';
  box.appendChild(split);
  const c1 = makeNode('div'); c1.className = 'card'; c1.setAttribute('data-card-id', 'c1');
  c1._rect = { left: 0, top: 0, width: 340, height: 200 };
  c1.appendChild(makeNode('svg'));
  const c2 = makeNode('div'); c2.className = 'card'; c2.setAttribute('data-card-id', 'c2');
  c2._rect = { left: 0, top: 212, width: 340, height: 200 };   // 堆在下面, 不同行
  c2.appendChild(makeNode('svg'));
  split.appendChild(c1); split.appendChild(c2);
  CARDS.init({ container: box, orderKey: 'dae.cardOrder.rszstack', title: '拖动' });
  const h = c1.querySelector('[data-card-resize]');
  h.fire('pointerdown', { pointerId: 91, button: 0, clientX: 5, clientY: 200 });
  eq('堆叠时按整组高度算会把卡片压扁: 高度只设在卡片自己',
     [split.style.height || '', c1.style.height], ['', '200px']);
  win.fire('pointermove', { pointerId: 91, clientX: 5, clientY: 260 });
  eq('堆叠时拖动只改这张卡的高度', [split.style.height || '', c1.style.height, c2.style.height || ''], ['', '260px', '']);
  eq('堆叠时只标自己 card-resized, 不波及下面那张',
     [c1.classList.contains('card-resized'), c2.classList.contains('card-resized')], [true, false]);
  win.fire('pointerup', { pointerId: 91, type: 'pointerup' });
  split.style.height = '';
  c1.style.height = '';
  CARDS.init({ container: box, orderKey: 'dae.cardOrder.rszstack', title: '拖动' });
  eq('堆叠时刷新恢复的高度落在卡片自己(不是 .split)上', [split.style.height || '', c1.style.height], ['', '260px']);
  delete store['dae.cardHeights.rszstack']; delete store['dae.cardOrder.rszstack'];
}

// 窄屏拖过高度 (落在卡片上) 后再变宽 (两张卡并排成一行): resize 时高度按新布局
// 重套 —— 卡片上的内联高度必须清掉、行高设在 .split 上, 否则同一行对不齐、再拖
// 整行时带内联高度的那张卡不跟随; 变窄回来后 .split 上的行高也要清掉.
{
  const box = makeNode('div');
  const split = makeNode('div'); split.className = 'split';
  box.appendChild(split);
  const c1 = makeNode('div'); c1.className = 'card'; c1.setAttribute('data-card-id', 'c1');
  c1._rect = { left: 0, top: 0, width: 340, height: 300 };
  c1.appendChild(makeNode('svg'));
  const c2 = makeNode('div'); c2.className = 'card'; c2.setAttribute('data-card-id', 'c2');
  c2._rect = { left: 0, top: 312, width: 340, height: 200 };   // 堆在下面
  c2.appendChild(makeNode('svg'));
  split.appendChild(c1); split.appendChild(c2);
  store['dae.cardHeights.rszmode'] = JSON.stringify({ c1: 300 });
  CARDS.init({ container: box, orderKey: 'dae.cardOrder.rszmode', title: '拖动' });
  eq('窄屏: 高度只在卡片自己上', [split.style.height || '', c1.style.height], ['', '300px']);
  eq('窄屏: 只标卡片自己', [c1.classList.contains('card-resized'), c2.classList.contains('card-resized')], [true, false]);

  // 变宽: 两张卡并排 (同一 top)
  c1._rect = { left: 0, top: 0, width: 380, height: 300 };
  c2._rect = { left: 400, top: 0, width: 380, height: 200 };
  win.fire('resize');
  eq('变宽: 高度移到整行, 卡片上的内联高度清掉 (两张卡由 stretch 对齐)',
     [split.style.height, c1.style.height || '', c2.style.height || ''], ['300px', '', '']);
  eq('变宽: 同行两张卡都标 card-resized',
     [c1.classList.contains('card-resized'), c2.classList.contains('card-resized')], [true, true]);

  // 变宽后再拖整行: 行里每张卡都记同一个高度, 两张卡一起跟随
  const h = c1.querySelector('[data-card-resize]');
  c1._rect.height = 300; c2._rect.height = 300;
  h.fire('pointerdown', { pointerId: 95, button: 0, clientX: 5, clientY: 300 });
  win.fire('pointermove', { pointerId: 95, clientX: 5, clientY: 360 });
  eq('变宽后拖高度: 高度设在整行上, 卡片自己不设高度',
     [split.style.height, c1.style.height || '', c2.style.height || ''], ['360px', '', '']);
  win.fire('pointerup', { pointerId: 95, type: 'pointerup' });
  eq('变宽后拖高度: 记到行里每张卡', JSON.parse(store['dae.cardHeights.rszmode']), { c1: 360, c2: 360 });

  // 变窄回来: 行高清掉, 高度回到每张卡自己 (当初两张卡同高 -> 都是 360)
  c1._rect = { left: 0, top: 0, width: 340, height: 360 };
  c2._rect = { left: 0, top: 372, width: 340, height: 360 };
  win.fire('resize');
  eq('变窄: .split 上的行高清掉, 高度回到卡片自己',
     [split.style.height || '', c1.style.height, c2.style.height], ['', '360px', '360px']);

  // 窄屏各自拖: 两张卡可以不同高; 再变宽时行高取两者的最大值
  store['dae.cardHeights.rszmode'] = JSON.stringify({ c1: 300, c2: 220 });
  CARDS.init({ container: box, orderKey: 'dae.cardOrder.rszmode', title: '拖动' });
  eq('窄屏: 两张卡各自的高度', [c1.style.height, c2.style.height], ['300px', '220px']);
  c1._rect = { left: 0, top: 0, width: 380, height: 300 };
  c2._rect = { left: 400, top: 0, width: 380, height: 220 };
  win.fire('resize');
  eq('变宽: 行高 = 各卡记住的高度的最大值', [split.style.height, c1.style.height || '', c2.style.height || ''],
     ['300px', '', '']);

  // 拖动/拖高度过程中触发的 resize 不重套 (否则会把正在拖的高度清掉)
  c1._rect = { left: 0, top: 0, width: 380, height: 300 };
  c2._rect = { left: 400, top: 0, width: 380, height: 300 };
  h.fire('pointerdown', { pointerId: 96, button: 0, clientX: 5, clientY: 300 });
  win.fire('pointermove', { pointerId: 96, clientX: 5, clientY: 340 });
  win.fire('resize');
  eq('拖高度中触发 resize 不清掉当前高度', split.style.height, '340px');
  win.fire('pointerup', { pointerId: 96, type: 'pointerup' });
  eq('松手后按新布局重套 (行高 = 记下的值)', split.style.height, '340px');
  delete store['dae.cardHeights.rszmode']; delete store['dae.cardOrder.rszmode'];
  eq('响应窗口 resize 的重套已注册', /addEventListener\('resize', reflowHeights\)/.test(
     fs.readFileSync(UI + '/cards.js', 'utf8')), true);
}

// 控制台可用的清记忆函数: 清掉本面板的布局 + 高度 (返回删掉的 key)
{
  const box = makeNode('div');
  const c = mkCard('c', box);
  box.querySelectorAll = box.querySelectorAll;
  CARDS.init({ container: box, orderKey: 'dae.cardOrder.forget', title: '拖动' });
  store['dae.cardOrder.forget'] = JSON.stringify([['c']]);
  store['dae.cardHeights.forget'] = JSON.stringify({ c: 200 });
  store['dae.cardOrder.other'] = JSON.stringify([['x']]);
  store['dae.cardHeights.other'] = JSON.stringify({ x: 100 });
  const removed = CARDS.forget();
  eq('forget 清掉本面板的布局 + 高度, 不动别的面板',
     [removed.slice().sort(), ('dae.cardOrder.forget' in store), ('dae.cardHeights.forget' in store),
      ('dae.cardOrder.other' in store), ('dae.cardHeights.other' in store)],
     [['dae.cardHeights.forget', 'dae.cardOrder.forget'], false, false, true, true]);
  const rszSrc2 = fs.readFileSync(UI + '/cards.js', 'utf8');
  eq('全局 resetCards 会清键并刷新页面 (控制台直接调)', typeof win.resetCards === 'function' &&
     /global\.resetCards = \(\) => \{/.test(rszSrc2) && /global\.location\.reload/.test(rszSrc2), true);
  store['dae.cardOrder.forget'] = JSON.stringify([['c']]);
  eq('resetCards 也能清掉本面板', [win.resetCards().length, ('dae.cardOrder.forget' in store)], [2, false]);
  delete store['dae.cardOrder.forget']; delete store['dae.cardHeights.forget'];
  delete store['dae.cardOrder.other']; delete store['dae.cardHeights.other'];
}

// 页面上的"重置布局"按钮: data-reset-cards -> 点一下执行 resetCards() (清本面板记忆)
{
  const btn = makeNode('button');
  btn.setAttribute('data-reset-cards', '');
  const realQA = document.querySelectorAll;
  document.querySelectorAll = (sel) => (sel === '[data-reset-cards]' ? [btn] : []);
  const box = makeNode('div');
  mkCard('c', box);
  CARDS.init({ container: box, orderKey: 'dae.cardOrder.resetbtn', title: '拖动' });
  store['dae.cardOrder.resetbtn'] = JSON.stringify([['c']]);
  store['dae.cardHeights.resetbtn'] = JSON.stringify({ c: 200 });
  btn.fire('click');
  eq('点重置布局按钮: 清掉本面板的布局 + 高度', [('dae.cardOrder.resetbtn' in store), ('dae.cardHeights.resetbtn' in store)],
     [false, false]);
  document.querySelectorAll = realQA;
  delete store['dae.cardOrder.resetbtn']; delete store['dae.cardHeights.resetbtn'];
  const html3 = fs.readFileSync(UI + '/cards.js', 'utf8');
  eq('绑定的按钮只绑一次 (data-reset-bound)',
     /data-reset-bound/.test(html3) && /global\.resetCards\(\)/.test(html3), true);
}

console.log(fail ? 'FAIL' : 'ok   全部通过');
process.exit(fail ? 1 : 0);
