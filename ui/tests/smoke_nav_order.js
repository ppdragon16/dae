// nav.js 顶栏标签拖动排序: 持久化到 localStorage、恢复/容错、鼠标拖动、触屏长按、撤销/跨标签页同步
const path = require('path');
const fs = require('fs');
const UI = path.join(__dirname, '..');

const TAB_W = 80;
const TAB_GAP = 2;
const DEFAULT_ORDER = [
  'index.html', 'dae_conf.html', 'dae_log.html', 'dae_dns.html',
  'dae_dialer.html', 'dae_traffic.html', 'dae_conn.html', 'dae_buffer.html',
];

function makeEnv(stored, width) {
  const store = Object.assign({}, stored || {});
  const timers = [];
  let nextTimerId = 1;
  const fakeSetTimeout = (fn, ms) => {
    const id = nextTimerId++;
    timers.push({ id, fn, ms, cleared: false });
    return id;
  };
  const fakeClearTimeout = (id) => {
    const t = timers.find(x => x.id === id);
    if (t) t.cleared = true;
  };
  const runTimers = (maxMs) => {
    const list = timers.filter(t => !t.cleared && t.ms <= maxMs);
    for (const t of list) {
      t.cleared = true;
      t.fn();
    }
  };

  function makeNode(tag) {
    const n = {
      tagName: tag, children: [], attrs: {}, _text: '', className: '', id: '', hidden: false,
      style: {}, offsetHeight: 0, scrollWidth: 800, offsetWidth: 800, clientWidth: 800,
      scrollLeft: 0, parentNode: null, _handlers: {}, _capture: {},
      setAttribute(k, v) { this.attrs[k] = v; },
      getAttribute(k) { return this.attrs[k] !== undefined ? this.attrs[k] : null; },
      removeAttribute(k) { delete this.attrs[k]; },
      appendChild(c) {
        if (c.parentNode) {
          c.parentNode.children = c.parentNode.children.filter(x => x !== c);
        }
        c.parentNode = this;
        this.children.push(c);
        return c;
      },
      insertBefore(c, ref) {
        if (c.parentNode) {
          c.parentNode.children = c.parentNode.children.filter(x => x !== c);
        }
        c.parentNode = this;
        const i = ref ? this.children.indexOf(ref) : -1;
        if (i >= 0) this.children.splice(i, 0, c);
        else this.children.push(c);
        return c;
      },
      closest(sel) {
        let cur = this;
        while (cur) {
          if (sel === 'a[data-nav]' && cur.tagName === 'a' && cur.getAttribute('data-nav')) return cur;
          cur = cur.parentNode;
        }
        return null;
      },
      getBoundingClientRect() {
        if (this.className === 'nav-items') {
          return { left: 0, top: 0, right: this.clientWidth, bottom: 44, width: this.clientWidth, height: 44 };
        }
        if (this.parentNode && this.parentNode.className === 'nav-items') {
          const idx = this.parentNode.children.indexOf(this);
          const left = idx * (TAB_W + TAB_GAP) - (this.parentNode.scrollLeft || 0);
          return { left, top: 0, right: left + TAB_W, bottom: 32, width: TAB_W, height: 32 };
        }
        return { left: 0, top: 0, right: 0, bottom: 0, width: 0, height: 0 };
      },
      set textContent(v) { this._text = v; }, get textContent() { return this._text; },
      scrollIntoView() {},
      setPointerCapture() {},
      releasePointerCapture() {},
      classList: {
        _s: new Set(),
        add(c) { this._s.add(c); },
        remove(c) { this._s.delete(c); },
        contains(c) { return this._s.has(c); },
        toggle(c, on) { const v = on === undefined ? !this._s.has(c) : !!on; v ? this._s.add(c) : this._s.delete(c); return v; },
      },
      addEventListener(ev, fn, opts) {
        const cap = !!(opts && opts.capture) || opts === true;
        const box = cap ? this._capture : this._handlers;
        (box[ev] = box[ev] || []).push(fn);
      },
      removeEventListener(ev, fn, opts) {
        const cap = !!(opts && opts.capture) || opts === true;
        const box = cap ? this._capture : this._handlers;
        if (box && box[ev]) box[ev] = box[ev].filter(f => f !== fn);
      },
      emit(ev, payload) {
        const list = (this._handlers[ev] || []).slice();
        for (const fn of list) fn(payload);
      },
      emitCapture(ev, payload) {
        const list = (this._capture[ev] || []).slice();
        for (const fn of list) fn(payload);
      },
      querySelector(sel) {
        const walk = (node) => {
          if (sel === '[aria-current="page"]' && node.attrs && node.attrs['aria-current'] === 'page') return node;
          for (const c of node.children || []) {
            const hit = walk(c);
            if (hit) return hit;
          }
          return null;
        };
        return walk(this);
      },
      querySelectorAll: () => [],
    };
    return n;
  }

  const head = makeNode('head');
  const body = makeNode('body');
  const mainEl = makeNode('div');
  mainEl.id = 'main';
  body.appendChild(mainEl);

  const docHandlers = {};
  const document = {
    title: '', head, body,
    documentElement: { style: {}, clientWidth: width || 1200, setAttribute() {}, classList: { add() {} } },
    createElement: makeNode,
    getElementById: (id) => (id === 'main' ? mainEl : null),
    querySelector: (sel) => (sel === '.topnav' ? (body.children.find(c => c.className === 'topnav') || null) : null),
    querySelectorAll: () => [],
    addEventListener(ev, fn) {
      if (ev === 'DOMContentLoaded') document._ready = fn;
      (docHandlers[ev] = docHandlers[ev] || []).push(fn);
    },
    removeEventListener(ev, fn) {
      if (docHandlers[ev]) docHandlers[ev] = docHandlers[ev].filter(f => f !== fn);
    },
    emit(ev, payload) {
      for (const fn of (docHandlers[ev] || []).slice()) fn(payload);
    },
  };

  const localStorage = {
    getItem: k => (Object.prototype.hasOwnProperty.call(store, k) ? store[k] : null),
    setItem: (k, v) => { store[k] = String(v); },
    removeItem: k => { delete store[k]; },
  };
  const winHandlers = {};
  const win = {
    innerWidth: width || 1200,
    document,
    location: { pathname: '/ui/dae_log.html', search: '', href: 'http://x/ui/dae_log.html' },
    navigator: { languages: ['zh-CN'], vibrate() {} },
    localStorage,
    history: { replaceState() {} },
    matchMedia: () => ({ matches: false, addEventListener() {} }),
    addEventListener(ev, fn) { (winHandlers[ev] = winHandlers[ev] || []).push(fn); },
    removeEventListener(ev, fn) {
      if (winHandlers[ev]) winHandlers[ev] = winHandlers[ev].filter(f => f !== fn);
    },
    emit(ev, payload) {
      for (const fn of (winHandlers[ev] || []).slice()) fn(payload);
    },
    URLSearchParams, URL,
  };
  win.window = win;

  for (const f of ['theme.js', 'i18n.js', 'nav.js']) {
    new Function(
      'window', 'document', 'navigator', 'localStorage', 'location', 'history',
      'URL', 'URLSearchParams', 'matchMedia', 'setTimeout', 'clearTimeout',
      'setInterval', 'clearInterval',
      fs.readFileSync(UI + '/' + f, 'utf8')
    )(
      win, document, win.navigator, localStorage, win.location, win.history,
      URL, URLSearchParams, win.matchMedia, fakeSetTimeout, fakeClearTimeout,
      () => 0, () => {}
    );
  }
  document._ready();
  const nav = win.NAV.nav();
  const items = nav.children.find(c => c.className === 'nav-items');
  const orderOf = () => items.children.map(a => a.getAttribute('data-nav'));
  const linkOf = href => items.children.find(a => a.getAttribute('data-nav') === href);
  return { win, document, items, store, orderOf, linkOf, runTimers, docHandlers, winHandlers };
}

let fail = 0;
const eq = (label, got, want) => {
  const ok = JSON.stringify(got) === JSON.stringify(want);
  if (!ok) fail++;
  console.log(`${ok ? 'ok  ' : 'FAIL'} ${label}: got=${JSON.stringify(got)} want=${JSON.stringify(want)}`);
};

// 1. 默认顺序 + draggable="false" + dragstart 拦下原生链接拖拽
{
  const env = makeEnv();
  eq('默认顺序', env.orderOf(), DEFAULT_ORDER);
  eq('默认 NAV 数组不被污染', env.win.NAV.items.map(x => x.href), DEFAULT_ORDER);
  eq('所有链接禁用原生 drag', env.items.children.every(a => a.getAttribute('draggable') === 'false'), true);
  let prevented = false;
  env.items.emit('dragstart', { preventDefault() { prevented = true; } });
  eq('dragstart 调用 preventDefault', prevented, true);
}

// 2. 从 localStorage 恢复顺序 (含未知项、重复项、缺省补尾、损坏 JSON)
{
  const env = makeEnv({
    'dae.navOrder': JSON.stringify([
      'dae_conn.html', 'unknown.html', 'dae_conn.html', 'index.html', 'dae_dns.html',
    ]),
  });
  eq('恢复顺序并过滤未知/重复、补齐缺失项', env.orderOf(), [
    'dae_conn.html', 'index.html', 'dae_dns.html',
    'dae_conf.html', 'dae_log.html', 'dae_dialer.html', 'dae_traffic.html', 'dae_buffer.html',
  ]);
  const bad = makeEnv({ 'dae.navOrder': '{bad-json' });
  eq('损坏 JSON 回退到默认顺序', bad.orderOf(), DEFAULT_ORDER);
}

// 3. 鼠标向右拖动 (从内部 span 起拖) -> 实时重排、视觉类与 transform、吞掉 click、持久化
{
  const env = makeEnv();
  const src = env.linkOf('index.html');          // idx 0, left=0, center=40
  const innerSpan = src.children[1];             // 模拟点在文字 <span> 上
  env.items.emit('pointerdown', { pointerType: 'mouse', button: 0, clientX: 40, clientY: 16, pointerId: 1, target: innerSpan });
  env.items.emit('pointermove', { clientX: 140, clientY: 16, pointerId: 1 }); // 越过 idx 1 (center=122)
  eq('拖动中加 nav-reordering 与 nav-tab-dragging', [
    env.items.classList.contains('nav-reordering'),
    src.classList.contains('nav-tab-dragging'),
  ], [true, true]);
  eq('拖动中已设置 translateX', /translateX\(/.test(src.style.transform || ''), true);
  eq('向右拖动交换到第 2 位', env.orderOf().slice(0, 3), ['dae_conf.html', 'index.html', 'dae_log.html']);

  // 继续向右越过 idx 2 (center=204)
  env.items.emit('pointermove', { clientX: 220, clientY: 16, pointerId: 1 });
  eq('继续向右拖到第 3 位', env.orderOf().slice(0, 4), ['dae_conf.html', 'dae_log.html', 'index.html', 'dae_dns.html']);

  // 松手: 清理样式、吞掉 click、写入 localStorage
  env.items.emit('pointerup', { pointerId: 1 });
  eq('松手后清理拖动状态', [
    env.items.classList.contains('nav-reordering'),
    src.classList.contains('nav-tab-dragging'),
    src.style.transform,
  ], [false, false, '']);
  let clickPrevented = false;
  env.items.emitCapture('click', { preventDefault() { clickPrevented = true; }, stopPropagation() {} });
  eq('拖动结束吞掉 click', clickPrevented, true);
  eq('新顺序持久化到 localStorage', JSON.parse(env.store['dae.navOrder']), env.orderOf());

  // 拖回默认顺序 -> 删除 dae.navOrder 键 (越过 idx 0 中心 40)
  env.items.emit('pointerdown', { pointerType: 'mouse', button: 0, clientX: 204, clientY: 16, pointerId: 2, target: src });
  env.items.emit('pointermove', { clientX: 30, clientY: 16, pointerId: 2 });
  env.items.emit('pointerup', { pointerId: 2 });
  eq('拖回默认顺序', env.orderOf(), DEFAULT_ORDER);
  eq('回到默认顺序后移除 localStorage 键', env.store['dae.navOrder'], undefined);
}

// 4. 小幅度点击 (< 5px) 不排序、不吞 click、不写 localStorage
{
  const env = makeEnv();
  const src = env.linkOf('dae_log.html');
  env.items.emit('pointerdown', { pointerType: 'mouse', button: 0, clientX: 200, clientY: 16, pointerId: 1, target: src });
  env.items.emit('pointermove', { clientX: 203, clientY: 16, pointerId: 1 });
  env.items.emit('pointerup', { pointerId: 1 });
  let clickPrevented = false;
  env.items.emitCapture('click', { preventDefault() { clickPrevented = true; }, stopPropagation() {} });
  eq('微移点击不排序', env.orderOf(), DEFAULT_ORDER);
  eq('微移点击不吞 click', clickPrevented, false);
  eq('微移点击不写 localStorage', env.store['dae.navOrder'], undefined);
}

// 5. pointercancel 与 Escape 回滚原顺序且不写入 localStorage
{
  const env = makeEnv();
  const src = env.linkOf('index.html');
  env.items.emit('pointerdown', { pointerType: 'mouse', button: 0, clientX: 40, clientY: 16, pointerId: 1, target: src });
  env.items.emit('pointermove', { clientX: 220, clientY: 16, pointerId: 1 });
  eq('cancel 前临时重排', env.orderOf().slice(0, 3), ['dae_conf.html', 'dae_log.html', 'index.html']);
  env.items.emit('pointercancel', { pointerId: 1 });
  eq('pointercancel 恢复原顺序', env.orderOf(), DEFAULT_ORDER);
  eq('pointercancel 不写 localStorage', env.store['dae.navOrder'], undefined);

  env.items.emit('pointerdown', { pointerType: 'mouse', button: 0, clientX: 40, clientY: 16, pointerId: 2, target: src });
  env.items.emit('pointermove', { clientX: 220, clientY: 16, pointerId: 2 });
  env.document.emit('keydown', { key: 'Escape' });
  eq('Escape 恢复原顺序', env.orderOf(), DEFAULT_ORDER);
  eq('Escape 后清理状态', env.items.classList.contains('nav-reordering'), false);
  eq('Escape 不写 localStorage', env.store['dae.navOrder'], undefined);
}

// 6. 触屏: 滑动取消长按、短按取消长按、长按 350ms 后启用排序并拦下 contextmenu
{
  const env = makeEnv();
  const src = env.linkOf('index.html');

  // 立即滑动 >= 8px -> 取消长按
  env.items.emit('pointerdown', { pointerType: 'touch', button: 0, clientX: 40, clientY: 16, pointerId: 10, target: src });
  env.items.emit('pointermove', { clientX: 52, clientY: 16, pointerId: 10 });
  env.runTimers(400);
  eq('触屏滑动取消长按排序', env.items.classList.contains('nav-reordering'), false);

  // 短按 -> 取消长按
  env.items.emit('pointerdown', { pointerType: 'touch', button: 0, clientX: 40, clientY: 16, pointerId: 11, target: src });
  env.items.emit('pointerup', { pointerId: 11 });
  env.runTimers(400);
  eq('触屏短按不触发排序', env.items.classList.contains('nav-reordering'), false);

  // touchmove 在空闲时不拦
  let tmIdle = false;
  env.items.emit('touchmove', { cancelable: true, preventDefault() { tmIdle = true; } });
  eq('空闲时 touchmove 不拦', tmIdle, false);

  // 长按等待期: 拦下 contextmenu, 不拦 touchmove
  env.items.emit('pointerdown', { pointerType: 'touch', button: 0, clientX: 40, clientY: 16, pointerId: 12, target: src });
  let ctxHold = false;
  env.items.emit('contextmenu', { preventDefault() { ctxHold = true; } });
  let tmHold = false;
  env.items.emit('touchmove', { cancelable: true, preventDefault() { tmHold = true; } });
  eq('触屏长按期拦 contextmenu 且不拦 touchmove', [ctxHold, tmHold], [true, false]);

  // 长按 350ms -> 启用排序
  env.runTimers(360);
  eq('触屏长按 350ms 激活排序', [
    env.items.classList.contains('nav-reordering'),
    src.classList.contains('nav-tab-dragging'),
  ], [true, true]);
  let ctxBlocked = false;
  env.items.emit('contextmenu', { preventDefault() { ctxBlocked = true; } });
  let tmActive = false;
  env.items.emit('touchmove', { cancelable: true, preventDefault() { tmActive = true; } });
  eq('触屏排序中拦下 contextmenu 与 touchmove', [ctxBlocked, tmActive], [true, true]);
  env.items.emit('pointermove', { clientX: 140, clientY: 16, pointerId: 12 });
  env.items.emit('pointerup', { pointerId: 12 });
  let tmAfter = false;
  env.items.emit('touchmove', { cancelable: true, preventDefault() { tmAfter = true; } });
  eq('触屏排序结束后不再拦 touchmove', tmAfter, false);
  eq('触屏拖动排序后持久化', env.orderOf().slice(0, 2), ['dae_conf.html', 'index.html']);
  eq('触屏持久化到 localStorage', JSON.parse(env.store['dae.navOrder']).slice(0, 2), ['dae_conf.html', 'index.html']);

  // 连续第二次触屏拖动 (含窗口级 move/up 派发, 模拟手指拖出 44px 顶栏)
  // 且验证被拖节点 r.link 在交换过程中从未被移出 DOM
  const movedNodes = [];
  const origInsert = env.items.insertBefore.bind(env.items);
  const origAppend = env.items.appendChild.bind(env.items);
  env.items.insertBefore = (c, ref) => { movedNodes.push(c); return origInsert(c, ref); };
  env.items.appendChild = (c) => { movedNodes.push(c); return origAppend(c); };

  const src2 = env.linkOf('dae_log.html');   // idx 2, left=164, center=204
  env.items.emit('pointerdown', { pointerType: 'touch', button: 0, clientX: 204, clientY: 16, pointerId: 13, target: src2 });
  env.runTimers(360);
  const mvEv = { clientX: 30, clientY: 80, pointerId: 13 };
  env.win.emit('pointermove', mvEv);
  // 模拟同一事件从 items 冒泡到 win 只处理一次
  env.items.emit('pointermove', mvEv);
  env.win.emit('pointerup', { pointerId: 13 });
  eq('连续第二次触屏拖动成功 (含拖出顶栏在 window 松手)',
     env.orderOf().slice(0, 3), ['dae_log.html', 'dae_conf.html', 'index.html']);
  eq('第二次触屏拖动也写入 localStorage',
     JSON.parse(env.store['dae.navOrder']).slice(0, 3), ['dae_log.html', 'dae_conf.html', 'index.html']);
  eq('拖动交换期间被拖节点从未被移动/卸载', movedNodes.includes(src2), false);

  // 连续拖动后立即触发下一次 pointerdown 会清除上一轮 click 吞噬器
  env.items.emit('pointerdown', { pointerType: 'touch', button: 0, clientX: 40, clientY: 16, pointerId: 14, target: src2 });
  let nextClickBlocked = false;
  env.items.emitCapture('click', { preventDefault() { nextClickBlocked = true; }, stopPropagation() {} });
  env.items.emit('pointerup', { pointerId: 14 });
  eq('下一次 pointerdown 清除旧 click 吞噬器', nextClickBlocked, false);
}

// 7. 跨标签页 storage 同步 + NAV.resetOrder()
{
  const env = makeEnv();
  const custom = ['dae_buffer.html', 'dae_conn.html', 'index.html', 'dae_conf.html',
                  'dae_log.html', 'dae_dns.html', 'dae_dialer.html', 'dae_traffic.html'];
  env.store['dae.navOrder'] = JSON.stringify(custom);
  env.win.emit('storage', { key: 'dae.navOrder' });
  eq('storage 事件同步顺序', env.orderOf(), custom);
  env.win.NAV.resetOrder();
  eq('resetOrder 恢复默认顺序', env.orderOf(), DEFAULT_ORDER);
  eq('resetOrder 清除 localStorage', env.store['dae.navOrder'], undefined);
}

console.log(fail ? 'FAIL' : 'ok   全部通过');
process.exit(fail ? 1 : 0);
