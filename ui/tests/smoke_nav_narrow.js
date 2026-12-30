// nav.js 窄屏布局: 视口宽度决定顶栏是否拆两行; 两行时导航项图标/文字上下排列
const path = require('path');
const fs = require('fs');
const UI = path.join(__dirname, '..');

function makeEnv(width) {
  function node(tag) {
    const n = {
      tagName: tag, children: [], attrs: {}, _text: '', className: '', id: '', hidden: false,
      style: {}, offsetHeight: 0, _scroll: [], scrollWidth: 0, offsetWidth: 0, clientWidth: 0,
      // 真实浏览器会把 scrollLeft 钳在 [0, scrollWidth-clientWidth], 桩也要钳,
      // 否则"滚到底"的用例区分不出有没有 preventDefault
      get scrollLeft() { return this._sl || 0; },
      set scrollLeft(v) {
        const max = Math.max(0, (this.scrollWidth || 0) - (this.clientWidth || 0));
        this._sl = Math.max(0, Math.min(v, max));
      },
      setAttribute(k, v) { this.attrs[k] = v; },
      getAttribute(k) { return this.attrs[k]; },
      appendChild(c) { c.parentNode = this; this.children.push(c); return c; },
      insertBefore(c, ref) {
        c.parentNode = this;
        const i = ref ? this.children.indexOf(ref) : -1;
        if (i >= 0) this.children.splice(i, 0, c); else this.children.unshift(c);
        return c;
      },
      set textContent(v) { this._text = v; }, get textContent() { return this._text; },
      scrollIntoView(o) { this._scroll.push(o || {}); },
      classList: {
        _s: new Set(),
        add(c) { this._s.add(c); },
        remove(c) { this._s.delete(c); },
        contains(c) { return this._s.has(c); },
        toggle(c, on) { const v = on === undefined ? !this._s.has(c) : !!on; v ? this._s.add(c) : this._s.delete(c); return v; },
      },
      addEventListener(ev, fn, opts) {
        const cap = !!(opts && opts.capture) || opts === true;
        const box = cap ? (this._capture = this._capture || {}) : (this._handlers = this._handlers || {});
        (box[ev] = box[ev] || []).push(fn);
      },
      removeEventListener(ev, fn, opts) {
        const cap = !!(opts && opts.capture) || opts === true;
        const box = cap ? this._capture : this._handlers;
        if (box && box[ev]) box[ev] = box[ev].filter(f => f !== fn);
      },
      querySelector(sel) {
        // 递归查找: 导航项在 .nav-items 里, 而 onResize 是从 nav 上查的
        const walk = (n) => {
          if (sel === '[aria-current="page"]' && n.attrs && n.attrs['aria-current'] === 'page') return n;
          for (const c of n.children || []) {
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
  const head = node('head');
  const body = node('body');
  const mainEl = node('div');
  mainEl.id = 'main';
  body.appendChild(mainEl);
  const document = {
    title: '', head, body,
    documentElement: { style: {}, clientWidth: width, setAttribute() {}, classList: { add() {} } },
    createElement: node,
    getElementById: (id) => (id === 'main' ? mainEl : null),
    querySelector: (sel) => (sel === '.topnav' ? (body.children.find(c => c.className === 'topnav') || null) : null),
    querySelectorAll: () => [],
    addEventListener: (_, fn) => { document._ready = fn; },
  };
  const win = {
    innerWidth: width,
    document,
    location: { pathname: '/ui/dae_log.html', search: '', href: 'http://x/ui/dae_log.html' },
    navigator: { languages: ['zh-CN'] },
    localStorage: { getItem: () => null, setItem() {} },
    history: { replaceState() {} },
    matchMedia: () => ({ matches: false, addEventListener() {} }),
    addEventListener: (ev, fn) => { win._handlers = win._handlers || {}; win._handlers[ev] = fn; },
    requestAnimationFrame: (fn) => { fn(); return 1; },
    setTimeout,
    URLSearchParams, URL,
  };
  win.window = win;
  return { win, document, node };
}

function env_apply(nav, width) {
  nav.clientWidth = width;
  nav.owner_win && nav.owner_win.NAV.applyNarrow();
}
function run(width, height) {
  const env = makeEnv(width);
  for (const f of ['theme.js', 'i18n.js', 'nav.js']) {
    new Function('window','document','navigator','localStorage','location','history','URL','URLSearchParams','matchMedia','setInterval','clearInterval',
      fs.readFileSync(UI + '/' + f, 'utf8'))(
      env.win, env.document, env.win.navigator, env.win.localStorage, env.win.location,
      env.win.history, URL, URLSearchParams, env.win.matchMedia, setInterval, clearInterval);
  }
  env.document._ready();
  const nav = env.win.NAV.nav();
  nav.offsetHeight = height;   // 桩: 量不到真实布局, 给它一个两行高度
  nav.clientWidth = width;
  nav.owner_win = env.win;
  env.win.NAV.applyNarrow();
  return { env, nav };
}

let fail = 0;
const eq = (label, got, want) => {
  const ok = JSON.stringify(got) === JSON.stringify(want);
  if (!ok) fail++;
  console.log(`${ok ? 'ok  ' : 'FAIL'} ${label}: ${JSON.stringify(got)}${ok ? '' : ' want ' + JSON.stringify(want)}`);
};

// 桌面: 单行, 不加窄屏类
{
  const { env, nav } = run(1200, 44);
  eq('桌面不加 nav-narrow', nav.classList.contains('nav-narrow'), false);
  // 有 .page-shell: 内容滚在 shell 里, body 不再需要为顶栏留 padding
  eq('桌面不再给 body 加 padding', env.document.body.style.paddingTop || '', '');
}

// 手机: 两行
{
  const { env, nav } = run(390, 84);
  eq('手机加 nav-narrow', nav.classList.contains('nav-narrow'), true);
  eq('两行时也不给 body 加 padding', env.document.body.style.paddingTop || '', '');
  eq('阈值边界内 619 也算窄屏', run(619, 84).nav.classList.contains('nav-narrow'), true);
  eq('阈值 620 不算窄屏', run(620, 44).nav.classList.contains('nav-narrow'), false);
}

// 转屏/拖窗口: resize 后重新判定
{
  const { env, nav } = run(1200, 44);
  env.win.innerWidth = 390;
  nav.offsetHeight = 84;
  env.win._handlers['resize']();
  eq('缩小后切两行', nav.classList.contains('nav-narrow'), true);
  env.win.innerWidth = 1280;
  nav.offsetHeight = 44;
  env.win._handlers['resize']();
  eq('放大后回单行', nav.classList.contains('nav-narrow'), false);
  env.win.innerWidth = 390;
  nav.offsetHeight = 84;
  env.win._handlers['orientationchange']();
  eq('转屏同样重新判定', nav.classList.contains('nav-narrow'), true);
}

// 两档: 单行 (入口靠左, 控件靠右) -> 两行 (入口行居中)
{
  const { env, nav } = run(1600, 44);
  const items = nav.children.find(c => c.className === 'nav-items');
  const controls = nav.children.find(c => c.className === 'nav-controls');
  items.scrollWidth = 700;
  controls.offsetWidth = 240;
  const state = () => [nav.classList.contains('nav-collide'), nav.classList.contains('nav-narrow')];

  // avail = 宽 - 32; 单行要 700+240+6=946
  env_apply(nav, 1600);   // avail 1568
  eq('1600px: 单行', state(), [false, false]);

  nav.clientWidth = 1200; // avail 1168 > 946
  env_apply(nav, 1200);
  eq('1200px: 仍单行 (入口靠左)', state(), [false, false]);

  nav.clientWidth = 1100; // avail 1068
  env_apply(nav, 1100);
  eq('1100px: 仍单行', state(), [false, false]);

  nav.clientWidth = 940;  // avail 908 < 946
  env_apply(nav, 940);
  eq('940px: 单行放不下 -> 两行', state(), [true, false]);

  // 收窄到手机宽度: 变成窄屏两行 (图标在上)
  env.win.innerWidth = 390;
  nav.clientWidth = 390;
  nav.offsetHeight = 84;
  env.win._handlers['resize']();
  eq('390px -> 窄屏两行', state(), [false, true]);

  // 放大回去: 类都清掉 (量的是宽屏布局, 不会来回抖)
  env.win.innerWidth = 1600;
  nav.clientWidth = 1600;
  nav.offsetHeight = 44;
  env.win._handlers['resize']();
  eq('放大回单行', state(), [false, false]);
}

// 结构: 两行模式下 CSS 关键规则存在 (控件 order -1 排第一行, 导航项纵向排列)
{
  const { env } = run(390, 84);
  const css = env.document.head.children.map(c => c.textContent || '').join('');
  eq('控件排到第一行 (order:-1)', /\.topnav\.nav-narrow \.nav-controls\s*\{[^}]*order:\s*-1/.test(css), true);
  eq('顶栏改纵向排列', /\.topnav\.nav-narrow\s*\{[^}]*flex-direction:\s*column/.test(css), true);
  eq('导航项图标/文字纵向', /\.topnav\.nav-narrow \.nav-items a\s*\{[^}]*flex-direction:\s*column/.test(css), true);
  eq('两行时高度自适应', /\.topnav\.nav-narrow\s*\{[^}]*height:\s*auto/.test(css), true);
  // 宽屏单行: 入口靠左、控件靠右 (入口撑满中间, 控件贴右)
  eq('宽屏顶栏是 flex 单行', /\.topnav\s*\{[^}]*display:\s*flex/.test(css), true);
  eq('入口行靠左', /\.topnav \.nav-items\s*\{[^}]*justify-content:\s*flex-start/.test(css), true);
  eq('入口撑满中间、控件贴右', /\.topnav \.nav-items\s*\{[^}]*flex:\s*1 1 auto/.test(css) &&
     /\.topnav \.nav-controls\s*\{[^}]*flex:\s*0 0 auto/.test(css), true);
  // 两行 (桌面挤爆 / 窄屏): 入口行居中 (溢出时 safe 退回左对齐, 第一项仍可达)
  eq('桌面两行入口行居中', /\.topnav\.nav-collide \.nav-items\s*\{[^}]*justify-content:\s*safe center/.test(css), true);
  eq('窄屏入口行居中', /\.topnav\.nav-narrow \.nav-items\s*\{[^}]*justify-content:\s*safe center/.test(css), true);
  eq('不再有居左让位这一档', /\.nav-tight/.test(css), false);
  // 量导航自然宽度时要临时取消 flex 伸缩 (否则 flex:1 撑满会被当成"放不下")
  eq('量宽时临时不伸缩', /items\.style\.flex = '0 0 auto'/.test(require('fs').readFileSync(require('path').join(__dirname, '..', 'nav.js'), 'utf8')), true);
  eq('桌面两行也有控件置顶', /\.topnav\.nav-collide \.nav-controls\s*\{[^}]*order:\s*-1/.test(css), true);
  eq('桌面两行控件靠右自对齐 (无 width:100% 强制重排)',
     /\.topnav\.nav-collide \.nav-controls\s*\{[^}]*align-self:\s*flex-end/.test(css) &&
     !/\.topnav\.nav-collide \.nav-controls\s*\{[^}]*width:\s*100%/.test(css), true);
  eq('桌面两行保持图标内联', /\.topnav\.nav-collide \.nav-items a\s*\{[^}]*flex-direction:\s*column/.test(css), false);
}

// 原地测量: 已处于 nav-collide 时再次 applyNarrow() 不得先 remove('nav-collide')
{
  const { env, nav } = run(940, 84);
  const items = nav.children.find(c => c.className === 'nav-items');
  const controls = nav.children.find(c => c.className === 'nav-controls');
  items.scrollWidth = 700;
  controls.offsetWidth = 240;
  env_apply(nav, 940);
  eq('前置条件: 已处于 nav-collide', nav.classList.contains('nav-collide'), true);
  const removed = [];
  const origRemove = nav.classList.remove.bind(nav.classList);
  nav.classList.remove = (c) => { removed.push(c); return origRemove(c); };
  env_apply(nav, 940);
  eq('原地测量时不移除 nav-collide', removed.includes('nav-collide'), false);
  eq('测量后仍保持 nav-collide', nav.classList.contains('nav-collide'), true);
  nav.classList.remove = origRemove;
}

// 当前项在两行模式下仍会滚入视野
{
  const { env, nav } = run(1200, 44);
  env.win.innerWidth = 390;
  nav.offsetHeight = 84;
  const cur = nav.children[0].children.find(c => c.attrs && c.attrs['aria-current'] === 'page');
  cur._scroll.length = 0;
  env.win._handlers['resize']();
  eq('resize 后当前项滚入视野', cur._scroll.length > 0, true);
}


// 顶栏横向滚动 (桌面): 细滚动条 + 滚轮转横向 + 按住拖动
{
  const { env, nav } = run(1000, 44);
  const items = nav.children.find(c => c.className === 'nav-items');
  const css = nav._styleCss || (nav._styleCss = '');
  const sheet = (env.document.head.children || []).map(c => c.textContent || '').join('\n');
  eq('鼠标设备显示细滚动条', /@media \(hover: hover\) and \(pointer: fine\)[\s\S]*?.nav-items::-webkit-scrollbar \{ display: block/.test(sheet), true);
  eq('触屏仍隐藏滚动条', /\.topnav \.nav-items::-webkit-scrollbar \{ display: none/.test(sheet), true);
  eq('滚动条用细宽度', /scrollbar-width: thin/.test(sheet), true);

  // 监听是否挂上 (缺了后面就别崩, 直接算失败)
  eq('挂上滚轮监听', !!(items._handlers && items._handlers.wheel && items._handlers.wheel.length), true);
  eq('挂上拖动监听', !!(items._handlers && items._handlers.pointerdown && items._handlers.pointermove), true);

  // 滚轮: 竖向滚动量转成横向, 且不会滚动页面
  items.scrollWidth = 900; items.clientWidth = 600; items.scrollLeft = 0;
  let prevented = false;
  items._handlers.wheel[0]({ deltaX: 0, deltaY: 120, preventDefault() { prevented = true; } });
  eq('滚轮转横向', [items.scrollLeft, prevented], [120, true]);
  // 滚到底之后仍然不拦 (顶栏停在末尾, 页面不动)
  items.scrollLeft = 300;   // 已到末尾 (900-600)
  prevented = false;
  items._handlers.wheel[0]({ deltaX: 0, deltaY: 120, preventDefault() { prevented = true; } });
  eq('滚到底也不滚页面', prevented, true);

  // 没有溢出时不拦截 (页面正常滚)
  items.scrollWidth = 600;
  prevented = false;
  const before = items.scrollLeft;
  items._handlers.wheel[0]({ deltaX: 0, deltaY: 120, preventDefault() { prevented = true; } });
  eq('不溢出时不抢滚轮', [items.scrollLeft, prevented], [before, false]);

  // 拖动: 按下 + 移动 > 4px -> 反向滚动, 并吞掉随后的 click
  items.scrollWidth = 900;
  items.scrollLeft = 0;
  items._handlers.pointerdown[0]({ pointerType: 'mouse', button: 0, clientX: 300, pointerId: 1 });
  items._handlers.pointermove[0]({ clientX: 220, pointerId: 1 });
  eq('拖动改变 scrollLeft', items.scrollLeft, 80);
  eq('拖动时加 nav-dragging', items.classList.contains('nav-dragging'), true);
  let clicked = false;
  const swallow = { preventDefault() { clicked = true; }, stopPropagation() {} };
  items._handlers.pointerup[0]({ pointerId: 1 });
  eq('拖动结束去掉 nav-dragging', items.classList.contains('nav-dragging'), false);
  // 注册的捕获阶段 click 会吞掉这次点击
  const cap = items._capture && items._capture.click && items._capture.click[0];
  if (cap) cap(swallow);
  eq('拖动后吞掉 click', clicked, true);

  // 手指 (pointerType=touch) 不接管, 交给原生滚动
  items.scrollLeft = 0;
  items._handlers.pointerdown[0]({ pointerType: 'touch', button: 0, clientX: 300, pointerId: 2 });
  items._handlers.pointermove[0]({ clientX: 200, pointerId: 2 });
  eq('触屏不接管拖动', items.scrollLeft, 0);
}


// 页面内容独立滚动: #main 被包进 .page-shell, 滚动条从顶栏下沿开始
{
  const { env, nav } = run(1200, 44);
  const shell = env.document.body.children.find(c => c.className === 'page-shell');
  eq('建立 .page-shell', !!shell, true);
  eq('#main 搬进 shell', !!(shell && shell.children.find(c => c.id === 'main')), true);
  eq('暴露 PAGE_SHELL', !!shell && env.win.PAGE_SHELL === shell, true);
  const css = (env.document.head.children || []).map(c => c.textContent || '').join('\n');
  eq('shell 固定在顶栏下方并自己滚',
     /\.page-shell \{[^}]*position: fixed[^}]*top: var\(--nav-h/.test(css) &&
     /\.page-shell \{[^}]*overflow-y: auto/.test(css), true);
  eq('body 不再滚', /body \{ overflow: hidden; \}/.test(css), true);
}

// 异步宽度变化后重算是否切两行: uptime 出现、load/pageshow、ResizeObserver
{
  const { env, nav } = run(980, 44);
  const items = nav.children.find(c => c.className === 'nav-items');
  const controls = nav.children.find(c => c.className === 'nav-controls');
  const status = controls.children.find(c => c.className === 'nav-status');
  const up = status.children.find(c => c.className === 'nav-uptime');
  const origGet = env.document.getElementById;
  env.document.getElementById = (id) => (id === 'navUptime' ? up : origGet(id));

  // 首帧放得下: avail=948, needRow=700+240+6=946
  items.scrollWidth = 700;
  controls.offsetWidth = 240;
  env_apply(nav, 980);
  eq('uptime 出现前保持单行', nav.classList.contains('nav-collide'), false);

  // /api/status 返回后 uptime 显示, 右侧变宽 -> 自动切两行
  controls.offsetWidth = 290;
  env.win.NAV.setStartedAt(Math.floor(Date.now() / 1000) - 3600);
  eq('uptime 出现后自动切两行', nav.classList.contains('nav-collide'), true);

  // load 与 pageshow 监听均已注册, 且窗口收窄时重新判定
  eq('注册了 load 与 pageshow 监听',
     [typeof env.win._handlers['load'], typeof env.win._handlers['pageshow']],
     ['function', 'function']);
  controls.offsetWidth = 240;
  env_apply(nav, 1200);
  eq('恢复宽屏回单行', nav.classList.contains('nav-collide'), false);
  nav.clientWidth = 900;
  env.win._handlers['pageshow']();
  eq('pageshow 后按新宽度切两行', nav.classList.contains('nav-collide'), true);
}

{
  // ResizeObserver: 监听 navEl 与 .nav-status, 仅在宽度真实变化时重算
  const env = makeEnv(1000);
  let roCb = null;
  const observed = [];
  env.win.ResizeObserver = class {
    constructor(cb) { roCb = cb; }
    observe(target) { observed.push(target); }
  };
  for (const f of ['theme.js', 'i18n.js', 'nav.js']) {
    new Function('window','document','navigator','localStorage','location','history','URL','URLSearchParams','matchMedia','setInterval','clearInterval',
      fs.readFileSync(UI + '/' + f, 'utf8'))(
      env.win, env.document, env.win.navigator, env.win.localStorage, env.win.location,
      env.win.history, URL, URLSearchParams, env.win.matchMedia, setInterval, clearInterval);
  }
  env.document._ready();
  const nav = env.win.NAV.nav();
  const items = nav.children.find(c => c.className === 'nav-items');
  const controls = nav.children.find(c => c.className === 'nav-controls');
  const status = controls.children.find(c => c.className === 'nav-status');
  eq('ResizeObserver 监听 navEl 与 .nav-status',
     observed.length === 2 && observed[0] === nav && observed[1] === status, true);
  items.scrollWidth = 700;
  controls.offsetWidth = 240;
  nav.clientWidth = 980;
  env.win.NAV.applyNarrow();
  eq('初始单行 (RO)', nav.classList.contains('nav-collide'), false);
  // 宽度没变 -> 不重复触发
  let rafCalls = 0;
  const origRaf = env.win.requestAnimationFrame;
  env.win.requestAnimationFrame = (fn) => { rafCalls++; fn(); return 1; };
  roCb();
  eq('宽度未变时 ResizeObserver 不重算', rafCalls, 0);
  // .nav-status 变宽 -> 触发重算并切两行
  status.offsetWidth = 120;
  controls.offsetWidth = 300;
  roCb();
  eq('status 变宽时 ResizeObserver 触发重算并切两行',
     [rafCalls, nav.classList.contains('nav-collide')], [1, true]);
  env.win.requestAnimationFrame = origRaf;
}

{
  // 首帧防闪烁: /api/status 尚未返回时按 "已连接 + 缓存/占位时长" 预估宽度,
  // 首次 applyNarrow() 直接进两行, 并还原 statusText/navUptime 初始状态。
  const store = {};
  const env = makeEnv(980);
  env.win.localStorage = {
    getItem: k => (k in store ? store[k] : null),
    setItem: (k, v) => { store[k] = String(v); },
  };
  for (const f of ['theme.js', 'i18n.js', 'nav.js']) {
    new Function('window','document','navigator','localStorage','location','history','URL','URLSearchParams','matchMedia','setInterval','clearInterval',
      fs.readFileSync(UI + '/' + f, 'utf8'))(
      env.win, env.document, env.win.navigator, env.win.localStorage, env.win.location,
      env.win.history, URL, URLSearchParams, env.win.matchMedia, setInterval, clearInterval);
  }
  env.document._ready();
  const nav = env.win.NAV.nav();
  const items = nav.children.find(c => c.className === 'nav-items');
  const controls = nav.children.find(c => c.className === 'nav-controls');
  const status = controls.children.find(c => c.className === 'nav-status');
  const statusText = status.children.find(c => c.id === 'statusText');
  const up = status.children.find(c => c.className === 'nav-uptime');
  const origGet = env.document.getElementById;
  env.document.getElementById = (id) => (id === 'navUptime' ? up : origGet(id));

  const seenUptimeTexts = [];
  items.scrollWidth = 700;
  nav.clientWidth = 980;   // avail=948; 未显示时长时 700+240+6=946 (单行), 预估时长时 700+290+6=996 (两行)
  Object.defineProperty(controls, 'offsetWidth', {
    configurable: true,
    get() {
      if (!up.hidden) {
        seenUptimeTexts.push(up.textContent);
        return up.textContent === '12d4h' ? 310 : 290;
      }
      return 240;
    },
  });

  env.win.NAV.applyNarrow();
  eq('首帧未返回 status 时直接判为两行 (无单行闪烁)', nav.classList.contains('nav-collide'), true);
  eq('首帧预估使用默认占位时长 23h59m', seenUptimeTexts[0], '23h59m');
  eq('测量后立刻还原 uptime 隐藏与状态文案',
     [up.hidden, up.textContent, statusText.textContent],
     [true, '', env.win.I18N.t('status.checking')]);

  // 预存缓存时长时, 首帧预估优先使用缓存值
  seenUptimeTexts.length = 0;
  store['dae.navUptime'] = '12d4h';
  env.win.NAV.applyNarrow();
  eq('有缓存时长时首帧预估使用缓存值', seenUptimeTexts[0], '12d4h');
  eq('缓存时长预估后仍为两行', nav.classList.contains('nav-collide'), true);

  // setStartedAt 会把真实 uptime 写入缓存并保持两行
  env.win.NAV.setStartedAt(Math.floor(Date.now() / 1000) - (3 * 3600 + 25 * 60));
  eq('setStartedAt 持久化时长提示', store['dae.navUptime'], '3h25m');
  eq('状态返回后仍保持两行不回抖', nav.classList.contains('nav-collide'), true);
}

console.log(fail ? 'FAIL' : 'ok   全部通过');
process.exit(fail ? 1 : 0);
