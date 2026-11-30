// nav.js 窄屏布局: 视口宽度决定顶栏是否拆两行; 两行时导航项图标/文字上下排列
const path = require('path');
const fs = require('fs');
const UI = path.join(__dirname, '..');

function makeEnv(width) {
  function node(tag) {
    const n = {
      tagName: tag, children: [], attrs: {}, _text: '', className: '', id: '', hidden: false,
      style: {}, offsetHeight: 0, _scroll: [], scrollWidth: 0, offsetWidth: 0, clientWidth: 0,
      setAttribute(k, v) { this.attrs[k] = v; },
      getAttribute(k) { return this.attrs[k]; },
      appendChild(c) { this.children.push(c); return c; },
      insertBefore(c) { this.children.unshift(c); return c; },
      set textContent(v) { this._text = v; }, get textContent() { return this._text; },
      scrollIntoView(o) { this._scroll.push(o || {}); },
      classList: {
        _s: new Set(),
        add(c) { this._s.add(c); },
        remove(c) { this._s.delete(c); },
        contains(c) { return this._s.has(c); },
        toggle(c, on) { const v = on === undefined ? !this._s.has(c) : !!on; v ? this._s.add(c) : this._s.delete(c); return v; },
      },
      addEventListener(_, fn) { this._click = fn; },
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
  const document = {
    title: '', head, body,
    documentElement: { style: {}, clientWidth: width, setAttribute() {}, classList: { add() {} } },
    createElement: node,
    getElementById: () => null,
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
  eq('桌面 body padding 按单行高度', env.document.body.style.paddingTop, '56px');
}

// 手机: 两行
{
  const { env, nav } = run(390, 84);
  eq('手机加 nav-narrow', nav.classList.contains('nav-narrow'), true);
  eq('两行时 body padding 用实测高度', env.document.body.style.paddingTop, '96px');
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

// 三档: 居中 -> 居左让位 -> 两行 (窗口缩小时按这个顺序退化)
{
  const { env, nav } = run(1600, 44);
  const items = nav.children.find(c => c.className === 'nav-items');
  const controls = nav.children.find(c => c.className === 'nav-controls');
  items.scrollWidth = 700;
  controls.offsetWidth = 240;
  const state = () => [nav.classList.contains('nav-tight'), nav.classList.contains('nav-collide'), nav.classList.contains('nav-narrow')];

  // avail = 宽 - 32; 居中要 700+480+12=1192; 单行要 700+240+6=946
  env_apply(nav, 1600);   // avail 1568
  eq('1600px: 居中', state(), [false, false, false]);

  nav.clientWidth = 1200; // avail 1168 < 1192, 但 > 946
  env_apply(nav, 1200);
  eq('1200px: 居中放不下 -> 居左让位', state(), [true, false, false]);

  nav.clientWidth = 1100; // avail 1068
  env_apply(nav, 1100);
  eq('1100px: 还是居左', state(), [true, false, false]);

  nav.clientWidth = 940;  // avail 908 < 946
  env_apply(nav, 940);
  eq('940px: 单行放不下 -> 两行', state(), [false, true, false]);

  // 收窄到手机宽度: 变成窄屏两行 (图标在上)
  env.win.innerWidth = 390;
  nav.clientWidth = 390;
  nav.offsetHeight = 84;
  env.win._handlers['resize']();
  eq('390px -> 窄屏两行', state(), [false, false, true]);

  // 放大回去: 类都清掉 (量的是宽屏布局, 不会来回抖)
  env.win.innerWidth = 1600;
  nav.clientWidth = 1600;
  nav.offsetHeight = 44;
  env.win._handlers['resize']();
  eq('放大回居中', state(), [false, false, false]);
}

// 结构: 两行模式下 CSS 关键规则存在 (控件 order -1 排第一行, 导航项纵向排列)
{
  const { env } = run(390, 84);
  const css = env.document.head.children.map(c => c.textContent || '').join('');
  eq('控件排到第一行 (order:-1)', /\.topnav\.nav-narrow \.nav-controls\s*\{[^}]*order:\s*-1/.test(css), true);
  eq('顶栏改纵向排列', /\.topnav\.nav-narrow\s*\{[^}]*flex-direction:\s*column/.test(css), true);
  eq('导航项图标/文字纵向', /\.topnav\.nav-narrow \.nav-items a\s*\{[^}]*flex-direction:\s*column/.test(css), true);
  eq('两行时高度自适应', /\.topnav\.nav-narrow\s*\{[^}]*height:\s*auto/.test(css), true);
  // 宽屏: 三列 grid, 两侧等宽 -> 导航在整条顶栏里几何居中
  eq('宽屏顶栏是 grid', /\.topnav\s*\{[^}]*display:\s*grid/.test(css), true);
  eq('两侧等宽 (1fr)', /\.topnav\s*\{[^}]*grid-template-columns:\s*minmax\(0, 1fr\) auto minmax\(0, 1fr\)/.test(css), true);
  eq('导航在中间列且居中', /\.topnav \.nav-items\s*\{[^}]*grid-column:\s*2[^}]*justify-self:\s*center/.test(css), true);
  // 桌面两行: 控件排第一行, 标签仍是图标+文字同一行 (不套 .nav-narrow 的紧凑样式)
  eq('居左让位是单行且左对齐', /\.topnav\.nav-tight\s*\{[^}]*display:\s*flex/.test(css) &&
     /\.topnav\.nav-tight \.nav-items\s*\{[^}]*justify-content:\s*flex-start/.test(css), true);
  // 居左时导航撑满控件左侧的空间, 控件仍然贴右 (不能跟着导航往左跑)
  eq('居左时控件仍靠右', /\.topnav\.nav-tight \.nav-items\s*\{[^}]*flex:\s*1 1 auto/.test(css) &&
     /\.topnav\.nav-tight \.nav-controls\s*\{[^}]*flex:\s*0 0 auto/.test(css), true);
  eq('桌面两行也有控件置顶', /\.topnav\.nav-collide \.nav-controls\s*\{[^}]*order:\s*-1/.test(css), true);
  eq('桌面两行保持图标内联', /\.topnav\.nav-collide \.nav-items a\s*\{[^}]*flex-direction:\s*column/.test(css), false);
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

console.log(fail ? 'FAIL' : 'ok   全部通过');
process.exit(fail ? 1 : 0);
