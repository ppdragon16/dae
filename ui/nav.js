// SPDX-License-Identifier: AGPL-3.0-only
//
// 顶部导航: 每个页面都注入同一条粘性标签栏, 让面板之间可以直接跳转,
// 不用先回总览. 与 api.js / i18n.js / theme.js 同级, 页面只需引入这一行.
//
// 设计要点:
//   - 固定定位, 不参与各页 body 的 flex 居中布局, 所以 560px 与 1600px 宽的
//     页面都不受影响; body 用内联 padding-top 给导航让位.
//   - 链接统一带上 ?lang= / ?theme= (走 I18N/THEME 的 with* 助手), 否则从
//     带参数的页面跳走会掉回 localStorage 里的偏好.
//   - 标签文案复用 i18n 的 tile.*.name, 不新增一套词条; 元素同时带 data-i18n,
//     切换语言时现有的 applyI18n(document) 会把它们一起刷新.
//   - 窄屏横向滚动, 当前项自动滚入视野.
(function (global) {
  'use strict';

  // 尽早应用主题背景色, 避免深色模式下 <body> 解析前闪一下白底;
  // 不再用异步 nav-ready 隐藏整页 (那会破坏浏览器原生 Paint Holding, 导致刷新时黑屏闪一下)。
  if (typeof document !== 'undefined' && document.head && document.createElement) {
    var bgStyle = document.createElement('style');
    bgStyle.id = 'topnav-bg';
    bgStyle.textContent = 'html { background-color: var(--bg-color); }';
    document.head.appendChild(bgStyle);
  }

  // 顺序: 总览 → 配置 → 日志 → 原始日志 → 拨号器 → 流量 → 连接 → 重定向 → 静态 DNS → 缓冲池.
  var NAV = [
    { href: 'index.html',       icon: '🏠', nameKey: 'nav.overview' },
    { href: 'dae_conf.html',    icon: '⚙️', nameKey: 'tile.conf.name' },
    { href: 'dae_log.html',     icon: '📋', nameKey: 'tile.log.name' },
    { href: 'dae_dns.html',     icon: '🌐', nameKey: 'tile.dns.name' },
    { href: 'dae_dialer.html',  icon: '📡', nameKey: 'tile.dialer.name' },
    { href: 'dae_traffic.html', icon: '📈', nameKey: 'tile.traffic.name' },
    { href: 'dae_conn.html',    icon: '🔗', nameKey: 'tile.conn.name' },
    { href: 'dae_buffer.html',  icon: '🧺', nameKey: 'tile.buffer.name' }
  ];

  var ORDER_KEY = 'dae.navOrder';
  var UPTIME_HINT_KEY = 'dae.navUptime';
  var STATUS_CACHE_KEY = 'dae.navStatus';
  var STATUS_CACHE_TTL_MS = 60000;
  var HEIGHT = 44;
  // 窄屏阈值: 手机竖屏的 CSS 宽度多在 360~430, 620 以下顶栏分两行。
  // 桌面宽度下若导航与右侧控件会撞上, 也分两行 (见 applyNarrow)。
  var NARROW_MAX = 620;
  var navEl = null;
  var navItemsEl = null;
  var navControlsEl = null;
  var navStatusEl = null;
  var navDotEl = null;
  var navStatusTextEl = null;
  var navUptimeEl = null;
  var cachedUptimeHint = '';
  var lastNavW = 0;
  var lastStatusW = 0;
  var lastControlsW = 0;
  var lastNavH = 0;
  var shellEl = null;   // 承载 #main 的滚动容器 (见 mountShell)

  function readStatusCache() {
    var ss = global.sessionStorage;
    if (!ss || !ss.getItem) return null;
    try {
      var raw = ss.getItem(STATUS_CACHE_KEY);
      if (!raw) return null;
      var d = JSON.parse(raw);
      if (!d || d.state !== 'ok' || typeof d.ts !== 'number') return null;
      var age = Date.now() - d.ts;
      if (age < -5000 || age > STATUS_CACHE_TTL_MS) return null;
      return {
        state: 'ok',
        startedAt: Number(d.startedAt) || 0,
        logBlocked: !!d.logBlocked
      };
    } catch (_) {
      return null;
    }
  }

  function saveStatusCache(started, blocked) {
    var ss = global.sessionStorage;
    if (!ss || !ss.setItem) return;
    try {
      ss.setItem(STATUS_CACHE_KEY, JSON.stringify({
        state: 'ok',
        startedAt: started || 0,
        logBlocked: !!blocked,
        ts: Date.now()
      }));
    } catch (_) {}
  }

  function clearStatusCache() {
    var ss = global.sessionStorage;
    if (!ss) return;
    try {
      if (ss.removeItem) ss.removeItem(STATUS_CACHE_KEY);
      else if (ss.setItem) ss.setItem(STATUS_CACHE_KEY, '');
    } catch (_) {}
  }

  function setStatusText(el, text, key) {
    if (!el) return;
    el.textContent = text;
    if (key && el.setAttribute) el.setAttribute('data-i18n', key);
    else if (el.removeAttribute) el.removeAttribute('data-i18n');
  }

  function readUptimeHint() {
    if (typeof localStorage !== 'undefined' && localStorage && localStorage.getItem) {
      try {
        var v = localStorage.getItem(UPTIME_HINT_KEY);
        if (typeof v === 'string' && v && v.length <= 16) return v;
      } catch (_) {}
    }
    return '23h59m';
  }

  function saveUptimeHint(txt) {
    if (!txt || txt === cachedUptimeHint) return;
    cachedUptimeHint = txt;
    if (typeof localStorage !== 'undefined' && localStorage && localStorage.setItem) {
      try { localStorage.setItem(UPTIME_HINT_KEY, txt); } catch (_) {}
    }
  }

  // 读取保存的顶栏顺序: 只保留已知 href (去重), 新增加的入口自动补在末尾;
  // 不修改默认 NAV 数组, 方便与默认顺序比对和 resetOrder().
  function orderedNav() {
    var saved = null;
    if (typeof localStorage !== 'undefined' && localStorage) {
      try { saved = JSON.parse(localStorage.getItem(ORDER_KEY) || 'null'); } catch (_) { saved = null; }
    }
    if (!Array.isArray(saved) || !saved.length) return NAV.slice();
    var byHref = {};
    for (var i = 0; i < NAV.length; i++) byHref[NAV[i].href] = NAV[i];
    var out = [];
    var seen = {};
    for (var j = 0; j < saved.length; j++) {
      var h = saved[j];
      if (typeof h !== 'string' || seen[h] || !byHref[h]) continue;
      seen[h] = true;
      out.push(byHref[h]);
    }
    for (var k = 0; k < NAV.length; k++) {
      if (!seen[NAV[k].href]) out.push(NAV[k]);
    }
    return out;
  }

  function navLinks(items) {
    var out = [];
    var kids = (items && items.children) || [];
    for (var i = 0; i < kids.length; i++) {
      var c = kids[i];
      if (c && c.getAttribute && c.getAttribute('data-nav')) out.push(c);
    }
    return out;
  }

  function currentOrder(items) {
    return navLinks(items).map(function (a) { return a.getAttribute('data-nav'); });
  }

  function isDefaultOrder(order) {
    if (!order || order.length !== NAV.length) return false;
    for (var i = 0; i < NAV.length; i++) {
      if (order[i] !== NAV[i].href) return false;
    }
    return true;
  }

  function clearSavedOrder() {
    if (typeof localStorage === 'undefined' || !localStorage) return;
    try {
      if (localStorage.removeItem) localStorage.removeItem(ORDER_KEY);
      else localStorage.setItem(ORDER_KEY, '');
    } catch (_) {}
  }

  function saveOrder(items) {
    if (typeof localStorage === 'undefined' || !localStorage) return;
    var order = currentOrder(items);
    if (isDefaultOrder(order)) {
      clearSavedOrder();
      return;
    }
    try { localStorage.setItem(ORDER_KEY, JSON.stringify(order)); } catch (_) {}
  }

  function applySavedOrder(items) {
    if (!items) return;
    var byHref = {};
    var links = navLinks(items);
    for (var i = 0; i < links.length; i++) byHref[links[i].getAttribute('data-nav')] = links[i];
    var list = orderedNav();
    for (var j = 0; j < list.length; j++) {
      var el = byHref[list[j].href];
      if (el) items.appendChild(el);
    }
  }

  function resetOrder() {
    clearSavedOrder();
    if (navItemsEl) applySavedOrder(navItemsEl);
  }

  function t(key, vars) {
    // 转发 vars: '启动于 {time}' 这类带占位符的文案靠它替换
    return typeof global.t === 'function' ? global.t(key, vars) : key;
  }

  // 当前页: 比较 pathname 的最后一段. /ui/ 与 /ui/index.html 都算总览.

  function currentHref() {
    var path = (global.location && global.location.pathname) || '';
    var base = path.substring(path.lastIndexOf('/') + 1).toLowerCase();
    if (base === '' || base === 'index.html') return 'index.html';
    return base;
  }

  // 带 ?lang= / ?theme= 的链接
  function decorate(href) {
    var out = href;
    if (global.THEME && global.THEME.withTheme) out = global.THEME.withTheme(out);
    if (global.I18N && global.I18N.withLang) out = global.I18N.withLang(out);
    return out;
  }

  // 视口宽度: 运行时判断而不是纯 CSS 媒体查询, 因为导航是 JS 注入的,
  // 且两行模式需要同步调整给导航让位的 body padding。
  function isNarrow() {
    var w = (global.innerWidth || 0) ||
      (document.documentElement && document.documentElement.clientWidth) || 0;
    return w > 0 && w < NARROW_MAX;
  }

  // 量一次"宽屏布局下"的横向需求:
  //   single:  导航 + 控件放得下 -> 单行 (入口靠左, 控件靠右)
  //   twoRows: 连单行都放不下 -> 分两行 (入口行居中)
  function measureWide() {
    var items = null, controls = null;
    for (var i = 0; i < navEl.children.length; i++) {
      var c = navEl.children[i];
      if ((c.classList && c.classList.contains && c.classList.contains('nav-items')) || c.className === 'nav-items') items = c;
      else if ((c.classList && c.classList.contains && c.classList.contains('nav-controls')) || c.className === 'nav-controls') controls = c;
    }
    // 量导航内容的自然宽度: 单行布局里 .nav-items 是 flex:1 1 auto (会撑满),
    // 两行布局里则是 width:100%, 直接读 scrollWidth 都会拿到容器宽度 -> 误判"放不下".
    // 量的时候临时让它按内容收缩 (不摘掉 .nav-collide, 避免顶栏瞬间塌回单行闪一下).
    var prevFlex = items && items.style ? items.style.flex : '';
    var prevWidth = items && items.style ? items.style.width : '';
    var prevAlign = items && items.style ? items.style.alignSelf : '';
    if (items && items.style) {
      items.style.flex = '0 0 auto';
      items.style.width = 'auto';
      items.style.alignSelf = 'flex-start';
    }
    var itemsW = (items && items.scrollWidth) || 0;
    var controlsW = (controls && controls.offsetWidth) || 0;
    // 首帧 /api/status 尚未返回时, 先按 "已连接 + 缓存时长(或 23h59m)" 同步量一次宽度再立刻还原,
    // 让窄桌面在首次渲染就直接进两行, 避免先闪一下单行再重排。
    if (!startedAt && !lastState && controls && navUptimeEl && navUptimeEl.hidden) {
      var prevText = navStatusTextEl ? navStatusTextEl.textContent : '';
      if (navStatusTextEl) navStatusTextEl.textContent = t('status.connected');
      navUptimeEl.hidden = false;
      navUptimeEl.textContent = readUptimeHint();
      var projectedW = controls.offsetWidth || 0;
      if (projectedW > controlsW) controlsW = projectedW;
      navUptimeEl.hidden = true;
      navUptimeEl.textContent = '';
      if (navStatusTextEl) navStatusTextEl.textContent = prevText;
    }
    if (items && items.style) {
      items.style.flex = prevFlex || '';
      items.style.width = prevWidth || '';
      items.style.alignSelf = prevAlign || '';
    }
    var avail = (navEl.clientWidth || 0) - 20 /* 左右 padding */ - 12 /* 两个 6px gap */;
    return {
      avail: avail,
      needRow: itemsW + controlsW + 6,
      controlsW: controlsW
    };
  }

  // 应用布局; 返回是否处于两行状态。
  function applyNarrow() {
    if (!navEl) return false;

    var narrow = isNarrow();
    var m = null;
    var twoRows = false;
    if (narrow) {
      navEl.classList.toggle('nav-narrow', true);
      navEl.classList.toggle('nav-collide', false);
    } else {
      // 只摘掉 nav-narrow, 保留 nav-collide 并原地测量自然宽度, 避免每次重算都把两行闪回单行
      navEl.classList.remove('nav-narrow');
      m = measureWide();
      twoRows = m.avail > 0 && m.needRow > m.avail;
      navEl.classList.toggle('nav-collide', twoRows);
    }

    // 固定定位的导航不参与页面流。有 .page-shell 时内容滚在 shell 里, shell 顶端
    // 已经在顶栏下方, 所以只需要 --nav-h (给 shell 的 top 用); 没有 shell 的旧结构
    // 仍靠 body 的 padding-top 让位。
    var rows = narrow || twoRows;
    var h = navEl.offsetHeight || (rows ? HEIGHT * 2 : HEIGHT);
    if (shellEl) {
      document.body.style.paddingTop = '';
      if (document.body.style.removeProperty) document.body.style.removeProperty('padding-top');
    } else {
      document.body.style.paddingTop = (h + 12) + 'px';
    }
    if (h !== lastNavH) {
      publishNavHeight(h);
      lastNavH = h;
    }
    lastNavW = navEl.clientWidth || 0;
    lastStatusW = (navStatusEl && navStatusEl.offsetWidth) || 0;
    lastControlsW = (m ? m.controlsW : 0) || ((navControlsEl && navControlsEl.offsetWidth) || 0);
    return rows;
  }

  // 顶栏高度对外可用: 页面的 sticky 元素要钉在它下面 (top: var(--nav-h))。
  // 单行/两行模式切换时同步更新, 否则吸顶元素会压住导航或留一条缝。
  function publishNavHeight(h) {
    var root = document.documentElement;
    if (!root || !root.style) return;
    var value = (h || 0) + 'px';
    if (typeof root.style.setProperty === 'function') root.style.setProperty('--nav-h', value);
    else root.style['--nav-h'] = value;
    if (document.body && document.body.style) document.body.style['--nav-h'] = value;
  }

  // 把 #main 包进固定定位的滚动容器: 这样页面滚动条从顶栏下沿开始, 顶栏本身
  // 不再被滚动条压住。body 保留原来的 padding, 由 shell 继承 (padding: inherit),
  // 所以各页面的留白不用改。
  function mountShell() {
    if (shellEl) return shellEl;
    var main = document.getElementById ? document.getElementById('main') : null;
    if (!main || !main.parentNode) return null;
    var shell = document.createElement('div');
    shell.className = 'page-shell';
    shell.id = 'page-shell';
    main.parentNode.insertBefore(shell, main);
    shell.appendChild(main);
    shellEl = shell;
    global.PAGE_SHELL = shell;   // 页面里按"内容可视高度"算尺寸时用
    return shell;
  }

  // 把 shell 的可视高度暴露成 --shell-h, 页面里按视口算高度的规则可以用它
  function syncShellHeight() {
    if (!shellEl) return;
    var root = document.documentElement;
    var h = (shellEl.clientHeight || 0);
    if (!h) return;
    if (typeof root.style.setProperty === 'function') root.style.setProperty('--shell-h', h + 'px');
    else root.style['--shell-h'] = h + 'px';
  }

  function injectStyle() {
    if (document.getElementById('topnav-style')) return;
    var css = ''
      // 视口滚动条的轨道永远覆盖整个窗口高度 —— 想让滚动条"从顶栏下方开始",
      // 只能把页面内容做成自己的滚动容器: #main 移进 .page-shell, shell 固定在
      // 顶栏下方、自己滚, body 不再滚。
      + 'html, body { height: 100%; }'
      + 'body { overflow: hidden; }'
      + '.page-shell {'
      + '  position: fixed; top: var(--nav-h, 44px); left: 0; right: 0; bottom: 0;'
      + '  overflow-y: auto; overflow-x: hidden;'
      + '  display: flex; justify-content: center; align-items: flex-start;'
      + '  padding: inherit; box-sizing: border-box;'
      + '  -webkit-overflow-scrolling: touch;'
      + '}'
      + '.topnav {'
      + '  position: fixed; top: 0; left: 0; right: 0; z-index: 200;'
      // 单行: 入口靠左、右侧控件靠右 (入口撑满中间, 控件贴进右边缘)
      + '  display: flex; align-items: center; gap: 6px;'
      + '  height: ' + HEIGHT + 'px; padding: 0 10px;'
      + '  background: var(--card-bg);'
      + '  box-shadow: inset 0 -1px 0 var(--divider-color);'
      + '}'
      + '.topnav .nav-items a.nav-blocked { opacity: .45; }'
      + '.topnav .nav-items {'
      + '  flex: 1 1 auto;'
      + '  display: flex; align-items: center; gap: 2px;'
      + '  min-width: 0; max-width: 100%;'
      + '  justify-content: flex-start;'
      + '  overflow-x: auto; overflow-y: hidden;'
      + '  touch-action: pan-x;'
      + '  -webkit-overflow-scrolling: touch; scrollbar-width: none;'
      + '}'
      + '.topnav .nav-items::-webkit-scrollbar { display: none; }'
      // 鼠标设备: 顶栏放不下时要能滚 —— 细滚动条 + 滚轮转横向 + 按住拖动,
      // 触屏维持原样 (手指拖 + 隐藏滚动条)。
      + '@media (hover: hover) and (pointer: fine) {'
      + '  .topnav .nav-items { scrollbar-width: thin; scrollbar-color: var(--divider-color) transparent; }'
      + '  .topnav .nav-items::-webkit-scrollbar { display: block; height: 6px; }'
      + '  .topnav .nav-items::-webkit-scrollbar-thumb { background: var(--divider-color); border-radius: 3px; }'
      + '  .topnav .nav-items::-webkit-scrollbar-track { background: transparent; }'
      + '  .topnav .nav-items.nav-dragging { cursor: grabbing; user-select: none; }'
      + '}'
      + '.topnav .nav-items.nav-dragging a { pointer-events: none; }'
      + '.topnav .nav-items.nav-reordering { cursor: grabbing; user-select: none; -webkit-user-select: none; touch-action: none; }'
      + '.topnav .nav-items.nav-reordering a { cursor: grabbing; }'
      + '.topnav .nav-items a.nav-tab-dragging {'
      + '  position: relative; z-index: 2; opacity: .92;'
      + '  background: var(--row-hover);'
      + '  box-shadow: 0 2px 6px rgba(0, 0, 0, .22);'
      + '  outline: 1.5px dashed var(--primary-color); outline-offset: -1.5px;'
      + '}'
      + '.topnav .nav-items a[aria-current="page"].nav-tab-dragging {'
      + '  background: var(--primary-color); outline-color: #fff;'
      + '}'
      + '.topnav .nav-controls {'
      + '  flex: 0 0 auto;'
      + '  display: flex; align-items: center; gap: 6px; min-width: 0;'
      + '}'
      // 连单行都放不下 (导航 + 控件超过可用宽度): 才分两行, 入口行居中。
      // 这是桌面宽度下的两行, 标签保持图标+文字同一行, 只有窄屏才换成图标在上。
      // 这是桌面宽度下的两行, 标签保持图标+文字同一行, 只有窄屏才换成图标在上。
      + '.topnav.nav-collide {'
      + '  display: flex; flex-direction: column; align-items: stretch;'
      + '  height: auto; padding: 4px 10px 0; gap: 2px;'
      + '}'
      + '.topnav.nav-collide .nav-controls {'
      + '  order: -1; align-self: flex-end;'
      + '}'
      + '.topnav.nav-collide .nav-items { width: 100%; justify-content: safe center; padding-bottom: 2px; }'
      + '.nav-seg { display: inline-flex; border: 1px solid var(--divider-color); border-radius: 7px; overflow: hidden; }'
      + '.nav-seg button {'
      + '  font: inherit; font-size: 11.5px; font-weight: 600; line-height: 1.4;'
      + '  padding: 3px 7px; border: none; background: var(--card-bg); color: var(--grey); cursor: pointer;'
      + '}'
      + '.nav-seg button:hover { color: var(--text-color); }'
      + '.nav-seg button.on { background: var(--primary-color); color: #fff; }'
      + '.topnav a {'
      + '  display: inline-flex; align-items: center; gap: 5px;'
      + '  flex: 0 0 auto; padding: 5px 10px; border-radius: 8px;'
      + '  font-size: 12.5px; color: var(--grey); text-decoration: none;'
      + '  white-space: nowrap;'
      + '  user-select: none; -webkit-user-select: none; -webkit-touch-callout: none;'
      + '}'
      + '.topnav a:hover { background: var(--row-hover); color: var(--text-color); }'
      + '.topnav a:focus-visible { outline: 2px solid var(--primary-color); outline-offset: 1px; }'
      + '.topnav a[hidden] { display: none; }'
      + '.topnav a[aria-current="page"] {'
      + '  background: var(--primary-color); color: #fff; font-weight: 600;'
      + '}'
      + '.topnav .nav-icon { font-size: 13px; line-height: 1; }'
      + '.sr-only { position: absolute; width: 1px; height: 1px; padding: 0; margin: -1px;'
      + '  overflow: hidden; clip: rect(0 0 0 0); white-space: nowrap; border: 0; }'
      + '.nav-status { display: inline-flex; align-items: center; gap: 6px; font-size: 12px; color: var(--grey); white-space: nowrap; }'
      + '.nav-status .dot { width: 8px; height: 8px; margin: 0; border-radius: 50%; display: inline-block; background: var(--muted); }'
      + '.nav-status .dot.ok { background: var(--green); }'
      + '.nav-status .dot.bad { background: var(--red); }'
      + '.nav-uptime { font-size: 11px; color: var(--muted); font-variant-numeric: tabular-nums; }'
      // 命令菜单: 小按钮 + 下拉面板
      + '.topnav .nav-cmd { position: relative; display: inline-flex; align-items: center; }'
      + '.topnav .nav-cmd-btn {'
      + '  font: inherit; font-size: 12.5px; line-height: 1; padding: 3px 7px;'
      + '  border: 1px solid var(--divider-color); border-radius: 7px;'
      + '  background: var(--card-bg); color: var(--grey); cursor: pointer;'
      + '}'
      + '.topnav .nav-cmd-btn:hover { color: var(--text-color); background: var(--row-hover); }'
      + '.topnav .nav-cmd-menu {'
      + '  position: absolute; top: calc(100% + 6px); right: 0; z-index: 500;'
      + '  display: flex; flex-direction: column; gap: 2px; min-width: 180px; padding: 5px;'
      // 底色用 --card-bg: 深色主题下 --elevated-bg 恰好等于 --row-hover, 悬停就
      // 看不出来了 (面板和项同色)。
      + '  background: var(--card-bg); border: 1px solid var(--divider-color);'
      + '  border-radius: 10px; box-shadow: var(--shadow-pop);'
      + '}'
      + '.topnav .nav-cmd-menu[hidden] { display: none; }'
      + '.topnav .nav-cmd-item {'
      + '  font: inherit; font-size: 12px; text-align: left; padding: 6px 8px;'
      + '  border: 0; border-radius: 7px; background: transparent;'
      + '  color: var(--text-color); cursor: pointer; white-space: nowrap;'
      + '}'
      + '.topnav .nav-cmd-item:hover { background: var(--row-hover); }'
      // 浅色主题里 --row-hover 只比白底深一点点 (对比 1.06), 菜单项再多给一层主色
      // 淡淡的底色; 不支持的浏览器保留上面的 --row-hover。
      + '@supports (background: color-mix(in srgb, red 10%, blue)) {'
      + '  .topnav .nav-cmd-item:hover {'
      + '    background: color-mix(in srgb, var(--primary-color) 10%, var(--card-bg));'
      + '  }'
      + '}'
      + '.topnav .nav-cmd-item:focus-visible { outline: 2px solid var(--primary-color); outline-offset: -2px; }'
      + '.topnav .nav-cmd-item.danger { color: var(--red); }'
      + '.topnav .nav-cmd-item:disabled { opacity: .5; cursor: not-allowed; }'
      + '.topnav .nav-cmd-status { padding: 3px 8px 1px; font-size: 10.5px; color: var(--muted); }'
      + '.topnav .nav-cmd-status.ok { color: var(--green); }'
      + '.topnav .nav-cmd-status.bad { color: var(--red); }'
      // theme.js 生成的开关沿用 .theme-switch 类名, 在导航里也套用分段样式
      + '.topnav .theme-switch { display: inline-flex; border: 1px solid var(--divider-color); border-radius: 7px; overflow: hidden; }'
      + '.topnav .theme-switch button {'
      + '  font: inherit; font-size: 11.5px; font-weight: 600; line-height: 1.4;'
      + '  padding: 3px 7px; border: none; background: var(--card-bg); color: var(--grey); cursor: pointer;'
      + '}'
      + '.topnav .theme-switch button:hover { color: var(--text-color); }'
      + '.topnav .theme-switch button.on { background: var(--primary-color); color: #fff; }'
      // 窄屏: 顶栏拆两行 —— 第一行是右侧控件 (状态/主题/语言), 第二行是导航,
      // 导航项的图标在上、文字在下, 这样每项只要 ~46px 宽, 一屏能放下六七个。
      + '.topnav.nav-narrow {'
      + '  display: flex; flex-direction: column; align-items: stretch;'
      + '  height: auto; padding: 4px 8px 2px; gap: 4px;'
      + '}'
      + '.topnav.nav-narrow .nav-controls {'
      + '  order: -1; justify-content: flex-end; width: 100%;'
      + '}'
      + '.topnav.nav-narrow .nav-items { width: 100%; gap: 0; padding-bottom: 2px; justify-content: safe center; }'
      + '.topnav.nav-narrow .nav-items a {'
      + '  flex-direction: column; gap: 1px; padding: 3px 7px;'
      + '  font-size: 10.5px; line-height: 1.2; text-align: center;'
      + '}'
      + '.topnav.nav-narrow .nav-icon { font-size: 15px; }';
    var style = document.createElement('style');
    style.id = 'topnav-style';
    style.textContent = css;
    document.head.appendChild(style);
  }

  // 语言开关: 中 / EN. 切换后整页重载 —— 各页的动态文案是用 t() 在渲染时
  // 取得的, 重载是让它们一致刷新最省事、也最不容易漏的做法 (语言是低频操作).
  function buildLangSwitch() {
    var box = document.createElement('span');
    box.className = 'nav-seg';
    box.setAttribute('role', 'group');
    box.setAttribute('aria-label', 'language');
    [['zh', '中'], ['en', 'EN']].forEach(function (pair) {
      var btn = document.createElement('button');
      btn.type = 'button';
      btn.setAttribute('data-lang', pair[0]);
      btn.textContent = pair[1];
      if (global.I18N && global.I18N.lang === pair[0]) btn.classList.add('on');
      box.appendChild(btn);
    });
    box.addEventListener('click', function (e) {
      var btn = e.target.closest('button[data-lang]');
      if (!btn) return;
      var next = btn.getAttribute('data-lang');
      if (!global.I18N || next === global.I18N.lang) return;
      global.I18N.setLang(next);   // 写 localStorage + 清掉 URL 里的 ?lang=
      if (global.location && global.location.reload) global.location.reload();
    });
    return box;
  }

  // 状态指示只在总览页有意义: 它由该页的 checkStatus() 更新, 元素 id 与之对应.
  function buildStatus() {
    var box = document.createElement('span');
    box.className = 'nav-status';
    var dot = document.createElement('span');
    dot.className = 'dot';
    dot.id = 'dot';
    var text = document.createElement('span');
    text.id = 'statusText';
    text.setAttribute('data-i18n', 'status.checking');
    text.textContent = t('status.checking');
    var up = document.createElement('span');
    up.className = 'nav-uptime';
    up.id = 'navUptime';
    up.hidden = true;
    box.appendChild(dot);
    box.appendChild(text);
    box.appendChild(up);
    navStatusEl = box;
    navDotEl = dot;
    navStatusTextEl = text;
    navUptimeEl = up;
    return box;
  }

  // ---- 顶栏命令菜单 ----
  //
  // 这几个动作 (reload / update-* / restart) 原来占着总览页的第一行, 一排大按钮把
  // 内容整体往下推. 现在收进右侧一个小按钮里, 点开才是菜单; 动作本身都是全局的,
  // 反馈 (执行中/结果) 写在菜单底部, 菜单收起后也能看到.
  var COMMANDS = [
    // 无参数 update: 按配置 diff 依次热更新；不支持的热字段会回退到完整 reload,
    // 可能重启 API server, 所以连接断开也按"已发出"处理.
    { cmd: 'update',         path: '/api/config/update',         label: 'dae update', disconnect: true, disconnectKey: 'action.smartUpdateSent' },
    // 与 CLI 一致: `dae update` 的子命令是 sub / dns / routing (空格, 不是连字符)
    { cmd: 'update-sub',     path: '/api/config/update/sub',     label: 'dae update sub' },
    { cmd: 'update-dns',     path: '/api/config/update/dns',     label: 'dae update dns' },
    { cmd: 'update-routing', path: '/api/config/update/routing', label: 'dae update routing' },
    { cmd: 'update-global',  path: '/api/config/update/global',  label: 'dae update global' },
    // update-api restarts the control API server; the current request may lose
    // its connection, which is expected rather than a failure.
    { cmd: 'update-api',     path: '/api/config/update/api',     label: 'dae update api', disconnect: true },
    // reload 挪到倒数第二 (倒数第一是危险动作 restart)
    { cmd: 'reload',   path: '/api/config/reload',         label: 'dae reload' },
    { cmd: 'restart',  path: '/api/system/restart',        labelKey: 'action.restart', danger: true }
  ];

  // ---- PWA: 注册 service worker ----
  //
  // Chrome 的 "Install app" 需要 manifest + 一个带 fetch 处理的 service worker。
  // 只在安全上下文注册 (https 或 localhost): 局域网 http:// 访问时注册会失败,
  // 面板照常工作, 只是没有安装入口。
  function registerServiceWorker() {
    if (!('serviceWorker' in global.navigator)) return;
    var loc = global.location || {};
    var secure = loc.protocol === 'https:' || loc.hostname === 'localhost' ||
      loc.hostname === '127.0.0.1';
    if (!secure) return;
    try {
      // sw.js 与页面同目录, scope 默认就是 /ui/
      global.navigator.serviceWorker.register('sw.js').catch(function () {});
    } catch (_) {}
  }

  // ---- 状态探测 (所有页面共用) ----
  //
  // 顶栏在所有页面都有状态点, 探测就放在这里: 页面不需要各写一份, 需要知道结果
  // 的页面 (总览要据此开始轮询) 监听 document 上的 dae-status 事件:
  //   { state: 'ok' | 'needToken' | 'apiError' | 'unreachable', status, error }
  var statusProbed = false;
  var lastState = '';

  function emitStatus(detail) {
    lastState = (detail && detail.state) || '';
    // 仅在顶栏或状态簇宽度真实变化时才重算布局, 避免无意义重排
    if (navEl) {
      var nw = navEl.clientWidth || 0;
      var sw = (navStatusEl && navStatusEl.offsetWidth) || 0;
      var cw = (navControlsEl && navControlsEl.offsetWidth) || 0;
      if (nw !== lastNavW || sw !== lastStatusW || cw !== lastControlsW) onResize();
    }
    if (typeof global.CustomEvent !== 'function') return;
    try {
      document.dispatchEvent(new global.CustomEvent('dae-status', { detail: detail }));
    } catch (_) {
      /* 老浏览器: 页面退化成不监听 */
    }
  }

  function statusEls() {
    return {
      dot: document.getElementById('dot'),
      text: document.getElementById('statusText')
    };
  }

  // log 入口在 log_level 高于 info 时没有内容可看: 标灰 + 说明, 但不隐藏 ——
  // 点进去那页会告诉你把 global.log_level 调回 info 就好了。
  var logLink = null;
  function markLogBlocked(blocked) {
    if (!logLink) return;
    if (blocked) {
      logLink.classList.add('nav-blocked');
      logLink.title = t('nav.logBlocked');
    } else {
      logLink.classList.remove('nav-blocked');
      logLink.removeAttribute && logLink.removeAttribute('title');
    }
  }

  function probeStatus(retried) {
    if (typeof global.fetch !== 'function') return;
    var els = statusEls();
    global.fetch('/api/status').then(function (resp) {
      if (resp.ok) {
        if (els.dot) els.dot.className = 'dot ok';
        if (els.text) setStatusText(els.text, t('status.connected'), 'status.connected');
        var started = 0;
        return Promise.resolve(resp.json ? resp.json() : null).then(function (st) {
          if (st && st.started_at) started = st.started_at;
          var blocked = !!(st && st.log_events_blocked);
          setStartedAt(started);
          markLogBlocked(blocked);
          saveStatusCache(started, blocked);
          if (typeof global.markSessionOk === 'function') global.markSessionOk();
          emitStatus({ state: 'ok' });
        });
      }
      if (resp.status === 401) {
        clearStatusCache();
        if (global.UI_SNAP && global.UI_SNAP.clearAll) global.UI_SNAP.clearAll();
        setStartedAt(0);
        if (els.dot) els.dot.className = 'dot';
        if (els.text) setStatusText(els.text, t('status.needToken'), 'status.needToken');
        // 新浏览器: 直接弹 token 输入框; 只重试一次, 登录后仍 401 就停在提示上
        if (!retried && typeof global.ensureSession === 'function') {
          // 强制重新探测/登录: 顶栏自己收到 401 说明缓存的会话已失效
          return global.ensureSession(true).then(function () {
            return probeStatus(true);
          }).catch(function () {
            if (els.dot) els.dot.className = 'dot bad';
            emitStatus({ state: 'needToken' });
          });
        }
        emitStatus({ state: 'needToken' });
        return;
      }
      clearStatusCache();
      if (els.dot) els.dot.className = 'dot bad';
      if (els.text) setStatusText(els.text, t('status.apiError', { status: resp.status }));
      emitStatus({ state: 'apiError', status: resp.status });
    }).catch(function (err) {
      clearStatusCache();
      if (els.dot) els.dot.className = 'dot bad';
      if (els.text) setStatusText(els.text, t('status.unreachable'), 'status.unreachable');
      setStartedAt(0);
      emitStatus({ state: 'unreachable', error: err && err.message ? err.message : String(err) });
    });
  }

  function startStatusProbe() {
    if (statusProbed) return;
    statusProbed = true;
    registerServiceWorker();
    probeStatus(false);
    if (typeof global.setInterval === 'function') {
      global.setInterval(function () {
        if (document.hidden) return;
        probeStatus(false);
      }, 30000);
    }
    // 网络恢复 / 切回页面 / 页面里的 API 请求已经成功: 不用干等下一次 30s 轮询,
    // 马上重探一次 (否则面板数字都动了, 顶栏还停在"API 不可达").
    if (typeof global.addEventListener === 'function') {
      global.addEventListener('online', function () { probeStatus(false); });
    }
    if (typeof document.addEventListener === 'function') {
      document.addEventListener('visibilitychange', function () {
        if (!document.hidden) probeStatus(false);
      });
      document.addEventListener('dae-api-ok', function () {
        if (lastState !== 'ok') probeStatus(false);
      });
    }
  }

  function buildCommands() {
    var box = document.createElement('span');
    box.className = 'nav-cmd';

    var btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'nav-cmd-btn';
    btn.setAttribute('aria-haspopup', 'true');
    btn.setAttribute('aria-expanded', 'false');
    btn.setAttribute('data-i18n-title', 'cmd.menu');
    btn.title = t('cmd.menu');
    btn.textContent = '⚡';

    var menu = document.createElement('div');
    menu.className = 'nav-cmd-menu';
    menu.hidden = true;
    menu.setAttribute('role', 'menu');

    var status = document.createElement('span');
    status.className = 'nav-cmd-status';

    function setStatus(msg, kind) {
      status.textContent = msg || '';
      status.className = 'nav-cmd-status' + (kind ? ' ' + kind : '');
    }
    function close() {
      menu.hidden = true;
      btn.setAttribute('aria-expanded', 'false');
    }
    function open() {
      menu.hidden = false;
      btn.setAttribute('aria-expanded', 'true');
    }

    async function run(c, item) {
      var apiFn = global.api;
      if (typeof apiFn !== 'function') return;
      if (c.danger && typeof global.confirm === 'function' &&
          !global.confirm(t('action.restartConfirm'))) return;
      var label = item.textContent;
      item.disabled = true;
      item.textContent = t('cmd.running');
      setStatus(c.danger ? t('action.restarting') : label + ' …');
      try {
        var resp = await apiFn(c.path, { method: 'POST' });
        if (resp && resp.ok === false) {
          var msg = 'HTTP ' + resp.status;
          try {
            var body = await resp.json();
            if (body && body.message) msg = body.message;
          } catch (_) {}
          var httpErr = new Error(msg);
          httpErr.isHttpError = true;
          throw httpErr;
        }
        setStatus(label + ' ✓', 'ok');
        close();
      } catch (err) {
        // restart 的请求常常收不到响应 (进程正在退出重启), 这不算失败.
        // update-api 成功时, 或 smart update 更新 api / 回退完整 reload 时,
        // API server 也会重启; 校验失败会收到 HTTP 错误, 所以只把连接层错误
        // 当作 "已发出, 等待重连".
        if (c.danger) {
          setStatus(t('action.restartSent'), 'ok');
          close();
        } else if (c.disconnect && !(err && err.isHttpError)) {
          // 断线即成功: 命令自身的提示优先, 没写就用 api 重启那条
          setStatus(c.disconnectKey ? t(c.disconnectKey) : t('action.apiRestartSent'), 'ok');
          close();
        } else {
          setStatus(label + ' ✗ ' + t('cmd.failed', { msg: err && err.message ? err.message : err }), 'bad');
        }
      } finally {
        item.disabled = false;
        item.textContent = label;
      }
    }

    COMMANDS.forEach(function (c) {
      var item = document.createElement('button');
      item.type = 'button';
      item.className = 'nav-cmd-item' + (c.danger ? ' danger' : '');
      item.setAttribute('role', 'menuitem');
      item.setAttribute('data-cmd', c.cmd);
      // restart 用词典里的动作名 (其余四个是原样执行的 dae 子命令, 不翻译)
      if (c.cmd === 'restart') {
        item.setAttribute('data-i18n', 'action.restart');
        item.textContent = t('action.restart');
      } else {
        item.textContent = c.label;
      }
      item.addEventListener('click', function () { run(c, item); });
      menu.appendChild(item);
    });
    menu.appendChild(status);

    btn.addEventListener('click', function (e) {
      if (e && e.stopPropagation) e.stopPropagation();
      if (menu.hidden) open(); else close();
    });
    // 点别处/按 Esc 收起 (document 上只绑一次, 导航只构建一次)
    if (document.addEventListener) {
      document.addEventListener('click', function (e) {
        if (menu.hidden) return;
        if (box.contains && e && e.target && box.contains(e.target)) return;
        close();
      });
      document.addEventListener('keydown', function (e) {
        if (e && e.key === 'Escape') close();
      });
    }

    box.appendChild(btn);
    box.appendChild(menu);
    return box;
  }

  function buildControls() {
    var controls = document.createElement('div');
    controls.className = 'nav-controls';
    // 顶栏是共享代码: 状态、命令菜单、主题、语言在每一页都一样。
    // 状态探测由这里统一做, 页面只监听 dae-status 事件 (见 probeStatus)。
    controls.appendChild(buildStatus());
    controls.appendChild(buildCommands());
    if (global.THEME && global.THEME.createSwitch) {
      global.THEME.createSwitch(controls);
    }
    controls.appendChild(buildLangSwitch());
    navControlsEl = controls;
    return controls;
  }

  // 顶栏横向滚动与标签拖动排序 (统一处理):
  //   - 滚轮/触控板在导航上滚动时, 竖向滚动量当成横向 (溢出时拦截页面滚动)
  //   - 在空白区域按住拖动 -> 横向滚动 (拖过 4px 吞掉随后的 click)
  //   - 在标签上: 鼠标左键横向拖动 >= 5px 调整顺序; 触屏长按 350ms 后拖动调整顺序
  //     (短划交给原生滚动, 短按正常跳转)
  function wireNavScroll(items) {
    if (!items || !items.addEventListener) return;
    items.addEventListener('wheel', function (e) {
      // 没有溢出: 不拦, 让页面正常滚动
      if (items.scrollWidth <= items.clientWidth) return;
      var d = Math.abs(e.deltaX) > Math.abs(e.deltaY) ? e.deltaX : e.deltaY;
      // 溢出时一律不让页面跟着滚: 滚到底之后继续滚轮, 顶栏停在末尾, 下面的页面
      // 也不该突然动起来 (那样很难把页面滚回去)。
      e.preventDefault();
      if (!d) return;
      items.scrollLeft = items.scrollLeft + d;
    }, { passive: false });

    // 禁用浏览器原生链接拖拽, 否则鼠标拖 <a> 会变成拖 URL 而不是排序
    items.addEventListener('dragstart', function (e) {
      if (e && e.preventDefault) e.preventDefault();
    });

    var HOLD_MS = 350;
    var HOLD_MOVE = 8;
    var REORDER_THRESHOLD = 5;
    var EDGE = 36;
    var EDGE_SPEED = 10;

    var scrollDrag = null;
    var reorder = null;
    var hold = null;
    var winBound = false;
    var lastHandledEv = null;
    var swallowFn = null;
    var swallowTimer = 0;

    function onContextMenu(e) {
      if ((hold || (reorder && reorder.active)) && e && e.preventDefault) e.preventDefault();
    }

    // 提前常驻非 passive touchmove 监听: 移动端合成器只有在 touchstart 前就知道
    // 可能 preventDefault, 才会在长按进入排序后把后续手势交给 JS 而不是发 pointercancel。
    // 空闲和长按等待期不调用 preventDefault, 原生横向滚动不受影响。
    items.addEventListener('touchmove', blockTouchScroll, { passive: false });
    items.addEventListener('contextmenu', onContextMenu);

    function navLinkOf(target) {
      if (!target) return null;
      if (target.closest) {
        var found = target.closest('a[data-nav]');
        if (found && (!found.parentNode || found.parentNode === items)) return found;
      }
      var cur = target;
      while (cur && cur !== items) {
        if (cur.getAttribute && cur.getAttribute('data-nav') && (!cur.parentNode || cur.parentNode === items)) {
          return cur;
        }
        cur = cur.parentNode;
      }
      return null;
    }

    function clearSwallow() {
      if (swallowTimer) { clearTimeout(swallowTimer); swallowTimer = 0; }
      if (swallowFn) {
        items.removeEventListener('click', swallowFn, true);
        swallowFn = null;
      }
    }

    function swallowNextClick() {
      clearSwallow();
      swallowFn = function (ev) {
        ev.preventDefault();
        ev.stopPropagation();
        clearSwallow();
      };
      items.addEventListener('click', swallowFn, true);
      // 400ms 覆盖移动端延迟触发的合成 click; 下一次 pointerdown 会立刻 clearSwallow()
      swallowTimer = setTimeout(clearSwallow, 400);
    }

    function sameNodes(a, b) {
      if (!a || !b || a.length !== b.length) return false;
      for (var i = 0; i < a.length; i++) {
        if (a[i] !== b[i]) return false;
      }
      return true;
    }

    function blockTouchScroll(ev) {
      if (reorder && reorder.active && ev && ev.cancelable && ev.preventDefault) ev.preventDefault();
    }

    function onReorderKey(ev) {
      if (ev && ev.key === 'Escape') {
        cancelHold();
        finishReorder(false);
      }
    }

    function onReorderBlur() {
      cancelHold();
      finishReorder(false);
    }

    function bindWin() {
      if (winBound) return;
      winBound = true;
      if (global.addEventListener && global.removeEventListener) {
        global.addEventListener('pointermove', onPointerMove);
        global.addEventListener('pointerup', onPointerUp);
        global.addEventListener('pointercancel', onPointerCancel);
        global.addEventListener('blur', onReorderBlur);
        global.addEventListener('touchmove', blockTouchScroll, { passive: false });
      }
      if (document.addEventListener && document.removeEventListener) {
        document.addEventListener('keydown', onReorderKey);
        document.addEventListener('contextmenu', onContextMenu);
      }
    }

    function unbindWin() {
      if (!winBound || hold || reorder) return;
      winBound = false;
      if (global.removeEventListener) {
        global.removeEventListener('pointermove', onPointerMove);
        global.removeEventListener('pointerup', onPointerUp);
        global.removeEventListener('pointercancel', onPointerCancel);
        global.removeEventListener('blur', onReorderBlur);
        global.removeEventListener('touchmove', blockTouchScroll);
      }
      if (document.removeEventListener) {
        document.removeEventListener('keydown', onReorderKey);
        document.removeEventListener('contextmenu', onContextMenu);
      }
    }

    function cancelHold() {
      if (!hold) return;
      var h = hold;
      hold = null;
      clearTimeout(h.timer);
      unbindWin();
    }

    function measureSlot(r) {
      if (r.link.style) r.link.style.transform = '';
      var rect = r.link.getBoundingClientRect ? r.link.getBoundingClientRect() : null;
      r.width = rect ? rect.width : 0;
      r.baseLeft = rect ? rect.left : 0;
      r.baseScroll = items.scrollLeft || 0;
      return rect;
    }

    function edgeScrollStep(r) {
      if (!reorder || reorder !== r || !r.active) return;
      r.raf = 0;
      if (items.scrollWidth > items.clientWidth && items.getBoundingClientRect) {
        var box = items.getBoundingClientRect();
        if (box && box.width > 0) {
          var delta = 0;
          if (r.lastX < box.left + EDGE) {
            var kl = Math.min(1, (box.left + EDGE - r.lastX) / EDGE);
            delta = -Math.ceil(kl * EDGE_SPEED);
          } else if (r.lastX > box.right - EDGE) {
            var kr = Math.min(1, (r.lastX - (box.right - EDGE)) / EDGE);
            delta = Math.ceil(kr * EDGE_SPEED);
          }
          if (delta) {
            var prev = items.scrollLeft || 0;
            items.scrollLeft = prev + delta;
            if ((items.scrollLeft || 0) !== prev) updateReorder(r.lastX);
          }
        }
      }
      if (global.requestAnimationFrame) r.raf = global.requestAnimationFrame(function () { edgeScrollStep(r); });
    }

    function activateReorder(r) {
      if (!r || r.active) return;
      r.active = true;
      r.startOrder = navLinks(items);
      var rect = measureSlot(r);
      r.grabOffset = r.width > 0 ? (r.startX - (rect ? rect.left : 0)) : 0;
      if (items.classList) items.classList.add('nav-reordering');
      if (r.link.classList) r.link.classList.add('nav-tab-dragging');
      // 触屏已有隐式 target capture, 在 setTimeout 里调 setPointerCapture 在部分
      // 移动浏览器上不稳定甚至破坏后续事件派发, 仅对鼠标/笔使用显式捕获
      if (r.pointerType !== 'touch' && items.setPointerCapture && r.id != null) {
        try { items.setPointerCapture(r.id); } catch (_) {}
      }
      bindWin();
      if (items.scrollWidth > items.clientWidth && global.requestAnimationFrame) {
        r.raf = global.requestAnimationFrame(function () { edgeScrollStep(r); });
      }
    }

    function updateReorder(clientX) {
      var r = reorder;
      if (!r || !r.active) return;
      var visLeft = r.width > 0 ? (clientX - r.grabOffset) : clientX;
      var cx = r.width > 0 ? (visLeft + r.width / 2) : clientX;
      while (true) {
        var links = navLinks(items);
        var idx = links.indexOf(r.link);
        if (idx < 0) break;
        var swapped = false;
        if (idx > 0) {
          var prev = links[idx - 1];
          var pr = prev.getBoundingClientRect ? prev.getBoundingClientRect() : null;
          if (pr && pr.width > 0 && cx < pr.left + pr.width / 2) {
            // 移动相邻节点而非被拖节点 r.link, 保持被触摸节点始终在 DOM 中不丢失捕获
            var afterLink = links[idx + 1] || null;
            if (afterLink) items.insertBefore(prev, afterLink);
            else items.appendChild(prev);
            measureSlot(r);
            swapped = true;
          }
        }
        if (!swapped && idx < links.length - 1) {
          var next = links[idx + 1];
          var nr = next.getBoundingClientRect ? next.getBoundingClientRect() : null;
          if (nr && nr.width > 0 && cx > nr.left + nr.width / 2) {
            items.insertBefore(next, r.link);
            measureSlot(r);
            swapped = true;
          }
        }
        if (!swapped) break;
      }
      var curBaseLeft = r.baseLeft - ((items.scrollLeft || 0) - r.baseScroll);
      if (r.width > 0 && r.link.style) {
        var tx = visLeft - curBaseLeft;
        var box = items.getBoundingClientRect ? items.getBoundingClientRect() : null;
        if (box && box.width > 0) {
          var minTx = box.left - curBaseLeft;
          var maxTx = (box.right - r.width) - curBaseLeft;
          if (maxTx >= minTx) tx = Math.max(minTx, Math.min(maxTx, tx));
        }
        r.link.style.transform = 'translateX(' + tx.toFixed(1) + 'px)';
      }
    }

    function finishReorder(commit) {
      cancelHold();
      if (!reorder) { unbindWin(); return; }
      var r = reorder;
      reorder = null;
      if (r.raf && global.cancelAnimationFrame) global.cancelAnimationFrame(r.raf);
      if (r.pointerType !== 'touch' && items.releasePointerCapture && r.id != null) {
        try { items.releasePointerCapture(r.id); } catch (_) {}
      }
      if (items.classList) items.classList.remove('nav-reordering');
      if (r.link.classList) r.link.classList.remove('nav-tab-dragging');
      if (r.link.style) r.link.style.transform = '';
      unbindWin();
      if (!r.active) return;
      swallowNextClick();
      if (commit) {
        if (!sameNodes(r.startOrder, navLinks(items))) saveOrder(items);
      } else if (r.startOrder) {
        for (var i = 0; i < r.startOrder.length; i++) items.appendChild(r.startOrder[i]);
      }
    }

    function endScrollDrag() {
      if (!scrollDrag) return;
      var moved = scrollDrag.moved;
      scrollDrag = null;
      items.classList.remove('nav-dragging');
      if (moved) swallowNextClick();
    }

    function onPointerMove(e) {
      if (e && e === lastHandledEv) return;
      lastHandledEv = e;
      if (scrollDrag) {
        if (e.pointerId != null && scrollDrag.id != null && e.pointerId !== scrollDrag.id) return;
        var dx = e.clientX - scrollDrag.x;
        if (!scrollDrag.moved && Math.abs(dx) < 4) return;
        scrollDrag.moved = true;
        items.classList.add('nav-dragging');
        items.scrollLeft = scrollDrag.left - dx;
        if (items.setPointerCapture && scrollDrag.id != null) {
          try { items.setPointerCapture(scrollDrag.id); } catch (_) {}
        }
        return;
      }
      if (hold && (e.pointerId == null || hold.id == null || e.pointerId === hold.id)) {
        var hdx = e.clientX - hold.x;
        var hdy = e.clientY - hold.y;
        if (hdx * hdx + hdy * hdy >= HOLD_MOVE * HOLD_MOVE) cancelHold();
        return;
      }
      if (reorder && (e.pointerId == null || reorder.id == null || e.pointerId === reorder.id)) {
        reorder.lastX = e.clientX;
        if (!reorder.active) {
          if (Math.abs(e.clientX - reorder.startX) < REORDER_THRESHOLD) return;
          activateReorder(reorder);
        }
        updateReorder(e.clientX);
      }
    }

    function onPointerUp(e) {
      if (e && e === lastHandledEv) return;
      lastHandledEv = e;
      if (scrollDrag) { endScrollDrag(); return; }
      if (hold && (e && (e.pointerId == null || hold.id == null || e.pointerId === hold.id))) {
        cancelHold();
        return;
      }
      if (reorder && (!e || e.pointerId == null || reorder.id == null || e.pointerId === reorder.id)) {
        finishReorder(true);
      }
    }

    function onPointerCancel(e) {
      if (e && e === lastHandledEv) return;
      lastHandledEv = e;
      if (scrollDrag) { endScrollDrag(); return; }
      if (hold && (!e || e.pointerId == null || hold.id == null || e.pointerId === hold.id)) {
        cancelHold();
        return;
      }
      if (reorder && (!e || e.pointerId == null || reorder.id == null || e.pointerId === reorder.id)) {
        finishReorder(false);
      }
    }

    items.addEventListener('pointerdown', function (e) {
      clearSwallow();
      var link = navLinkOf(e && e.target);
      if (!link) {
        cancelHold();
        if (reorder) finishReorder(false);
        if (e.pointerType === 'touch' || e.button !== 0) return;   // 手指交给原生滚动
        if (items.scrollWidth <= items.clientWidth) return;
        scrollDrag = { x: e.clientX, left: items.scrollLeft, moved: false, id: e.pointerId };
        return;
      }
      endScrollDrag();
      cancelHold();
      if (reorder) finishReorder(false);
      if (e.pointerType === 'touch') {
        var h = { id: e.pointerId, x: e.clientX, y: e.clientY, link: link, timer: 0 };
        hold = h;
        bindWin();
        h.timer = setTimeout(function () {
          if (hold !== h) return;
          hold = null;
          reorder = {
            link: h.link, id: h.id, startX: h.x, startY: h.y, lastX: h.x,
            active: false, pointerType: 'touch', startOrder: null,
            grabOffset: 0, width: 0, baseLeft: 0, baseScroll: 0, raf: 0
          };
          activateReorder(reorder);
          try { if (global.navigator && global.navigator.vibrate) global.navigator.vibrate(10); } catch (_) {}
        }, HOLD_MS);
        return;
      }
      if (e.button !== 0) return;
      reorder = {
        link: link, id: e.pointerId, startX: e.clientX, startY: e.clientY, lastX: e.clientX,
        active: false, pointerType: e.pointerType || 'mouse', startOrder: null,
        grabOffset: 0, width: 0, baseLeft: 0, baseScroll: 0, raf: 0
      };
      bindWin();
    });

    items.addEventListener('pointermove', onPointerMove);
    items.addEventListener('pointerup', onPointerUp);
    items.addEventListener('pointercancel', onPointerCancel);
    // pointerleave 只结束空白处滚动拖动, 避免排序拖出标签栏上/下边缘时误中断
    items.addEventListener('pointerleave', endScrollDrag);

    if (global.addEventListener) {
      global.addEventListener('storage', function (e) {
        if (e && e.key === ORDER_KEY) applySavedOrder(items);
      });
    }
  }

  function build() {
    var nav = document.createElement('nav');
    nav.className = 'topnav';
    nav.setAttribute('aria-label', t('nav.label'));

    var items = document.createElement('div');
    items.className = 'nav-items';

    var current = currentHref();
    var currentLink = null;
    orderedNav().forEach(function (item) {
      var a = document.createElement('a');
      var isCurrent = item.href === current;
      a.href = decorate(item.href);
      a.setAttribute('draggable', 'false');
      if (isCurrent) a.setAttribute('aria-current', 'page');
      a.setAttribute('data-i18n-title', item.nameKey);
      a.setAttribute('data-nav', item.href);

      var icon = document.createElement('span');
      icon.className = 'nav-icon';
      icon.textContent = item.icon;

      var label = document.createElement('span');
      label.setAttribute('data-i18n', item.nameKey);
      label.textContent = t(item.nameKey);

      a.appendChild(icon);
      a.appendChild(label);
      items.appendChild(a);
      if (item.href === 'dae_log.html') logLink = a;
      if (isCurrent) currentLink = a;
    });

    nav.appendChild(items);
    wireNavScroll(items);
    nav.appendChild(buildControls());

    // 刷新/切页时同步恢复最近一次 /api/status 状态, 首帧就有准确宽度与内容,
    // 不必等异步探测完成再跳变。lastState 保持为空, 仍由 probeStatus() 实时校验。
    var cached = readStatusCache();
    if (cached) {
      if (typeof global.markSessionOk === 'function') global.markSessionOk();
      if (navDotEl) navDotEl.className = 'dot ok';
      if (navStatusTextEl) setStatusText(navStatusTextEl, t('status.connected'), 'status.connected');
      markLogBlocked(cached.logBlocked);
      if (cached.startedAt > 0) {
        startedAt = cached.startedAt;
        if (navUptimeEl) {
          navUptimeEl.hidden = false;
          navUptimeEl.textContent = fmtUptime(Math.max(0, Math.floor(Date.now() / 1000) - startedAt));
          navUptimeEl.title = t('status.startedAt', { time: new Date(startedAt * 1000).toLocaleString() });
        }
        if (!uptimeTimer && typeof setInterval === 'function') uptimeTimer = setInterval(syncUptime, 30000);
      }
    }

    navEl = nav;
    navItemsEl = items;
    document.body.insertBefore(nav, document.body.firstChild);
    mountShell();
    applyNarrow();
    syncShellHeight();

    // 视觉上没有页面标题 (顶栏已经标出当前页), 但保留一个读屏可见的 h1.
    var currentItem = NAV.filter(function (it) { return it.href === current; })[0];
    var h1 = document.createElement('h1');
    h1.className = 'sr-only';
    if (currentItem) h1.setAttribute('data-i18n', currentItem.nameKey);
    h1.textContent = currentItem ? t(currentItem.nameKey) : t('nav.overview');
    document.body.insertBefore(h1, nav.nextSibling);

    // 浏览器标签页标题: "<页面名> · dae", 与 h1 同源, 所以各页一致且跟随语言.
    // 页面里的 <title> 只是 JS 之前的兜底文案.
    if (currentItem) {
      document.title = t(currentItem.nameKey) + ' · dae';
    }
    // 固定定位的导航条不参与页面流, 用内联 padding 给内容让位
    // (两行模式的真实高度由 applyNarrow 量出来)

    // 窄屏且溢出时: 把当前项滚到可见区域中央
    if (currentLink && currentLink.scrollIntoView && navItemsEl && navItemsEl.scrollWidth > navItemsEl.clientWidth) {
      try {
        currentLink.scrollIntoView({ inline: 'center', block: 'nearest' });
      } catch (_) {
        /* 老浏览器忽略可选参数 */
      }
    }
  }

  var resizeQueued = false;

  function onResize() {
    // 拖窗口会连续触发, 一帧内只处理一次 (量高度会触发布局)
    if (resizeQueued) return;
    resizeQueued = true;
    var run = function () {
      resizeQueued = false;
      var prevNarrow = !!(navEl && navEl.classList && navEl.classList.contains && navEl.classList.contains('nav-narrow'));
      var prevCollide = !!(navEl && navEl.classList && navEl.classList.contains && navEl.classList.contains('nav-collide'));
      applyNarrow();
      syncShellHeight();
      var nowNarrow = !!(navEl && navEl.classList && navEl.classList.contains && navEl.classList.contains('nav-narrow'));
      var nowCollide = !!(navEl && navEl.classList && navEl.classList.contains && navEl.classList.contains('nav-collide'));
      // 两行模式下仅在布局切换或确有横向溢出时把当前项滚进视野
      if ((nowNarrow || nowCollide) && navEl && navEl.querySelector &&
          (prevNarrow !== nowNarrow || prevCollide !== nowCollide ||
           (navItemsEl && navItemsEl.scrollWidth > navItemsEl.clientWidth))) {
        var cur = navEl.querySelector('[aria-current="page"]');
        if (cur && cur.scrollIntoView) {
          try { cur.scrollIntoView({ inline: 'center', block: 'nearest' }); } catch (_) {}
        }
      }
    };
    if (global.requestAnimationFrame) global.requestAnimationFrame(run);
    else setTimeout(run, 16);
  }

  function init() {
    if (document.querySelector('.topnav')) return;
    injectStyle();
    build();
    startStatusProbe();
    if (global.addEventListener) {
      global.addEventListener('resize', onResize);
      global.addEventListener('orientationchange', onResize);
      // 重新打开 PWA / 页面资源与字体就绪后窗口与文字宽度可能才稳定
      global.addEventListener('load', onResize);
      global.addEventListener('pageshow', onResize);
    }
    if (document.fonts && document.fonts.ready && typeof document.fonts.ready.then === 'function') {
      document.fonts.ready.then(onResize);
    }
    // 监听顶栏与状态簇自身的宽度变化 (仅在宽度真变时重算, 避免两行切换触发死循环)
    if (typeof global.ResizeObserver === 'function' && navEl) {
      lastNavW = navEl.clientWidth || 0;
      lastStatusW = (navStatusEl && navStatusEl.offsetWidth) || 0;
      var ro = new global.ResizeObserver(function () {
        var nw = navEl.clientWidth || 0;
        var sw = (navStatusEl && navStatusEl.offsetWidth) || 0;
        if (nw === lastNavW && sw === lastStatusW) return;
        lastNavW = nw;
        lastStatusW = sw;
        onResize();
      });
      ro.observe(navEl);
      if (navStatusEl) ro.observe(navStatusEl);
    }
  }

  // 运行时长: 页面把 /api/status 的 started_at 交进来, 这里本地按 30s 推进,
  // 不再额外请求接口. 顶栏空间紧, 用 3h12m / 2d4h 这种紧凑写法.
  var startedAt = 0;
  var uptimeTimer = null;

  function fmtUptime(sec) {
    if (sec < 60) return sec + 's';
    var m = Math.floor(sec / 60);
    if (m < 60) return m + 'm';
    var h = Math.floor(m / 60);
    if (h < 24) return h + 'h' + (m % 60 ? (m % 60) + 'm' : '');
    var d = Math.floor(h / 24);
    return d + 'd' + (h % 24 ? (h % 24) + 'h' : '');
  }

  function syncUptime() {
    var el = document.getElementById('navUptime') || navUptimeEl;
    if (!el) return;
    var prevHidden = el.hidden;
    var prevText = el.textContent;
    if (!startedAt) {
      el.hidden = true;
      el.textContent = '';
    } else {
      var sec = Math.max(0, Math.floor(Date.now() / 1000) - startedAt);
      el.hidden = false;
      el.textContent = fmtUptime(sec);
      el.title = t('status.startedAt', { time: new Date(startedAt * 1000).toLocaleString() });
      saveUptimeHint(el.textContent);
    }
    // 运行时长从隐藏变为显示或位数变长时, 右侧控件变宽 -> 重算是否需要拆两行
    if (navEl && (el.hidden !== prevHidden || el.textContent !== prevText)) onResize();
  }

  // startedAt=0 表示"不知道/未连接", 隐藏运行时长
  function setStartedAt(unix) {
    startedAt = unix || 0;
    syncUptime();
    if (!uptimeTimer) uptimeTimer = setInterval(syncUptime, 30000);
  }

  // nav.js 在 <head> 里引入, 监听器先于页面脚本注册, 所以导航会在页面的
  // I18N.apply() 之前进入 DOM, 由页面的 applyI18n 一并完成翻译.
  document.addEventListener('DOMContentLoaded', init);
  global.NAV = {
    items: NAV, currentHref: currentHref, setStartedAt: setStartedAt, fmtUptime: fmtUptime,
    probeStatus: probeStatus,
    ORDER_KEY: ORDER_KEY, resetOrder: resetOrder,
    // 窄屏布局: applyNarrow 供窗口尺寸变化与测试调用
    NARROW_MAX: NARROW_MAX, applyNarrow: applyNarrow, isNarrow: isNarrow,
    nav: function () { return navEl; }
  };
})(window);
