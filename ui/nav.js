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

  // 顺序: 总览 → 配置 → 日志 → 原始日志 → 拨号器 → 流量 → 连接 → 重定向 → 静态 DNS → 缓冲池.
  var NAV = [
    { href: 'index.html',       icon: '🏠', nameKey: 'nav.overview' },
    { href: 'dae_conf.html',    icon: '⚙️', nameKey: 'tile.conf.name' },
    { href: 'dae_log.html',     icon: '📋', nameKey: 'tile.log.name' },
    { href: 'dae_log_raw.html', icon: '📜', nameKey: 'tile.logRaw.name' },
    { href: 'dae_dialer.html',  icon: '📡', nameKey: 'tile.dialer.name' },
    { href: 'dae_traffic.html', icon: '📈', nameKey: 'tile.traffic.name' },
    { href: 'dae_conn.html',    icon: '🔗', nameKey: 'tile.conn.name' },
    { href: 'dae_redir.html',   icon: '🔀', nameKey: 'tile.redir.name' },
    { href: 'dae_static.html',  icon: '🗂️', nameKey: 'tile.static.name' },
    { href: 'dae_buffer.html',  icon: '🧺', nameKey: 'tile.buffer.name' }
  ];

  var HEIGHT = 44;
  // 窄屏阈值: 手机竖屏的 CSS 宽度多在 360~430, 620 以下顶栏分两行
  // (11 个导航项单行至少要 700px 才不滚动)。
  var NARROW_MAX = 620;
  var navEl = null;

  function t(key, vars) {
    // 转发 vars: '启动于 {time}' 这类带占位符的文案靠它替换
    return typeof global.t === 'function' ? global.t(key, vars) : key;
  }

  // 当前页: 比较 pathname 的最后一段. /ui/ 与 /ui/index.html 都算总览.
  // 配置里没有任何 outbound 重定向时, 把 dae_redir 入口藏起来: 那个页面只能
  // 编辑已经存在的映射 (行按"有 redirect 的 outbound"生成), 空着时既没东西看,
  // 也没法新建, 不如不占位置. 用普通 fetch 而不是 api(): 未登录时不能弹 token
  // 输入框, 失败就保持可见 (fail-open).
  function hideEmptyRedirectEntry(items) {
    if (typeof fetch !== 'function') return;
    var link = null;
    for (var i = 0; i < items.children.length; i++) {
      var child = items.children[i];
      if (child.getAttribute && child.getAttribute('data-nav') === 'dae_redir.html') {
        link = child;
        break;
      }
    }
    if (!link) return;
    var pending;
    try {
      pending = fetch('/api/redirects', { credentials: 'same-origin' });
    } catch (_) {
      return;   // 环境不支持, 保持可见
    }
    pending
      .then(function (resp) { return resp.ok ? resp.json() : null; })
      .then(function (list) {
        if (!Array.isArray(list)) return;
        var hasRedirect = list.some(function (e) { return e && e.redirect; });
        if (!hasRedirect) link.hidden = true;
      })
      .catch(function () { /* 保持可见 */ });
  }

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

  // 应用窄屏布局; 返回是否处于窄屏。
  function applyNarrow() {
    if (!navEl) return false;
    var narrow = isNarrow();
    navEl.classList.toggle('nav-narrow', narrow);

    // 宽屏时再判一次内容是否放得下: 按实际文字宽度算 (中英文差很多), 放不下就
    // 退回 flex 布局, 否则 grid 的中间列会把两侧挤成 0, 控件压到导航上。
    var tight = false;
    if (!narrow) {
      var items = null, controls = null;
      for (var i = 0; i < navEl.children.length; i++) {
        var c = navEl.children[i];
        if (c.className === 'nav-items') items = c;
        else if (c.className === 'nav-controls') controls = c;
      }
      var need = ((items && items.scrollWidth) || 0) + ((controls && controls.offsetWidth) || 0);
      var avail = (navEl.clientWidth || 0) - 20 /* 左右 padding */ - 12 /* 两个 6px gap */;
      tight = need > 0 && avail > 0 && need > avail;
    }
    navEl.classList.toggle('nav-tight', tight);

    // 固定定位的导航不参与页面流: 用内联 padding 让位。两行时高度变了,
    // 所以按实际高度算 (取不到时退回常量)。
    var h = navEl.offsetHeight || (narrow ? HEIGHT * 2 : HEIGHT);
    document.body.style.paddingTop = (h + 12) + 'px';
    return narrow;
  }

  function injectStyle() {
    if (document.getElementById('topnav-style')) return;
    var css = ''
      + '.topnav {'
      + '  position: fixed; top: 0; left: 0; right: 0; z-index: 200;'
      // 三列 grid: 导航在中间, 两侧都是 1fr, 所以导航在整条顶栏里真正居中
      + '  display: grid; align-items: center; column-gap: 6px;'
      + '  grid-template-columns: minmax(0, 1fr) auto minmax(0, 1fr);'
      + '  height: ' + HEIGHT + 'px; padding: 0 10px;'
      + '  background: var(--card-bg);'
      + '  box-shadow: inset 0 -1px 0 var(--divider-color);'
      + '}'
      + '.topnav .nav-items {'
      + '  grid-column: 2; grid-row: 1; justify-self: center;'
      + '  display: flex; align-items: center; gap: 2px;'
      + '  min-width: 0; max-width: 100%;'
      // 空间够就居中; 不够时 safe 关键字退回左对齐, 第一项仍然可达
      + '  justify-content: safe center;'
      + '  overflow-x: auto; overflow-y: hidden;'
      + '  -webkit-overflow-scrolling: touch; scrollbar-width: none;'
      + '}'
      + '.topnav .nav-items::-webkit-scrollbar { display: none; }'
      + '.topnav .nav-controls {'
      + '  grid-column: 3; grid-row: 1; justify-self: end;'
      + '  display: flex; align-items: center; gap: 6px; min-width: 0;'
      + '}'
      // 导航比可用宽度还宽时: grid 的中间列会吃掉两侧, 控件就压到导航上了。
      // 这时退回 flex, 导航 auto margin 居中 (溢出时自动变回左对齐并横向滚动)。
      + '.topnav.nav-tight { display: flex; }'
      + '.topnav.nav-tight .nav-items { margin: 0 auto; justify-content: flex-start; }'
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
      + '.nav-status .dot { width: 8px; height: 8px; border-radius: 50%; display: inline-block; background: var(--muted); }'
      + '.nav-status .dot.ok { background: var(--green); }'
      + '.nav-status .dot.bad { background: var(--red); }'
      + '.nav-uptime { font-size: 11px; color: var(--muted); font-variant-numeric: tabular-nums; }'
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
      + '.topnav.nav-narrow .nav-items { width: 100%; gap: 0; padding-bottom: 2px; justify-content: flex-start; }'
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
    return box;
  }

  function buildControls(isIndex) {
    var controls = document.createElement('div');
    controls.className = 'nav-controls';
    if (isIndex) controls.appendChild(buildStatus());
    if (global.THEME && global.THEME.createSwitch) {
      global.THEME.createSwitch(controls);
    }
    controls.appendChild(buildLangSwitch());
    return controls;
  }

  function build() {
    var nav = document.createElement('nav');
    nav.className = 'topnav';
    nav.setAttribute('aria-label', t('nav.label'));

    var items = document.createElement('div');
    items.className = 'nav-items';

    var current = currentHref();
    var currentLink = null;
    NAV.forEach(function (item) {
      var a = document.createElement('a');
      var isCurrent = item.href === current;
      a.href = decorate(item.href);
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
      if (isCurrent) currentLink = a;
    });

    nav.appendChild(items);
    nav.appendChild(buildControls(current === 'index.html'));

    hideEmptyRedirectEntry(items);

    navEl = nav;
    document.body.insertBefore(nav, document.body.firstChild);
    applyNarrow();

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

    // 窄屏: 把当前项滚到可见区域中央
    if (currentLink && currentLink.scrollIntoView) {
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
      applyNarrow();
      // 两行模式下重新把当前项滚进视野: 行高变了, 滚动位置可能偏了
      if (navEl && navEl.classList.contains('nav-narrow')) {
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
    if (global.addEventListener) global.addEventListener('resize', onResize);
    if (global.addEventListener) global.addEventListener('orientationchange', onResize);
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
    var el = document.getElementById('navUptime');
    if (!el) return;
    if (!startedAt) {
      el.hidden = true;
      el.textContent = '';
      return;
    }
    var sec = Math.max(0, Math.floor(Date.now() / 1000) - startedAt);
    el.hidden = false;
    el.textContent = fmtUptime(sec);
    el.title = t('status.startedAt', { time: new Date(startedAt * 1000).toLocaleString() });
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
    // 窄屏布局: applyNarrow 供窗口尺寸变化与测试调用
    NARROW_MAX: NARROW_MAX, applyNarrow: applyNarrow, isNarrow: isNarrow,
    nav: function () { return navEl; }
  };
})(window);
