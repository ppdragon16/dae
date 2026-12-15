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
    { href: 'dae_dns.html',     icon: '🌐', nameKey: 'tile.dns.name' },
    { href: 'dae_dialer.html',  icon: '📡', nameKey: 'tile.dialer.name' },
    { href: 'dae_traffic.html', icon: '📈', nameKey: 'tile.traffic.name' },
    { href: 'dae_conn.html',    icon: '🔗', nameKey: 'tile.conn.name' },
    { href: 'dae_redir.html',   icon: '🔀', nameKey: 'tile.redir.name' },
    { href: 'dae_static.html',  icon: '🗂️', nameKey: 'tile.static.name' },
    { href: 'dae_buffer.html',  icon: '🧺', nameKey: 'tile.buffer.name' }
  ];

  var HEIGHT = 44;
  // 窄屏阈值: 手机竖屏的 CSS 宽度多在 360~430, 620 以下顶栏分两行。
  // 桌面宽度下若导航与右侧控件会撞上, 也分两行 (见 applyNarrow)。
  var NARROW_MAX = 620;
  var navEl = null;
  var shellEl = null;   // 承载 #main 的滚动容器 (见 mountShell)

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

  // 量一次"宽屏布局下"的横向需求。三个阈值, 从宽到窄:
  //   centered: 导航 + 2*控件 都放得下 -> 三列 grid, 真正居中
  //   tight:    居中放不下但导航 + 控件放得下 -> 单行, 导航靠左让位
  //   twoRows:  连单行都放不下 -> 分两行
  function measureWide() {
    var items = null, controls = null;
    for (var i = 0; i < navEl.children.length; i++) {
      var c = navEl.children[i];
      if (c.className === 'nav-items') items = c;
      else if (c.className === 'nav-controls') controls = c;
    }
    var itemsW = (items && items.scrollWidth) || 0;
    var controlsW = (controls && controls.offsetWidth) || 0;
    var avail = (navEl.clientWidth || 0) - 20 /* 左右 padding */ - 12 /* 两个 6px gap */;
    return {
      avail: avail,
      needCenter: itemsW + controlsW * 2 + 12,
      needRow: itemsW + controlsW + 6,
    };
  }

  // 应用布局; 返回是否处于两行状态。
  function applyNarrow() {
    if (!navEl) return false;

    // 先摘掉三种布局类, 按宽屏布局量一次 (否则量到的是当前布局的宽度, 会来回抖)
    navEl.classList.remove('nav-narrow', 'nav-collide', 'nav-tight');
    var m = measureWide();

    var narrow = isNarrow();
    var twoRows = !narrow && m.avail > 0 && m.needRow > m.avail;
    var tight = !narrow && !twoRows && m.avail > 0 && m.needCenter > m.avail;

    navEl.classList.toggle('nav-narrow', narrow);
    navEl.classList.toggle('nav-collide', twoRows);
    navEl.classList.toggle('nav-tight', tight);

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
    publishNavHeight(h);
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
      // 三列 grid: 导航在中间, 两侧都是 1fr, 所以导航在整条顶栏里真正居中
      + '  display: grid; align-items: center; column-gap: 6px;'
      + '  grid-template-columns: minmax(0, 1fr) auto minmax(0, 1fr);'
      + '  height: ' + HEIGHT + 'px; padding: 0 10px;'
      + '  background: var(--card-bg);'
      + '  box-shadow: inset 0 -1px 0 var(--divider-color);'
      + '}'
      + '.topnav .nav-items a.nav-blocked { opacity: .45; }'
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
      + '.topnav .nav-controls {'
      + '  grid-column: 3; grid-row: 1; justify-self: end;'
      + '  display: flex; align-items: center; gap: 6px; min-width: 0;'
      + '}'
      // 居中放不下、但单行还放得下: 放弃居中, 导航靠左给右侧控件让位 (不重叠不换行)。
      + '.topnav.nav-tight { display: flex; }'
      // 导航占满控件左侧的空间, 控件才贴住右边缘 (不靠上来)
      + '.topnav.nav-tight .nav-items { flex: 1 1 auto; min-width: 0; justify-content: flex-start; }'
      + '.topnav.nav-tight .nav-controls { flex: 0 0 auto; }'
      // 连单行都放不下 (导航 + 控件超过可用宽度): 才分两行。
      // 这是桌面宽度下的两行, 标签保持图标+文字同一行, 只有窄屏才换成图标在上。
      // 这是桌面宽度下的两行, 标签保持图标+文字同一行, 只有窄屏才换成图标在上。
      + '.topnav.nav-collide {'
      + '  display: flex; flex-direction: column; align-items: stretch;'
      + '  height: auto; padding: 4px 10px 0; gap: 2px;'
      + '}'
      + '.topnav.nav-collide .nav-controls {'
      + '  order: -1; justify-content: flex-end; width: 100%;'
      + '}'
      + '.topnav.nav-collide .nav-items { width: 100%; justify-content: flex-start; padding-bottom: 2px; }'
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

  function emitStatus(detail) {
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
        if (els.text) els.text.textContent = t('status.connected');
        var started = 0;
        return Promise.resolve(resp.json ? resp.json() : null).then(function (st) {
          if (st && st.started_at) started = st.started_at;
          setStartedAt(started);
          markLogBlocked(!!(st && st.log_events_blocked));
          emitStatus({ state: 'ok' });
        });
      }
      if (resp.status === 401) {
        setStartedAt(0);
        if (els.dot) els.dot.className = 'dot';
        if (els.text) els.text.textContent = t('status.needToken');
        // 新浏览器: 直接弹 token 输入框; 只重试一次, 登录后仍 401 就停在提示上
        if (!retried && typeof global.ensureSession === 'function') {
          return global.ensureSession().then(function () {
            return probeStatus(true);
          }).catch(function () {
            if (els.dot) els.dot.className = 'dot bad';
            emitStatus({ state: 'needToken' });
          });
        }
        emitStatus({ state: 'needToken' });
        return;
      }
      if (els.dot) els.dot.className = 'dot bad';
      if (els.text) els.text.textContent = t('status.apiError', { status: resp.status });
      emitStatus({ state: 'apiError', status: resp.status });
    }).catch(function (err) {
      if (els.dot) els.dot.className = 'dot bad';
      if (els.text) els.text.textContent = t('status.unreachable');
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
    return controls;
  }

  // 顶栏横向滚动 (桌面): 触屏用手指拖, 桌面补两条 ——
  //   - 滚轮/触控板在导航上滚动时, 竖向滚动量当成横向 (否则鼠标滚轮只能滚页面)
  //   - 按住拖动 (pointer events), 拖过 4px 就吞掉随后的 click, 避免误跳转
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

    var drag = null;
    items.addEventListener('pointerdown', function (e) {
      if (e.pointerType === 'touch' || e.button !== 0) return;   // 手指交给原生滚动
      if (items.scrollWidth <= items.clientWidth) return;
      drag = { x: e.clientX, left: items.scrollLeft, moved: false, id: e.pointerId };
    });
    items.addEventListener('pointermove', function (e) {
      if (!drag) return;
      var dx = e.clientX - drag.x;
      if (!drag.moved && Math.abs(dx) < 4) return;
      drag.moved = true;
      items.classList.add('nav-dragging');
      items.scrollLeft = drag.left - dx;
      if (items.setPointerCapture && drag.id != null) {
        try { items.setPointerCapture(drag.id); } catch (_) {}
      }
    });
    function endDrag() {
      if (!drag) return;
      var moved = drag.moved;
      drag = null;
      items.classList.remove('nav-dragging');
      if (moved) {
        // 拖动结束时吞掉这次 click (捕获阶段, 免得链接被点开)
        var swallow = function (ev) {
          ev.preventDefault();
          ev.stopPropagation();
          items.removeEventListener('click', swallow, true);
        };
        items.addEventListener('click', swallow, true);
        setTimeout(function () { items.removeEventListener('click', swallow, true); }, 0);
      }
    }
    items.addEventListener('pointerup', endDrag);
    items.addEventListener('pointercancel', endDrag);
    items.addEventListener('pointerleave', endDrag);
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
      if (item.href === 'dae_log.html') logLink = a;
      if (isCurrent) currentLink = a;
    });

    nav.appendChild(items);
    wireNavScroll(items);
    nav.appendChild(buildControls());

    hideEmptyRedirectEntry(items);

    navEl = nav;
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
      syncShellHeight();
      // 两行模式下重新把当前项滚进视野: 行高变了, 滚动位置可能偏了
      if (navEl && (navEl.classList.contains('nav-narrow') || navEl.classList.contains('nav-collide'))) {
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
    probeStatus: probeStatus,
    // 窄屏布局: applyNarrow 供窗口尺寸变化与测试调用
    NARROW_MAX: NARROW_MAX, applyNarrow: applyNarrow, isNarrow: isNarrow,
    nav: function () { return navEl; }
  };
})(window);
