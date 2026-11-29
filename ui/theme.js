// SPDX-License-Identifier: AGPL-3.0-only
//
// 面板主题 (light / dark / auto), 单文件, 同步加载.
//
// 解析顺序:
//   1. ?theme=light|dark|auto   -- 只影响本次浏览, 不写 localStorage
//   2. localStorage['dae.theme'] (light|dark|auto)
//   3. auto (跟随系统 prefers-color-scheme)
//
// 实际生效值写到 <html data-theme="light|dark">, CSS 只有两套 token:
//   :root { ...light... }
//   :root[data-theme="dark"] { ...dark... }
// auto 模式下监听系统变化实时切换.
//
// 开关: 由顶部导航 (nav.js) 调用 createSwitch() 渲染, 主题模块只负责生成与同步.
// 订阅: THEME.onChange(fn) 用于 canvas 重绘这类非 CSS 的部分.
(function (global) {
  'use strict';

  var MODES = ['auto', 'light', 'dark'];
  var STORE_KEY = 'dae.theme';

  function normalize(v) {
    if (!v) return null;
    v = String(v).toLowerCase();
    return MODES.indexOf(v) >= 0 ? v : null;
  }

  function fromQuery() {
    try {
      return normalize(new URLSearchParams(location.search).get('theme'));
    } catch (_) {
      return null;
    }
  }

  function fromStorage() {
    try {
      return normalize(localStorage.getItem(STORE_KEY));
    } catch (_) {
      return null;
    }
  }

  var systemDark = global.matchMedia
    ? global.matchMedia('(prefers-color-scheme: dark)')
    : null;

  var queryTheme = fromQuery();     // ?theme= 只影响本次浏览
  var mode = queryTheme || fromStorage() || 'auto';   // auto | light | dark

  function resolve(nextMode) {
    if (nextMode === 'light' || nextMode === 'dark') return nextMode;
    return systemDark && systemDark.matches ? 'dark' : 'light';
  }

  var listeners = [];

  function emit() {
    var resolved = resolve(mode);
    for (var i = 0; i < listeners.length; i++) {
      try { listeners[i](resolved, mode); } catch (_) {}
    }
  }

  // 把生效主题写到 <html>, 同时同步 color-scheme / theme-color / 开关状态
  function apply() {
    var resolved = resolve(mode);
    var html = document.documentElement;
    html.setAttribute('data-theme', resolved);
    // color-scheme 让浏览器自己把表单控件与滚动条切成深色
    html.style.colorScheme = resolved;

    var meta = document.querySelector('meta[name="theme-color"]');
    if (meta) {
      meta.setAttribute('content', resolved === 'dark' ? '#1c1c1e' : '#f5f5f7');
    }
    syncSwitch();
    return resolved;
  }

  function setMode(next) {
    if (MODES.indexOf(next) < 0) return mode;
    mode = next;
    try { localStorage.setItem(STORE_KEY, next); } catch (_) {}
    // 显式选择后, URL 里的 ?theme= 不再是"临时视图"
    if (queryTheme) {
      try {
        var url = new URL(location.href);
        url.searchParams.delete('theme');
        history.replaceState(null, '', url.pathname + url.search + url.hash);
      } catch (_) {}
      queryTheme = null;
    }
    apply();
    emit();
    return mode;
  }

  // 开关状态: 三态分段控件
  function syncSwitch() {
    var nodes = document.querySelectorAll('[data-theme-mode]');
    for (var i = 0; i < nodes.length; i++) {
      nodes[i].classList.toggle('on', nodes[i].getAttribute('data-theme-mode') === mode);
    }
  }

  var ICON = { auto: 'auto', light: '☀', dark: '☾' };
  // 标题走 i18n; theme.js 先于 i18n.js 加载, 所以到 mount 时才取
  function titleFor(m) {
    if (typeof global.t === 'function') return global.t('theme.' + m);
    return m;
  }

  function buildSwitch() {
    var box = document.createElement('span');
    box.className = 'theme-switch';
    MODES.forEach(function (m) {
      var btn = document.createElement('button');
      btn.type = 'button';
      btn.setAttribute('data-theme-mode', m);
      btn.textContent = ICON[m];
      btn.title = titleFor(m);
      // 初始高亮直接按当前模式设置: 控件往往在插入文档之前就构建好,
      // 那时 syncSwitch() 的 querySelectorAll 还看不到它.
      if (m === mode) btn.classList.add('on');
      box.appendChild(btn);
    });
    box.addEventListener('click', function (e) {
      var btn = e.target.closest('button[data-theme-mode]');
      if (btn) setMode(btn.getAttribute('data-theme-mode'));
    });
    return box;
  }

  // 控件由顶部导航统一渲染 (nav.js 调用), 这里只负责生成与状态同步.
  function mount(container) {
    var box = buildSwitch();
    if (container) container.appendChild(box);
    syncSwitch();
    return box;
  }

  global.THEME = {
    get mode() { return mode; },                 // auto|light|dark
    get resolved() { return resolve(mode); },    // light|dark
    set: setMode,
    apply: apply,
    onChange: function (fn) { if (typeof fn === 'function') listeners.push(fn); },
    // 生成三态开关并挂到给定容器 (nav.js 用)
    createSwitch: function (container) { return mount(container); },
    // 页面跳转时把 ?theme= 带过去
    withTheme: function (href) {
      if (!queryTheme) return href;
      return href + (href.indexOf('?') >= 0 ? '&' : '?') + 'theme=' + queryTheme;
    }
  };

  // 首屏: 尽早写 data-theme (脚本在 head 同步执行)
  apply();

  // 系统主题变化: auto 模式下实时跟随
  if (systemDark) {
    var onChange = function () {
      if (mode === 'auto') { apply(); emit(); }
    };
    if (systemDark.addEventListener) systemDark.addEventListener('change', onChange);
    else if (systemDark.addListener) systemDark.addListener(onChange);
  }


})(window);
