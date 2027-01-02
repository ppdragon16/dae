// 顶栏命令菜单: 在总览页出现, 点开是六个动作, 执行时禁用/回填状态, 点别处收起
const path = require('path');
const fs = require('fs');
const UI = path.join(__dirname, '..');

function el(tag) {
  const n = {
    tagName: tag, children: [], attrs: {}, style: {}, textContent: '', className: '', hidden: false,
    _width: 340,
    setAttribute(k, v) { this.attrs[k] = v; }, getAttribute(k) { return this.attrs[k]; },
    removeAttribute(k) { delete this.attrs[k]; },
    appendChild(c) { this.children.push(c); return c; },
    insertBefore(c, ref) { this.children.unshift(c); return c; },
    removeChild(c) { this.children = this.children.filter(x => x !== c); },
    get clientWidth() { return this._width; },
    contains(node) { return this.children.includes(node); },
    addEventListener(ev, fn) { this._handlers = this._handlers || {}; this._handlers[ev] = fn; },
    classList: {
      _s: new Set(), add(c) { this._s.add(c); }, remove(c) { this._s.delete(c); },
      toggle(c, on) { on ? this._s.add(c) : this._s.delete(c); }, contains(c) { return this._s.has(c); },
    },
    set innerHTML(v) { if (v === '') this.children = []; this._html = v; },
    get innerHTML() { return this._html || ''; },
  };
  return n;
}

function load(pathname, opts) {
  opts = opts || {};
  const docs = {};
  const doc = {
    hidden: false, head: el('head'), body: el('body'),
    documentElement: { style: {}, setAttribute() {}, classList: { add() {}, remove() {} } },
    // 样式表按 id 判断是否已注入: 这里必须返回 null, 否则 injectStyle 直接跳过
    getElementById: id => (id === 'topnav-style' ? null : (docs[id] = docs[id] || el('div'))),
    createElement: el, createElementNS: (_, t) => el(t),
    addEventListener(ev, fn) { doc._handlers = doc._handlers || {}; doc._handlers[ev] = fn; },
    querySelector: () => null, querySelectorAll: () => [],
  };
  const store = {};
  const calls = [];
  const win = {
    document: doc,
    localStorage: { getItem: k => (k in store ? store[k] : null), setItem: (k, v) => { store[k] = String(v); } },
    location: { pathname, search: '', href: 'http://x' + pathname, reload() {} },
    navigator: { languages: ['zh-CN'] },
    matchMedia: () => ({ matches: false, addEventListener() {} }),
    history: { replaceState() {} },
    URLSearchParams, URL,
    api: async (url, o) => {
      calls.push([String(url), o && o.method]);
      if (opts.restartFails && String(url).includes('restart')) throw new Error('connection reset');
      if (opts.updateAllFails && String(url).includes('update/all')) throw new Error('connection reset');
      if (opts.smartUpdateFails && String(url) === '/api/config/update') throw new Error('connection reset');
      return {};
    },
    confirm: () => opts.confirmAnswer !== false,
    addEventListener() {}, removeEventListener() {},
  };
  win.window = win;
  for (const f of ['theme.js', 'i18n.js', 'nav.js']) {
    new Function('window','document','navigator','localStorage','location','history','URL','URLSearchParams','matchMedia',
      fs.readFileSync(UI + '/' + f, 'utf8'))(
      win, doc, win.navigator, win.localStorage, win.location, win.history, URL, URLSearchParams, win.matchMedia);
  }
  // nav.js 在 DOMContentLoaded 里注入
  if (doc._handlers && doc._handlers.DOMContentLoaded) doc._handlers.DOMContentLoaded();
  return { win, doc, calls, nav: doc.body.children.find(c => c.className === 'topnav') };
}

let fail = 0;
const eq = (label, got, want) => {
  const ok = JSON.stringify(got) === JSON.stringify(want);
  if (!ok) fail++;
  console.log(`${ok ? 'ok  ' : 'FAIL'} ${label}: ${JSON.stringify(got)}${ok ? '' : ' want ' + JSON.stringify(want)}`);
};

// ---- 菜单的悬停高亮: 面板底色与行悬停色必须不同 (深色主题下 --elevated-bg
// 和 --row-hover 是同一个值, 用前者做底色高亮就等于没有) ----
{
  const env0 = load('/ui/');
  const css = env0.doc.head.children
    .filter(c => c.tagName === 'style')
    .map(c => c.textContent || '').join('\n');
  eq('菜单项有悬停规则', /\.nav-cmd-item:hover\s*\{[^}]*background:\s*var\(--row-hover\)/.test(css), true);
  eq('面板底色不是 --elevated-bg (它与 --row-hover 撞色)', /\.nav-cmd-menu\s*\{[^}]*background:\s*var\(--card-bg\)/.test(css), true);
  // 两个主题里 --row-hover 与 --card-bg 都得是不同的值
  const index = fs.readFileSync(UI + '/index.html', 'utf8');
  const grab = (block, name) => {
    const m = new RegExp('--' + name + ':\\s*([^;]+);').exec(block);
    return m ? m[1].trim() : null;
  };
  const rootBlock = index.slice(0, index.indexOf('[data-theme="dark"]', index.indexOf('style')));
  const darkBlock = index.slice(index.indexOf('[data-theme="dark"]', index.indexOf('style')));
  eq('浅色: 悬停色不同于面板底色', grab(rootBlock, 'row-hover') !== grab(rootBlock, 'card-bg'), true);
  eq('深色: 悬停色不同于面板底色', grab(darkBlock, 'row-hover') !== grab(darkBlock, 'card-bg'), true);
  eq('菜单项有键盘焦点样式', /\.nav-cmd-item:focus-visible/.test(css), true);
  // 浅色主题的 --row-hover 太淡, 再给一层主色淡底 (不支持 color-mix 就退回上面那条)
  eq('有主色淡底作为增强', /color-mix\(in srgb, var\(--primary-color\) 10%, var\(--card-bg\)\)/.test(css), true);
}

// ---- 总览页: 有命令菜单 ----
const env = load('/ui/');
const controls = env.nav.children.find(c => c.className === 'nav-controls');
const cmdBox = controls.children.find(c => c.className === 'nav-cmd');
eq('总览页有命令菜单', !!cmdBox, true);
const btn = cmdBox.children[0];
const menu = cmdBox.children[1];
eq('菜单默认收起', menu.hidden, true);
eq('按钮 aria 状态', btn.getAttribute('aria-expanded'), 'false');
eq('六个动作', menu.children.slice(0, 6).map(c => c.getAttribute('data-cmd')),
   ['update', 'update-sub', 'update-geo', 'update-all', 'reload', 'restart']);
eq('动作文案', menu.children.slice(0, 5).map(c => c.textContent),
   ['dae update', 'dae update sub', 'dae update geo', 'dae update all', 'dae reload']);
eq('restart 用翻译后的名字', menu.children[5].textContent, env.win.I18N.t('action.restart'));
eq('restart 是危险项', /danger/.test(menu.children[5].className), true);

// 点按钮展开
btn._handlers.click({ stopPropagation() {} });
eq('展开后可见', menu.hidden, false);
eq('展开后 aria', btn.getAttribute('aria-expanded'), 'true');
btn._handlers.click({ stopPropagation() {} });
eq('再点收起', menu.hidden, true);

// 点别处收起
btn._handlers.click({ stopPropagation() {} });
env.doc._handlers.click({ target: el('div') });
eq('点别处收起', menu.hidden, true);

// ---- 执行一个动作 ----
(async () => {
  btn._handlers.click({ stopPropagation() {} });
  const subItem = menu.children[1];   // update-sub (第 2 项)
  subItem._handlers.click();
  await new Promise(r => setTimeout(r, 10));
  eq('POST 了对应接口', env.calls, [['/api/config/update/sub', 'POST']]);
  eq('成功后收起菜单', menu.hidden, true);
  const status = menu.children[6];
  eq('状态显示完成', /dae update sub/.test(status.textContent) && /✓/.test(status.textContent), true);
  eq('按钮恢复可用', subItem.disabled, false);
  eq('按钮文案恢复', subItem.textContent, 'dae update sub');

  // ---- update-geo ----
  const envGeo = load('/ui/');
  const boxGeo = envGeo.nav.children.find(c => c.className === 'nav-controls').children.find(c => c.className === 'nav-cmd');
  const menuGeo = boxGeo.children[1];
  boxGeo.children[0]._handlers.click({ stopPropagation() {} });
  menuGeo.children[2]._handlers.click();   // update-geo (第 3 项)
  await new Promise(r => setTimeout(r, 10));
  eq('update-geo 发到了对应接口', envGeo.calls, [['/api/config/update/geo', 'POST']]);
  eq('update-geo 状态显示完成', /dae update geo/.test(menuGeo.children[6].textContent) && /✓/.test(menuGeo.children[6].textContent), true);

  // ---- restart: 确认后请求断开也算已发出 (进程正在退出) ----
  const env2 = load('/ui/', { restartFails: true });
  const box2 = env2.nav.children.find(c => c.className === 'nav-controls').children.find(c => c.className === 'nav-cmd');
  const menu2 = box2.children[1];
  box2.children[0]._handlers.click({ stopPropagation() {} });
  menu2.children[5]._handlers.click();
  await new Promise(r => setTimeout(r, 10));
  eq('restart 发到了 /api/system/restart', env2.calls, [['/api/system/restart', 'POST']]);
  eq('restart 断开也算已发出', menu2.children[6].textContent, env2.win.I18N.t('action.restartSent'));
  eq('restart 后收起', menu2.hidden, true);

  // ---- update-all: 可能更新 api 或回退完整 reload, 断开也算已发出 ----
  const envAll = load('/ui/', { updateAllFails: true });
  const boxAll = envAll.nav.children.find(c => c.className === 'nav-controls').children.find(c => c.className === 'nav-cmd');
  const menuAll = boxAll.children[1];
  boxAll.children[0]._handlers.click({ stopPropagation() {} });
  menuAll.children[3]._handlers.click();   // update-all (第 4 项)
  await new Promise(r => setTimeout(r, 10));
  eq('update-all 发到了对应接口', envAll.calls, [['/api/config/update/all', 'POST']]);
  eq('update-all 断开也算已发出', menuAll.children[6].textContent, envAll.win.I18N.t('action.smartUpdateSent'));
  eq('update-all 后收起', menuAll.hidden, true);

  // ---- 无参数 update: 可能回退完整 reload 并重启 API server, 断开也算已发出 ----
  const envSmart = load('/ui/', { smartUpdateFails: true });
  const boxSmart = envSmart.nav.children.find(c => c.className === 'nav-controls').children.find(c => c.className === 'nav-cmd');
  const menuSmart = boxSmart.children[1];
  boxSmart.children[0]._handlers.click({ stopPropagation() {} });
  menuSmart.children[0]._handlers.click();   // 第一项 = dae update
  await new Promise(r => setTimeout(r, 10));
  eq('smart update 发到了 /api/config/update', envSmart.calls, [['/api/config/update', 'POST']]);
  eq('smart update 断开也算已发出', menuSmart.children[6].textContent, envSmart.win.I18N.t('action.smartUpdateSent'));
  eq('smart update 后收起', menuSmart.hidden, true);

  // ---- 取消确认就不发请求 ----
  const env3 = load('/ui/', { confirmAnswer: false });
  const box3 = env3.nav.children.find(c => c.className === 'nav-controls').children.find(c => c.className === 'nav-cmd');
  const menu3 = box3.children[1];
  box3.children[0]._handlers.click({ stopPropagation() {} });
  menu3.children[5]._handlers.click();
  await new Promise(r => setTimeout(r, 10));
  eq('取消确认则不发请求', env3.calls, []);

  // ---- 顶栏共享: 其它页面也有同样的菜单与状态 ----
  const other = load('/ui/dae_conn.html');
  const otherControls = other.nav.children.find(c => c.className === 'nav-controls');
  const otherCmd = otherControls.children.find(c => c.className === 'nav-cmd');
  eq('非总览页也有命令菜单', !!otherCmd, true);
  eq('非总览页也有状态簇', !!otherControls.children.find(c => c.className === 'nav-status'), true);
  eq('非总览页菜单同样是六项', otherCmd.children[1].children.slice(0, 6).map(c => c.getAttribute('data-cmd')),
     ['update', 'update-sub', 'update-geo', 'update-all', 'reload', 'restart']);

  console.log(fail ? 'FAIL' : 'ok   全部通过');
  process.exit(fail ? 1 : 0);
})();
