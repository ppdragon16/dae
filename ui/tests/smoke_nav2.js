// 验证: 导航里同时有主题与语言开关, 语言切换写 localStorage 并触发重载
const path = require('path');
const UI = path.join(__dirname, '..');

const fs = require('fs');
function node(tag) {
  const n = {
    tagName: tag, children: [], attrs: {}, _text: '', className: '', id: '',
    style: {},
    setAttribute(k, v) { this.attrs[k] = v; },
    getAttribute(k) { return this.attrs[k]; },
    appendChild(c) { this.children.push(c); return c; },
    insertBefore(c) { this.children.unshift(c); return c; },
    set textContent(v) { this._text = v; }, get textContent() { return this._text; },
    scrollIntoView() {},
    addEventListener(_, fn) { this._click = fn; },
    classList: { _s: new Set(), add(c) { this._s.add(c); }, remove(c) { this._s.delete(c); }, toggle(c, on) { on ? this._s.add(c) : this._s.delete(c); }, contains(c) { return this._s.has(c); } },
  };
  return n;
}
function makeEnv(pathname, search, stored) {
  const head = node('head'), body = node('body');
  body.firstChild = null;
  const document = {
    title: '',
    head, body,
    documentElement: { style: {}, setAttribute() {}, classList: { add() {} } },
    createElement: node,
    getElementById: () => null,
    querySelector: () => null,
    querySelectorAll: () => [],
    addEventListener: (_, fn) => { document._ready = fn; },
  };
  const win = {
    document,
    location: {
      pathname, search: search || '', href: 'http://x' + pathname + (search || ''),
      reloadCount: 0, reload() { this.reloadCount++; },
    },
    navigator: { languages: ['en'] },
    localStorage: {
      _m: stored ? Object.assign({}, stored) : {},
      getItem(k) { return this._m[k] ?? null; },
      setItem(k, v) { this._m[k] = v; },
    },
    history: { replaceState() {} },
    matchMedia: () => ({ matches: false, addEventListener() {} }),
    URLSearchParams, URL,
  };
  win.window = win;
  return { win, document };
}
function load(env) {
  for (const f of ['theme.js', 'i18n.js', 'nav.js']) {
    const src = fs.readFileSync(UI + '/' + f, 'utf8');
    new Function('window','document','navigator','localStorage','location','history','URL','URLSearchParams','matchMedia', src)(
      env.win, env.document, env.win.navigator, env.win.localStorage, env.win.location,
      env.win.history, URL, URLSearchParams, env.win.matchMedia);
  }
  env.document._ready && env.document._ready();
  return env;
}
let fail = 0;
const env = load(makeEnv('/ui/dae_conn.html', '', { 'dae.lang': 'zh', 'dae.theme': 'dark' }));
const nav = env.document.body.children.find(c => c.className === 'topnav');
const controls = nav.children.find(c => c.className === 'nav-controls');
// 顶栏是共享的: 状态簇 + 命令菜单 + 主题 + 语言, 每页都一样
const byClass = cls => controls.children.find(c => c.className === cls);
const themeBox = byClass('theme-switch');
const langBox = byClass('nav-seg');
const hasStatus = !!byClass('nav-status');
const hasCmd = !!byClass('nav-cmd');
console.log('控件数:', controls.children.length, '| theme buttons:', themeBox.children.length,
            '| lang buttons:', langBox.children.length, '| 状态:', hasStatus, '| 命令菜单:', hasCmd);
if (controls.children.length !== 4) fail++;
if (!hasStatus || !hasCmd) fail++;
if (themeBox.children.length !== 3) fail++;
// 主题: dark 应高亮
const themeOn = themeBox.children.filter(b => b.classList._s.has('on')).map(b => b.attrs['data-theme-mode']);
console.log('主题高亮:', themeOn);
if (themeOn.join(',') !== 'dark') fail++;
// 语言: zh 应高亮
const langOn = langBox.children.filter(b => b.classList._s.has('on')).map(b => b.attrs['data-lang']);
console.log('语言高亮:', langOn);
if (langOn.join(',') !== 'zh') fail++;
// 点 EN: 应写 localStorage 并 reload
langBox._click({ target: { closest: () => langBox.children[1] } });
console.log('点 EN 后 localStorage.dae.lang =', env.win.localStorage.getItem('dae.lang'),
            '| reload 次数 =', env.win.location.reloadCount);
if (env.win.localStorage.getItem('dae.lang') !== 'en' || env.win.location.reloadCount !== 1) fail++;
console.log(fail ? 'FAIL' : 'ok   全部通过');
process.exit(fail ? 1 : 0);
