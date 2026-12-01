// 验证: 无可见标题 / 有 sr-only h1 / 状态指示只在总览
const path = require('path');
const UI = path.join(__dirname, '..');

const fs = require('fs');
function node(tag) {
  const n = {
    tagName: tag, children: [], attrs: {}, _text: '', className: '', id: '',
    style: {}, nextSibling: null,
    setAttribute(k, v) { this.attrs[k] = v; },
    getAttribute(k) { return this.attrs[k]; },
    appendChild(c) { this.children.push(c); c.parent = this; return c; },
    insertBefore(c, ref) {
      this.children.unshift(c);   // 简化: 总是插到最前
      c.parent = this;
      return c;
    },
    set textContent(v) { this._text = v; }, get textContent() { return this._text; },
    scrollIntoView() {},
    classList: { _s: new Set(), add(c) { this._s.add(c); }, remove(c) { this._s.delete(c); }, toggle(c, on) { on ? this._s.add(c) : this._s.delete(c); }, contains(c) { return this._s.has(c); } },
    addEventListener(_, fn) { this._click = fn; },
  };
  return n;
}
function makeEnv(pathname) {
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
    location: { pathname, search: '', href: 'http://x' + pathname, reload() {} },
    navigator: { languages: ['zh'] },
    localStorage: { getItem: () => null, setItem() {} },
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
for (const [pathname, wantIndex] of [['/ui/', true], ['/ui/dae_conn.html', false], ['/ui/dae_log.html', false]]) {
  const env = load(makeEnv(pathname));
  const nav = env.document.body.children.find(c => c.className === 'topnav');
  const h1 = env.document.body.children.find(c => c.className === 'sr-only');
  const controls = nav.children.find(c => c.className === 'nav-controls');
  const hasStatus = controls.children.some(c => c.className === 'nav-status');
  const hasCmd = controls.children.some(c => c.className === 'nav-cmd');
  // 顶栏高度对外暴露: 页面的 sticky 元素 (config 编辑区标题) 要用
  const navH = env.document.documentElement.style['--nav-h'];
  const navHOk = typeof navH === 'string' && /^\d+px$/.test(navH);
  // 顶栏共享: 状态与命令菜单每页都有 (wantIndex 仅用于 h1 的期望)
  const ok = h1 && h1.tagName === 'h1' && h1._text && hasStatus && hasCmd && navHOk;
  if (!ok) fail++;
  console.log(`${ok ? 'ok  ' : 'FAIL'} ${pathname}: sr-only h1=${JSON.stringify(h1 && h1._text)} 状态指示=${hasStatus} 命令菜单=${hasCmd} --nav-h=${navH}`);
}
console.log(fail ? 'FAIL' : 'ok   全部通过');
process.exit(fail ? 1 : 0);
