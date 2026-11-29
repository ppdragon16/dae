// nav.js: 配置里没有 redirect 时隐藏 dae_redir 入口; 有 redirect / 未登录时保持可见
const path = require('path');
const UI = path.join(__dirname, '..');
const fs = require('fs');

function el(tag) {
  const n = {
    tagName: tag, children: [], attrs: {}, style: {}, textContent: '', className: '', hidden: false,
    setAttribute(k, v) { this.attrs[k] = v; }, getAttribute(k) { return this.attrs[k]; },
    appendChild(c) { this.children.push(c); return c; },
    insertBefore(c) { this.children.unshift(c); return c; },
    addEventListener() {},
    querySelector(sel) {
      // nav 里按 data-nav 找入口
      const m = /^\[data-nav="(.+)"\]$/.exec(sel);
      if (m) return this.children.find(c => c.attrs && c.attrs['data-nav'] === m[1]) || null;
      return null;
    },
    classList: { add() {}, remove() {}, toggle() {}, contains() { return false; } },
  };
  Object.defineProperty(n, 'firstChild', { get: () => n.children[0] || null });
  return n;
}

function run(redirects, opts) {
  opts = opts || {};
  const store = {};
  const localStorage = { getItem: k => (k in store ? store[k] : null), setItem: (k, v) => { store[k] = String(v); } };
  const body = el('body');
  const document = {
    documentElement: { style: {}, classList: { add() {}, remove() {} }, setAttribute() {} },
    body,
    getElementById: () => null,
    createElement: el, createElementNS: (_, t) => el(t),
    querySelector: () => null, querySelectorAll: () => [],
    handlers: {},
    addEventListener(ev, fn) { (this.handlers[ev] = this.handlers[ev] || []).push(fn); },
    fire(ev) { (this.handlers[ev] || []).forEach(fn => fn()); },
    head: el('head'),
    title: 'x',
  };
  const win = {
    document,
    localStorage: { getItem: () => null, setItem() {} },
    location: { pathname: '/ui/index.html', search: '', href: 'http://x/ui/index.html' },
    navigator: { languages: ['zh-CN'] }, matchMedia: () => ({ matches: false, addEventListener() {} }),
    history: { replaceState() {} }, URLSearchParams, URL,
  };
  win.window = win;
  const fetchStub = () => Promise.resolve(opts.unauthorized
    ? { ok: false, status: 401 }
    : { ok: true, json: async () => redirects });
  new Function('window','document','navigator','localStorage','location','history','URL','URLSearchParams','matchMedia','fetch',
    fs.readFileSync(UI + '/theme.js', 'utf8'))(win, document, win.navigator, localStorage, win.location, win.history, URL, URLSearchParams, win.matchMedia, fetchStub);
  new Function('window','document','navigator','localStorage','location','history','URL','URLSearchParams','matchMedia','fetch',
    fs.readFileSync(UI + '/i18n.js', 'utf8'))(win, document, win.navigator, localStorage, win.location, win.history, URL, URLSearchParams, win.matchMedia, fetchStub);
  new Function('window','document','navigator','localStorage','location','history','URL','URLSearchParams','matchMedia','fetch',
    fs.readFileSync(UI + '/nav.js', 'utf8'))(win, document, win.navigator, localStorage, win.location, win.history, URL, URLSearchParams, win.matchMedia, fetchStub);
  document.fire('DOMContentLoaded');
  return body;
}

let fail = 0;
const eq = (label, got, want) => {
  const ok = JSON.stringify(got) === JSON.stringify(want);
  if (!ok) fail++;
  console.log(`${ok ? 'ok  ' : 'FAIL'} ${label}: ${JSON.stringify(got)}${ok ? '' : ' want ' + JSON.stringify(want)}`);
};

const redirLink = body => {
  // body 里还有读屏用的 h1, 所以按 class 找 topnav
  const nav = body.children.find(c => c.className === 'topnav');
  if (!nav) return null;
  const items = nav.children.find(c => c.className === 'nav-items');
  return items ? items.querySelector('[data-nav="dae_redir.html"]') : null;
};

// 每个入口都带 data-nav
const bodyOk = run([{ outbound: 'a', redirect: 'b' }]);
eq('入口存在', !!redirLink(bodyOk), true);

setTimeout(() => {
  eq('有 redirect 时未被隐藏', redirLink(bodyOk).hidden, false);

  const bodyEmpty = run([{ outbound: 'a' }, { outbound: 'b' }]);
  const body401 = run(null, { unauthorized: true });

  setTimeout(() => {
    eq('没有 redirect 时隐藏', redirLink(bodyEmpty).hidden, true);
    eq('未登录 (401) 时未被隐藏 (fail-open)', redirLink(body401).hidden, false);
    console.log(fail ? 'FAIL' : 'ok   全部通过');
    process.exit(fail ? 1 : 0);
  }, 20);
}, 20);
