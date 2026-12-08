// 验证 tab 标题: "<页面名> · dae", 中文/英文都跟随
const path = require('path');
const UI = path.join(__dirname, '..');

const fs = require('fs');
function node(tag) {
  return {
    tagName: tag, children: [], attrs: {}, _text: '', className: '', id: '', style: {}, nextSibling: null,
    setAttribute(k, v) { this.attrs[k] = v; },
    getAttribute(k) { return this.attrs[k]; },
    appendChild(c) { this.children.push(c); return c; },
    insertBefore(c) { this.children.unshift(c); return c; },
    set textContent(v) { this._text = v; }, get textContent() { return this._text; },
    scrollIntoView() {},
    classList: { _s: new Set(), add(c) { this._s.add(c); }, remove(c) { this._s.delete(c); }, toggle(c, on) { on ? this._s.add(c) : this._s.delete(c); }, contains(c) { return this._s.has(c); } },
    addEventListener() {},
  };
}
function makeEnv(pathname, lang) {
  const head = node('head'), body = node('body');
  body.firstChild = null;
  const document = {
    title: '', head, body,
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
    navigator: { languages: [lang] },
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
  return env.document.title;
}
let fail = 0;
const cases = [
  ['/ui/', 'zh-CN', '总览 · dae'],
  ['/ui/dae_conn.html', 'zh-CN', '连接 · dae'],
  ['/ui/dae_log_raw.html', 'zh-CN', '原始日志 · dae'],
  ['/ui/dae_static.html', 'zh-CN', '静态 DNS · dae'],
  ['/ui/dae_conn.html', 'en-US', 'Connections · dae'],
  ['/ui/dae_log.html', 'en-US', 'Log · dae'],
  ['/ui/', 'en-US', 'Overview · dae'],
];
for (const [path, lang, want] of cases) {
  const got = load(makeEnv(path, lang));
  const ok = got === want;
  if (!ok) fail++;
  console.log(`${ok ? 'ok  ' : 'FAIL'} ${path} [${lang}]: ${JSON.stringify(got)}${ok ? '' : ' want ' + JSON.stringify(want)}`);
}
// 静态 <title> 的形态: 兜底 "dae" + data-i18n 的 key (文案与导航标签同源)
const pages = ['index.html','dae_conf.html','dae_log.html','dae_log_raw.html','dae_conn.html',
               'dae_traffic.html','dae_dns.html','dae_dialer.html','dae_buffer.html','dae_redir.html','dae_static.html'];
for (const f of pages) {
  const m = fs.readFileSync(UI + '/' + f, 'utf8').match(/<title([^>]*)>([^<]*)<\/title>/);
  const ok = m && m[2].trim() === 'dae' && /data-i18n="title\.[A-Za-z]+"/.test(m[1]);
  if (!ok) { fail++; console.log('FAIL static title', f, m && m[2], m && m[1]); }
}

console.log(fail ? 'FAIL' : 'ok   全部通过');
process.exit(fail ? 1 : 0);
