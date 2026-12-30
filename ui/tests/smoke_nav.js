// 最小 DOM 桩: 验证当前页判定、参数透传、aria-current
const path = require('path');
const UI = path.join(__dirname, '..');

const fs = require('fs');
function makeEnv(pathname, search) {
  const added = [];
  function node(tag) {
    return {
      tagName: tag, children: [], attrs: {}, _text: '',
      className: '', id: '',
      setAttribute(k, v) { this.attrs[k] = v; },
      getAttribute(k) { return this.attrs[k]; },
      appendChild(c) { this.children.push(c); return c; },
      insertBefore(c) { this.children.unshift(c); return c; },
      set textContent(v) { this._text = v; }, get textContent() { return this._text; },
      scrollIntoView() {},
      classList: {
        _s: new Set(), add(c) { this._s.add(c); }, remove(c) { this._s.delete(c); },
        toggle(c, on) { on ? this._s.add(c) : this._s.delete(c); }, contains(c) { return this._s.has(c); },
      },
      addEventListener(_, fn) { this._click = fn; },
    };
  }
  const head = node('head');
  const body = node('body');
  body.style = {};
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
    location: { pathname, search: search || '', href: 'http://x' + pathname + (search || '') },
    navigator: { languages: ['en'] },
    localStorage: { getItem: () => null, setItem() {} },
    history: { replaceState() {} },
    matchMedia: () => ({ matches: false, addEventListener() {} }),
    URLSearchParams, URL,
  };
  win.window = win;
  return { win, document, added };
}
function load(env) {
  // 先加载 i18n/theme (nav 依赖它们做参数透传), 再加载 nav
  for (const f of ['theme.js', 'i18n.js', 'nav.js']) {
    const src = fs.readFileSync(UI + '/' + f, 'utf8');
    new Function('window','document','navigator','localStorage','location','history','URL','URLSearchParams','matchMedia', src)(
      env.win, env.document, env.win.navigator, env.win.localStorage, env.win.location,
      env.win.history, URL, URLSearchParams, env.win.matchMedia);
  }
  env.document._ready && env.document._ready();
  return env;
}
const cases = [
  ['/ui/',              '',          'index.html'],
  ['/ui/index.html',    '',          'index.html'],
  ['/ui/dae_conn.html', '',          'dae_conn.html'],
];
let fail = 0;
for (const [pathname, search, wantCurrent] of cases) {
  const env = load(makeEnv(pathname, search));
  const nav = env.document.body.children.find(c => c.className === 'topnav');
  if (!nav || nav.className !== 'topnav') { fail++; console.log('FAIL no nav for', pathname); continue; }
  const items = nav.children.find(c => c.className === 'nav-items');
  const cur = items.children.filter(a => a.attrs['aria-current'] === 'page').map(a => a.href);
  const ok = cur.length === 1 && cur[0] === wantCurrent;
  if (!ok) fail++;
  console.log(`${ok ? 'ok  ' : 'FAIL'} ${pathname}: current=${JSON.stringify(cur)}`);
  if (!ok) console.log('    items:', items.children.map(a => a.href).join(','));
}
// 参数透传: ?lang=en&theme=dark 时要带到每个链接
const env = load(makeEnv('/ui/dae_conn.html', '?lang=en&theme=dark'));
const nav = env.document.body.children.find(c => c.className === 'topnav');
const items2 = nav.children.find(c => c.className === 'nav-items');
const hrefs = items2.children.map(a => a.href);
const allCarry = hrefs.every(h => h.includes('lang=en') && h.includes('theme=dark'));
console.log(`${allCarry ? 'ok  ' : 'FAIL'} 参数透传: ${hrefs[1]}`);
if (!allCarry) fail++;
// 顺序: Overview, Config, Log, Raw Log, DNS, Dialers, Traffic, Connections,
// Redirects, Static DNS, Buffer pools
console.log('导航顺序:', items2.children.map(a => a.getAttribute('data-nav')).join(' | '));
const wantOrder = ['index.html', 'dae_conf.html', 'dae_log.html',
                   'dae_dns.html', 'dae_dialer.html', 'dae_traffic.html', 'dae_conn.html',
                   'dae_buffer.html'];
const gotOrder = items2.children.map(a => a.getAttribute('data-nav'));
console.log(`${JSON.stringify(gotOrder) === JSON.stringify(wantOrder) ? 'ok  ' : 'FAIL'} 导航顺序固定`);
if (JSON.stringify(gotOrder) !== JSON.stringify(wantOrder)) fail++;

// 标签翻译 (浏览器语言 en)
const labels = items2.children.map(a => a.children[1].textContent);
console.log('英文标签:', labels.join(' | '));
// 顶栏切换项不再带重复的 hover title / data-i18n-title
const withHint = items2.children.filter(a => a.attrs['data-i18n-title'] || a.attrs.title || a.title);
console.log(`${withHint.length === 0 ? 'ok  ' : 'FAIL'} 导航项无冗余 hover hint (${withHint.length})`);
if (withHint.length !== 0) fail++;
process.exit(fail ? 1 : 0);
