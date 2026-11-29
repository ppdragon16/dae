// 最小环境验证 theme.js 的解析/落盘/auto 跟随
const path = require('path');
const UI = path.join(__dirname, '..');

const fs = require('fs');
function env(search, stored, systemDark) {
  const attrs = {}, meta = { getAttribute(){}, setAttribute(k,v){ this._c = v; } };
  const document = {
    documentElement: {
      _attrs: attrs,
      style: {},
      setAttribute(k, v) { attrs[k] = v; },
      getAttribute(k) { return attrs[k]; },
    },
    querySelector: sel => sel.includes('theme-color') ? meta : null,
    querySelectorAll: () => [],
    addEventListener() {},
    createElement: () => ({ classList: { add(){} }, appendChild(){}, addEventListener(){}, setAttribute(){} }),
    body: { appendChild(){} },
    getElementById: () => null,
  };
  const mql = {
    matches: systemDark,
    addEventListener(_, fn) { this._fn = fn; },
  };
  const win = {
    document,
    location: { search: search || '', href: 'http://x/ui/index.html' },
    localStorage: {
      _m: stored ? { 'dae.theme': stored } : {},
      getItem(k) { return this._m[k] ?? null; },
      setItem(k, v) { this._m[k] = v; },
    },
    matchMedia: () => mql,
    history: { replaceState() {} },
    URLSearchParams, URL,
  };
  win.window = win;
  return { win, document, meta, mql };
}
function load(e) {
  const src = fs.readFileSync(UI + '/theme.js', 'utf8');
  new Function('window','document','navigator','localStorage','location','history','URL','URLSearchParams','matchMedia', src)(
    e.win, e.document, {}, e.win.localStorage, e.win.location, e.win.history, URL, URLSearchParams, e.win.matchMedia);
  return e.win.THEME;
}
let fail = 0;
const cases = [
  ['无线索 + 系统浅色', 'theme.js', env('', null, false), 'auto', 'light'],
  ['无线索 + 系统深色', 'theme.js', env('', null, true), 'auto', 'dark'],
  ['storage=dark', 'theme.js', env('', 'dark', false), 'dark', 'dark'],
  ['storage=auto + 系统深色', 'theme.js', env('', 'auto', true), 'auto', 'dark'],
  ['?theme=light 压过 storage=dark', 'theme.js', env('?theme=light', 'dark', true), 'light', 'light'],
  ['?theme=auto 压过 storage=dark', 'theme.js', env('?theme=auto', 'dark', true), 'auto', 'dark'],
  ['非法 ?theme=xx 忽略', 'theme.js', env('?theme=xx', 'dark', false), 'dark', 'dark'],
];
for (const [name, _f, e, wantMode, wantResolved] of cases) {
  const th = load(e);
  const ok = th.mode === wantMode && th.resolved === wantResolved
    && e.document.documentElement._attrs['data-theme'] === wantResolved;
  if (!ok) fail++;
  console.log(`${ok ? 'ok  ' : 'FAIL'} ${name}: mode=${th.mode} resolved=${th.resolved} data-theme=${e.document.documentElement._attrs['data-theme']}`);
}
// set() 落盘 + 清掉 ?theme=
let e = env('?theme=light', null, true);
let th = load(e);
let calls = 0;
th.onChange(() => calls++);
th.set('dark');
console.log('set(dark):', th.mode, '| storage =', e.win.localStorage.getItem('dae.theme'), '| listener calls =', calls);
// auto 跟随系统变化
e = env('', 'auto', false);
th = load(e);
const before = th.resolved;
e.mql.matches = true;
e.mql._fn();
console.log('auto 跟随系统变化:', before, '->', th.resolved);
process.exit(fail ? 1 : 0);
