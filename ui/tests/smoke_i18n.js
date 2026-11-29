// 用最小 DOM 桩验证 i18n.js 的行为 (不引 jsdom)
const path = require('path');
const UI = path.join(__dirname, '..');

const fs = require('fs');
function makeEnv(search, stored, navLangs) {
  const els = [];
  const document = {
    documentElement: {
      _attrs: {},
      setAttribute(k, v) { this._attrs[k] = v; },
      classList: { _s: new Set(), add(c) { this._s.add(c); } },
    },
    querySelectorAll: () => els,
  };
  const win = {
    document,
    location: { search: search || '', href: 'http://x/ui/index.html' + (search || '') },
    navigator: { languages: navLangs || [], language: (navLangs || [''])[0] },
    localStorage: {
      _m: stored ? { 'dae.lang': stored } : {},
      getItem(k) { return this._m[k] ?? null; },
      setItem(k, v) { this._m[k] = v; },
    },
    history: { replaceState() {} },
    URLSearchParams, URL,
  };
  win.window = win;
  return win;
}
function load(env) {
  const src = fs.readFileSync(UI + '/i18n.js', 'utf8');
  const fn = new Function('window', 'document', 'navigator', 'localStorage', 'location', 'history', 'URL', 'URLSearchParams', src);
  fn(env.window, env.document, env.navigator, env.localStorage, env.location, env.history, URL, URLSearchParams);
  return env.window.I18N;
}
const cases = [
  ['无任何线索', makeEnv('', null, []), 'zh'],
  ['浏览器是英文', makeEnv('', null, ['en-US', 'zh-CN']), 'en'],
  ['浏览器是中文', makeEnv('', null, ['zh-CN', 'en']), 'zh'],
  ['localStorage=en', makeEnv('', 'en', ['zh-CN']), 'en'],
  ['?lang=en 压过 localStorage=zh', makeEnv('?lang=en', 'zh', ['zh-CN']), 'en'],
  ['?lang=zh 压过 localStorage=en', makeEnv('?lang=zh', 'en', ['en-US']), 'zh'],
  ['非法 ?lang=xx 忽略', makeEnv('?lang=xx', 'en', []), 'en'],
];
let fail = 0;
for (const [name, env, want] of cases) {
  const i18n = load(env);
  const ok = i18n.lang === want;
  if (!ok) fail++;
  console.log(`${ok ? 'ok  ' : 'FAIL'} ${name}: lang=${i18n.lang} want=${want}`);
}
// 插值 + 回退 + setLang
let env = makeEnv('?lang=en', null, []);
let i18n = load(env);
console.log('t(带变量):', i18n.t('conn.closeFiltered', { n: 3 }));
console.log('t(缺 key 回退):', i18n.t('nope.missing'));
console.log('withLang:', i18n.withLang('dae_conn.html'));
i18n.setLang('zh');
console.log('setLang 后:', i18n.t('conn.closeAll'), '| localStorage =', env.window.localStorage.getItem('dae.lang'));
console.log('html[lang]:', env.document.documentElement._attrs.lang);
process.exit(fail ? 1 : 0);
