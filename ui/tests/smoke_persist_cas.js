// 写回配置的 CAS: 面板发送 from/to, 服务端 409 时面板提示且不改动
const path = require('path');
const UI = path.join(__dirname, '..');
const fs = require('fs');

let fail = 0;
const eq = (label, got, want) => {
  const ok = JSON.stringify(got) === JSON.stringify(want);
  if (!ok) fail++;
  console.log(`${ok ? 'ok  ' : 'FAIL'} ${label}: ${JSON.stringify(got)}${ok ? '' : ' want ' + JSON.stringify(want)}`);
};

// 载入某个面板的内联脚本, 用桩接管 apiJSON/alert
function loadPanel(file, opts) {
  opts = opts || {};
  const src = fs.readFileSync(UI + '/' + file, 'utf8');
  const inline = [...src.matchAll(/<script(?![^>]*\bsrc=)[^>]*>([\s\S]*?)<\/script>/g)].map(m => m[1])[0];
  const calls = [];
  const alerts = [];
  const apiJSON = async (url, o) => {
    calls.push({ url, body: o && o.body ? JSON.parse(o.body) : null, method: o && o.method });
    if (opts.conflict && String(url).includes('/api/redirects/')) {
      throw new Error('redirect conflict: config says "mix", request expected "v4"');
    }
    return opts.reply || { persisted: { file: 'config.d/group.dae' } };
  };
  const apiText = async () => '';
  const el = () => ({
    children: [], style: {}, className: '', textContent: '', value: '', checked: true, disabled: false,
    appendChild(c) { this.children.push(c); return c; }, insertBefore(c) { this.children.unshift(c); return c; },
    addEventListener() {}, querySelector: () => null, querySelectorAll: () => [],
    setAttribute() {}, getAttribute: () => null,
    classList: { add() {}, remove() {}, toggle() {}, contains: () => false },
  });
  const document = {
    getElementById: () => el(), createElement: el, createElementNS: (_, t) => el(t),
    createTextNode: () => ({}), addEventListener() {}, querySelector: () => null,
    querySelectorAll: () => [], body: el(), documentElement: { style: {}, setAttribute() {}, classList: { add() {} } },
  };
  const store = {};
  const localStorage = { getItem: k => (k in store ? store[k] : null), setItem: (k, v) => { store[k] = String(v); } };
  const win = {
    document, localStorage,
    location: { pathname: '/' + file, search: '', href: '' },
    navigator: { languages: ['zh-CN'] }, matchMedia: () => ({ matches: false, addEventListener() {} }),
    history: { replaceState() {} }, URLSearchParams, URL,
  };
  win.window = win;
  for (const f of ['theme.js', 'i18n.js']) {
    new Function('window','document','navigator','localStorage','location','history','URL','URLSearchParams','matchMedia',
      fs.readFileSync(UI + '/' + f, 'utf8'))(
      win, document, win.navigator, localStorage, win.location, win.history, URL, URLSearchParams, win.matchMedia);
  }
  const fn = new Function('window','document','t','I18N','apiJSON','apiText','alert','setInterval','console',
    inline + '\nreturn { updateRedirect: typeof updateRedirect !== "undefined" ? updateRedirect : null,' +
    ' savePriority: typeof savePriority !== "undefined" ? savePriority : null };');
  const mod = fn(win, document, (k, v) => win.I18N.t(k, v), win.I18N, apiJSON, apiText,
    m => alerts.push(m), () => 0, console);
  return { mod, calls, alerts };
}

(async () => {
  // ---- dae_redir: 带 from/to, 409 时提示且不重复提交 ----
  const r = loadPanel('dae_redir.html', { conflict: true });
  const btn = { textContent: '', disabled: false };
  await r.mod.updateRedirect('fb', 'mix', 'us', true, btn);
  eq('PUT 路径与 body', r.calls.map(c => [c.url.split('/').pop(), c.body]), [['fb', { to: 'us', persist: true, from: 'mix' }]]);
  eq('冲突时提示写回被拒绝', /写回被拒绝/.test(r.alerts[0] || ''), true);
  eq('按钮恢复可用', btn.disabled, false);

  // 勾掉写回: 不带 from (服务端跳过校验)
  const r2 = loadPanel('dae_redir.html', { reply: {} });
  r2.calls.length = 0;
  await r2.mod.updateRedirect('fb', 'mix', 'us', false, { textContent: '', disabled: false });
  eq('不写回时不发 from', r2.calls[0].body, { to: 'us', persist: false });

  // ---- dae_pri: from 是该单元加载时的 spec ----
  const p = loadPanel('dae_pri.html', { reply: { persisted: { file: 'g.dae', dialers_on_line: 2 } } });
  const unit = { set: true, spec: '1,2(,150ms)', dialers: [{ name: 'd1', subtag: 'x' }] };
  const inputPri = { value: '2' };
  const persistBox = { checked: true };
  await p.mod.savePriority('mix', unit, inputPri, persistBox, { textContent: '', disabled: false });
  eq('priority 带 from', p.calls[0].body, { dialer: 'd1', subtag: 'x', priority: '2', persist: true, from: '1,2(,150ms)' });

  // 未设置的单元: from 为空串
  p.calls.length = 0;
  const unitUnset = { set: false, spec: '0', dialers: [{ name: 'd2', subtag: '' }] };
  await p.mod.savePriority('mix', unitUnset, { value: '5' }, { checked: true }, { textContent: '', disabled: false });
  eq('未设置时 from=""', p.calls[0].body.from, '');

  console.log(fail ? 'FAIL' : 'ok   全部通过');
  process.exit(fail ? 1 : 0);
})();
