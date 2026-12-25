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
    if (opts.conflictPriority && o && o.method === 'PUT' && String(url).includes('/api/dialers')) {
      throw new Error('priority conflict: config says "1", request expected "9"');
    }
    if (opts.conflictStatic && String(url).includes('/api/static/')) {
      throw new Error('static conflict: config says "1.1.1.1", request expected "7.7.7.7"');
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
    history: { replaceState() {} }, URLSearchParams, URL, addEventListener() {},
  };
  win.window = win;
  for (const f of ['theme.js', 'i18n.js', 'chart.js']) {   // chart.js: 页面顶层的 HIST.historyClient
    new Function('window','document','navigator','localStorage','location','history','URL','URLSearchParams','matchMedia',
      fs.readFileSync(UI + '/' + f, 'utf8'))(
      win, document, win.navigator, localStorage, win.location, win.history, URL, URLSearchParams, win.matchMedia);
  }
  const fn = new Function('window','document','t','I18N','HIST','CHART','RANGE','PROM','api','apiJSON','apiText','alert','setInterval','console',
    inline + '\nreturn { savePriority: typeof savePriority !== "undefined" ? savePriority : null,' +
    ' putEntry: typeof putEntry !== "undefined" ? putEntry : null };');
  const stubApi = async () => ({ ok: false, status: 500, json: async () => ({}) });
  const mod = fn(win, document, (k, v) => win.I18N.t(k, v), win.I18N, win.HIST, win.CHART, win.RANGE, win.PROM,
    stubApi, apiJSON, apiText, m => alerts.push(m), () => 0, console);
  return { mod, calls, alerts };
}

(async () => {
  // ---- dae_dialer (原 dae_pri): from 是该单元加载时的 spec ----
  const p = loadPanel('dae_dialer.html', { reply: { persisted: { file: 'g.dae', dialers_on_line: 2 } } });
  const unit = { set: true, spec: '1,2(,150ms)', dialers: [{ name: 'd1', subtag: 'x' }] };
  const inputPri = { value: '2' };
  const persistBox = { checked: true };
  await p.mod.savePriority('mix', unit, inputPri, persistBox, { textContent: '', disabled: false });
  eq('priority 带 from', p.calls[0].body, { outbound: 'mix', dialer: 'd1', subtag: 'x', priority: '2', persist: true, from: '1,2(,150ms)' });

  // 冲突时: 输入框退回 spec, 未设置的退回空白并重新禁用保存
  const pc = loadPanel('dae_dialer.html', { conflictPriority: true });
  const inputPriC = { value: '9', _sync() { this.synced = this.value.trim() === ''; } };
  // 用新的 unit: 上一次成功的保存会把 unit.spec 更新成新值
  const unitConflict = { set: true, spec: '1,2(,150ms)', dialers: [{ name: 'd1', subtag: 'x' }] };
  await pc.mod.savePriority('mix', unitConflict, inputPriC, { checked: true }, { textContent: '', disabled: false });
  eq('priority 冲突时输入框回滚', inputPriC.value, '1,2(,150ms)');
  // 未设置的单元: from 为空串
  p.calls.length = 0;
  const unitUnset = { set: false, spec: '0', dialers: [{ name: 'd2', subtag: '' }] };
  await p.mod.savePriority('mix', unitUnset, { value: '5' }, { checked: true }, { textContent: '', disabled: false });
  eq('未设置时 from=""', p.calls[0].body.from, '');

  // ---- 静态 DNS (已并入 dae_dns): 冲突时输入框退回记录, 成功后更新 from 并返回 true ----
  const st = loadPanel('dae_dns.html', { conflictStatic: true });
  const fields = { a: { value: '7.7.7.7' }, aaaa: { value: '' }, txt: { value: '' }, ttl: { value: '30' } };
  const loaded = { a: ['1.1.1.1'], aaaa: ['::1'], txt: ['hello'], ttl: 600 };
  const failOk = await st.mod.putEntry('op', loaded, loaded, fields, true, { textContent: '', disabled: false });
  eq('static 冲突时返回 false', failOk, false);
  eq('static 冲突时 A 回滚', fields.a.value, '1.1.1.1');
  eq('static 冲突时 AAAA 回滚', fields.aaaa.value, '::1');
  eq('static 冲突时 TXT 回滚', fields.txt.value, 'hello');
  eq('static 冲突时 TTL 回滚', fields.ttl.value, '600');

  const stOk = loadPanel('dae_dns.html', { reply: { status: 'ok', persisted: { file: 'config.dae' } } });
  const okFields = { a: { value: '2.2.2.2' }, aaaa: { value: '' }, txt: { value: '' }, ttl: { value: '300' } };
  const okFrom = { a: ['1.1.1.1'], aaaa: [], txt: [], ttl: 600 };
  const saveOk = await stOk.mod.putEntry('op', okFrom, okFrom, okFields, true, { textContent: '', disabled: false });
  eq('static 保存成功返回 true', saveOk, true);
  eq('static 保存成功后更新 from.a', okFrom.a, ['2.2.2.2']);
  eq('static 保存成功后更新 from.ttl', okFrom.ttl, 300);

  // persist=false 仅内存保存: 更新运行态 cur, 但不能污染磁盘 CAS 基准 diskFrom
  const stMem = loadPanel('dae_dns.html', { reply: { status: 'ok', created: false } });
  const memFields = { a: { value: '3.3.3.3' }, aaaa: { value: '' }, txt: { value: '' }, ttl: { value: '120' } };
  const diskBase = { a: ['1.1.1.1'], aaaa: [], txt: [], ttl: 600 };
  const runtimeCur = { a: ['1.1.1.1'], aaaa: [], txt: [], ttl: 600 };
  const memOk = await stMem.mod.putEntry('op', diskBase, runtimeCur, memFields, false, { textContent: '', disabled: false });
  eq('static 仅内存保存返回 true', memOk, true);
  eq('static 仅内存保存不改磁盘 from.a', diskBase.a, ['1.1.1.1']);
  eq('static 仅内存保存不改磁盘 from.ttl', diskBase.ttl, 600);
  eq('static 仅内存保存更新运行态 cur.a', runtimeCur.a, ['3.3.3.3']);
  eq('static 仅内存保存更新运行态 cur.ttl', runtimeCur.ttl, 120);

  // ---- 保存"未设置": 清空已设置的行 -> priority="" (服务端删除注解) ----
  const pclr = loadPanel('dae_dialer.html', { reply: { persisted: { file: 'g.dae', dialers_on_line: 1 } } });
  const unitSet = { set: true, spec: '1', dialers: [{ name: 'btf', subtag: '' }] };
  const inputClr = { value: '', _sync() { this.disabled = this.value === ''; } };
  await pclr.mod.savePriority('us', unitSet, inputClr, { checked: true }, { textContent: '', disabled: false });
  eq('清空后发送 priority=""', pclr.calls[0].body.priority, '');
  eq('清空时 from 仍是原值', pclr.calls[0].body.from, '1');
  eq('保存成功后单元标记为未设置', unitSet.set, false);

  console.log(fail ? 'FAIL' : 'ok   全部通过');
  process.exit(fail ? 1 : 0);
})();
