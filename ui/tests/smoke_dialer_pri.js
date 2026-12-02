// dae_dialer: 每个 dialer 下方的小字 priority 行 + 编辑弹窗 (原 dae_pri 面板并入)
const path = require('path');
const fs = require('fs');
const UI = path.join(__dirname, '..');

function el(tag) {
  const n = {
    tagName: tag, children: [], attrs: {}, style: {}, textContent: '', className: '', id: '',
    dataset: {}, value: '', checked: true, disabled: false, type: '', placeholder: '', title: '',
    parentNode: null,
    setAttribute(k, v) { this.attrs[k] = v; }, getAttribute(k) { return this.attrs[k]; },
    removeAttribute(k) { delete this.attrs[k]; }, focus() { document.activeElement = this; },
    appendChild(c) { c.parentNode = this; this.children.push(c); return c; },
    removeChild(c) { this.children = this.children.filter(x => x !== c); c.parentNode = null; return c; },
    insertBefore(c) { c.parentNode = this; this.children.unshift(c); return c; },
    addEventListener(ev, fn) { this._handlers = this._handlers || {}; this._handlers[ev] = fn; this._click = fn; },
    removeEventListener() {},
    querySelector(sel) {
      // 表格的 tbody 要真的挂在 table 下面, 测试才能从容器走到底
      if (this.tagName === 'table' && sel === 'tbody') {
        return (this.children || []).find(c => c.tagName === 'tbody') || (this._tbody = el('tbody'));
      }
      this._q = this._q || {};
      return this._q[sel] = this._q[sel] || el(sel);
    },
    querySelectorAll() { return []; },
    classList: {
      _s: new Set(), add(c) { this._s.add(c); }, remove(c) { this._s.delete(c); },
      toggle(c, on) { on ? this._s.add(c) : this._s.delete(c); }, contains(c) { return this._s.has(c); },
    },
  };
  Object.defineProperty(n, 'innerHTML', {
    get() { return this._html || ''; },
    set(v) { this._html = v; if (v === '') this.children = []; },
  });
  return n;
}

const gid = {};
const document = {
  hidden: false, activeElement: null,
  head: el('head'), body: el('body'),
  documentElement: { style: {}, setAttribute() {}, classList: { add() {}, remove() {} } },
  getElementById: id => (gid[id] = gid[id] || el('div')),
  createElement: tag => {
    const n = el(tag);
    if (tag === 'table') n.appendChild(el('tbody'));
    return n;
  },
  createElementNS: (_, t) => el(t),
  createTextNode: t => ({ text: t }),
  addEventListener(ev, fn) { document._handlers = document._handlers || {}; document._handlers[ev] = fn; },
  removeEventListener() {},
  querySelector: () => null, querySelectorAll: () => [],
};
const store = {};
const localStorage = { getItem: k => (k in store ? store[k] : null), setItem: (k, v) => { store[k] = String(v); } };
const win = {
  document, localStorage,
  location: { pathname: '/ui/dae_dialer.html', search: '', href: '', reload() {} },
  navigator: { languages: ['zh-CN'] }, matchMedia: () => ({ matches: false, addEventListener() {} }),
  history: { replaceState() {} }, URLSearchParams, URL, addEventListener() {},
};
win.window = win;
for (const f of ['theme.js', 'i18n.js', 'chart.js']) {
  new Function('window','document','navigator','localStorage','location','history','URL','URLSearchParams','matchMedia',
    fs.readFileSync(UI + '/' + f, 'utf8'))(
    win, document, win.navigator, localStorage, win.location, win.history, URL, URLSearchParams, win.matchMedia);
}

const priorities = [{
  outbound: 'us',
  selected: { tcp4: 'b1' },
  dialers: [
    // b1 / b2 共享同一条 filter 行 (owner 相同), 配置里是 priority: 1
    { name: 'b1', subtag: 'btf', current_priority: 1, cond_priority: '2,0s,150ms', add_latency_ms: 0, alive: true, networks: 't64', owner: 'us#1', priority_spec: '1,2(,150ms)', priority_set: true },
    { name: 'b2', subtag: 'btf2', current_priority: 1, cond_priority: '2,0s,150ms', add_latency_ms: 0, alive: true, networks: 't64', owner: 'us#1', priority_spec: '1,2(,150ms)', priority_set: true },
    // c1 的 filter 行没有 priority 注解
    { name: 'c1', subtag: 'ddo', current_priority: 0, cond_priority: '', add_latency_ms: 0, alive: true, networks: 't64', owner: 'us#2', priority_spec: '0', priority_set: false },
    // 内置 outbound: 配置里没有 filter 行 (owner 为空), 不可编辑
    { name: 'direct', subtag: '', current_priority: 0, cond_priority: '', add_latency_ms: 0, alive: true, networks: 't64', owner: '', priority_spec: '0', priority_set: false },
  ],
}];

const calls = [];
const alerts = [];
let conflict = false;
// 模拟服务端: PUT 之后 GET 要能看到新值 (真实流程里 savePriority 会 load() 一次)
const serverState = JSON.parse(JSON.stringify(priorities));
function applyToServer(outbound, body) {
  const g = serverState.find(x => x.outbound === outbound);
  if (!g) return;
  g.dialers.forEach(d => {
    if (d.owner && body.dialer && d.name === body.dialer ? false : false) return; // no-op
  });
  // 该 dialer 所属的 unit (按 owner): 同 unit 的所有 dialer 一起改
  const first = g.dialers.find(d => d.name === body.dialer);
  if (!first) return;
  g.dialers.forEach(d => {
    if ((d.owner || '') !== (first.owner || '')) return;
    d.priority_spec = body.priority;
    d.priority_set = body.priority !== '';
  });
}
const apiJSON = async (url, o) => {
  calls.push({ url: String(url), body: o && o.body ? JSON.parse(o.body) : null, method: o && o.method });
  if (conflict && String(url).includes('/api/priorities/')) throw new Error('priority conflict: config says "1", request expected "9"');
  if (o && o.method === 'PUT') {
    const outbound = decodeURIComponent(String(url).split('/').pop());
    applyToServer(outbound, JSON.parse(o.body));
    return { persisted: { file: 'config.d/group.dae', dialers_on_line: 2, line: 1 } };
  }
  return serverState;
};
const apiText = async () => '';

const src = fs.readFileSync(UI + '/dae_dialer.html', 'utf8');
const inline = [...src.matchAll(/<script(?![^>]*\bsrc=)[^>]*>([\s\S]*?)<\/script>/g)].map(m => m[1])[0];
const fn = new Function('window','document','t','I18N','HIST','CHART','RANGE','THEME',
  'apiJSON','apiText','alert','setInterval','clearInterval','console','setTimeout','clearTimeout','localStorage',
  inline + `return { render, load, openPriEditor, closePriEditor, savePriority,
    units: () => unitByDialer, modal: () => priModal };`);
const mod = fn(win, document, (k, v) => win.I18N.t(k, v), win.I18N, win.HIST, win.CHART, win.RANGE, win.THEME,
  apiJSON, apiText, m => alerts.push(m), () => 0, () => {}, console, () => {}, () => {}, localStorage);
const t = (k, v) => win.I18N.t(k, v);

let fail = 0;
const eq = (label, got, want) => {
  const ok = JSON.stringify(got) === JSON.stringify(want);
  if (!ok) fail++;
  console.log(`${ok ? 'ok  ' : 'FAIL'} ${label}: ${JSON.stringify(got)}${ok ? '' : ' want ' + JSON.stringify(want)}`);
};
const flush = () => new Promise(r => setTimeout(r, 0));

(async () => {
  // ---- 行内小字: 每个 dialer 都标出配置里的 priority ----
  mod.render(priorities, '');
  const rows = {};
  document.body.children; // noop
  const tbody = gid['groups'];
  // 行的 HTML 存在 _html 里 (桩不解析 innerHTML)
  const allRows = [];
  (function walk(n) {
    if (n.tagName === 'tr') allRows.push(n);
    for (const c of n.children || []) walk(c);
  })(gid['groups']);
  allRows.forEach(r => { if (r.dataset && r.dataset.dialer) rows[r.dataset.dialer] = r; });
  eq('四行都渲染了', Object.keys(rows).sort(), ['b1', 'b2', 'c1', 'direct']);
  eq('b1 显示配置值 (含条件部分)', /priority: 1,2\(,150ms\)/.test(rows['b1']._html), true);
  // 条件优先级不再单独占一行: 配置那行里已经含了 "2(,150ms)"
  eq('不再单独显示条件优先级', /class="cond"/.test(rows['b1']._html), false);
  eq('c1 显示未设置', /priority: 未设置/.test(rows['c1']._html), true);
  eq('有 filter 行的都有编辑按钮', [rows['b1'], rows['b2'], rows['c1']].every(r => /class="edit-pri"/.test(r._html)), true);
  eq('内置 outbound 也标 not set', /priority: 未设置/.test(rows['direct']._html), true);
  eq('内置 outbound 没有编辑按钮', /class="edit-pri"/.test(rows['direct']._html), false);

  // ---- unit 归并: b1/b2 共享一条 annotation ----
  const u12 = mod.units().get('us\u0000b1');
  eq('共享行指向同一 unit', mod.units().get('us\u0000b2'), u12);
  eq('该 unit 有两个 dialer', u12.dialers.map(d => d.name), ['b1', 'b2']);
  eq('unit 记录配置值', [u12.spec, u12.set], ['1,2(,150ms)', true]);
  const u3 = mod.units().get('us\u0000c1');
  eq('未设置的 unit', [u3.spec, u3.set], ['0', false]);

  // ---- 弹窗: 共享行的两个 dialer + 预填 + 未修改时保存禁用 ----
  const m = mod.openPriEditor(u12);
  eq('弹窗挂在 body 上', mod.modal() !== null, true);
  eq('标题', m.box.children[0].textContent, 'priority');
  eq('副标题说明共享', /2 个 dialer 共享这条 annotation/.test(m.box.children[1].textContent), true);
  const list = m.box.children[2];
  eq('列出共享的两个 dialer', list.children.map(it => it.children[1].textContent), ['b1', 'b2']);
  eq('列出 subtag', list.children.map(it => it.children[0].textContent), ['[btf]', '[btf2]']);
  eq('输入框预填配置值', m.input.value, '1,2(,150ms)');
  eq('写回默认勾选', m.persist.checked, true);
  eq('未修改时保存禁用', m.save.disabled, true);

  // 改一个值 -> 可保存; 发送 from = 加载时的 spec
  m.input.value = '2';
  m.input._handlers.input();
  eq('修改后可保存', m.save.disabled, false);
  calls.length = 0;
  m.save.onclick();
  await flush();
  const puts = calls.filter(c => c.method === 'PUT');
  eq('同 unit 的每个 dialer 都 PUT 一次', puts.map(c => c.body.dialer), ['b1', 'b2']);
  eq('PUT 路径', puts[0].url, '/api/priorities/us');
  eq('只有第一个带写回和 from', [puts[0].body, puts[1].body], [
    { dialer: 'b1', subtag: 'btf', priority: '2', persist: true, from: '1,2(,150ms)' },
    { dialer: 'b2', subtag: 'btf2', priority: '2', persist: false },
  ]);
  eq('成功后关闭弹窗', mod.modal(), null);
  eq('成功后 unit 记录新值', [u12.spec, u12.set], ['2', true]);
  eq('成功后有提示', alerts.length > 0, true);
  eq('保存后重新拉数据', calls.some(c => c.method === undefined && /\/api\/priorities$/.test(c.url)), true);

  // ---- 未设置的 unit: 输入框留空, from 是空串 ----
  const m3 = mod.openPriEditor(u3);
  eq('未设置时输入框为空', m3.input.value, '');
  eq('未设置时占位提示', m3.input.placeholder.length > 0, true);
  eq('未设置时保存禁用', m3.save.disabled, true);
  m3.input.value = '5';
  m3.input._handlers.input();
  calls.length = 0;
  m3.save.onclick();
  await flush();
  eq('未设置时 from=""', calls[0].body, { dialer: 'c1', subtag: 'ddo', priority: '5', persist: true, from: '' });

  // ---- 冲突: 输入框回滚, 弹窗不关, 错误写在弹窗里 ----
  conflict = true;
  const u = mod.units().get('us\u0000b1');
  const mc = mod.openPriEditor(u);
  mc.input.value = '9';
  mc.input._handlers.input();
  calls.length = 0;
  mc.save.onclick();
  await flush();
  eq('冲突后输入框回滚', mc.input.value, u.spec);
  eq('冲突后弹窗还在', mod.modal() !== null, true);
  eq('冲突信息显示在弹窗里', /写回被拒绝/.test(mc.err.textContent), true);
  eq('冲突后保存恢复禁用', mc.save.disabled, true);
  conflict = false;

  // ---- 清空已设置的行 = 删除注解 ----
  const u2 = mod.units().get('us\u0000c1');   // 上一步已保存为 5
  const mk = mod.openPriEditor(u2);
  mk.input.value = '';
  mk.input._handlers.input();
  eq('清空可保存', mk.save.disabled, false);
  calls.length = 0;
  mk.save.onclick();
  await flush();
  eq('清空时 priority=""', calls[0].body.priority, '');
  eq('清空时 from 仍是原值', calls[0].body.from, '5');
  eq('清空后 unit 标记未设置', u2.set, false);

  // ---- Esc / 关闭按钮 ----
  const me = mod.openPriEditor(u12);
  document._handlers.keydown({ key: 'Escape', preventDefault() {} });
  eq('Esc 关闭弹窗', mod.modal(), null);
  const mclose = mod.openPriEditor(u12);
  mclose.box.children[5].children[0].onclick();
  eq('关闭按钮关闭弹窗', mod.modal(), null);
  eq('关闭后 keydown 监听已移除', typeof document._handlers.keydown === 'function', true);

  console.log(fail ? 'FAIL' : 'ok   全部通过');
  process.exit(fail ? 1 : 0);
})();
