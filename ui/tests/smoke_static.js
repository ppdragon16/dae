// 静态 DNS (已并入 dae_dns 页底部): 行 + 按需展开
const path = require('path');
const fs = require('fs');
const UI = path.join(__dirname, '..');

function el(tag) {
  const n = {
    tagName: tag, children: [], attrs: {}, style: {}, className: '', id: '', textContent: '',
    value: '', hidden: false, checked: false, dataset: {},
    setAttribute(k, v) { this.attrs[k] = v; }, getAttribute(k) { return this.attrs[k]; },
    appendChild(c) { this.children.push(c); return c; },
    removeChild(c) { this.children = this.children.filter(x => x !== c); },
    addEventListener(ev, fn) { this._handlers = this._handlers || {}; this._handlers[ev] = fn; },
    querySelector(sel) { this._q = this._q || {}; return this._q[sel] = this._q[sel] || el(sel); },
    querySelectorAll: () => [],
    classList: {
      _s: new Set(),
      add(c) { this._s.add(c); }, remove(c) { this._s.delete(c); },
      toggle(c, on) { const v = on === undefined ? !this._s.has(c) : !!on; v ? this._s.add(c) : this._s.delete(c); return v; },
      contains(c) { return this._s.has(c); },
    },
    set innerHTML(v) { if (v === '') this.children = []; this._html = v; },
    get innerHTML() { return this._html || ''; },
  };
  return n;
}

const gid = {};
const doc = {
  hidden: false, head: el('head'), body: el('body'), activeElement: null,
  documentElement: { style: {}, setAttribute() {}, classList: { add() {}, remove() {} } },
  getElementById: id => (gid[id] = gid[id] || el('div')),
  createElement: el, createElementNS: (_, t) => el(t), createTextNode: t => ({ textContent: t }),
  addEventListener(ev, fn) { doc._handlers = doc._handlers || {}; doc._handlers[ev] = fn; },
  querySelector: () => null, querySelectorAll: () => [],
};
gid['main'] = el('div');
gid['staticRows'] = el('div');
const store = {};
const localStorage = { getItem: k => (k in store ? store[k] : null), setItem: (k, v) => { store[k] = String(v); } };
const win = {
  document: doc, localStorage,
  location: { pathname: '/ui/dae_dns.html', search: '', href: '', reload() {} },
  navigator: { languages: ['zh-CN'] }, matchMedia: () => ({ matches: false, addEventListener() {} }),
  history: { replaceState() {} }, URLSearchParams, URL, addEventListener() {},
};
win.window = win;
for (const f of ['theme.js', 'i18n.js', 'chart.js']) {
  new Function('window','document','navigator','localStorage','location','history','URL','URLSearchParams','matchMedia',
    fs.readFileSync(UI + '/' + f, 'utf8'))(
    win, doc, win.navigator, localStorage, win.location, win.history, URL, URLSearchParams, win.matchMedia);
}

const STATIC = {
  mail: { txt: ['v=spf1 include:example.com ~all'], ttl: 3600 },
  nas: { a: ['192.168.16.42'], aaaa: ['fdfe::be24:11ff:fe64:3598'], ttl: 600 },
  op: { a: ['192.168.16.254'], ttl: 600 },
};
let staticData = STATIC;
const staticCalls = [];
let staticConflict = false;
const apiJSON = async (url, opts) => {
  staticCalls.push([String(url), opts && opts.method]);
  if (String(url).includes('/api/static')) {
    if (opts && staticConflict) throw new Error('static conflict: config says "1.1.1.1"');
    return staticData;
  }
  return [];
};
const apiText = async () => '';
const api = async () => ({ ok: false, status: 500, json: async () => ({}) });

const src = fs.readFileSync(UI + '/dae_dns.html', 'utf8');
const inline = [...src.matchAll(/<script(?![^>]*\bsrc=)[^>]*>([\s\S]*?)<\/script>/g)].map(m => m[1])[0];
const fn = new Function('window','document','t','I18N','HIST','CHART','RANGE','PROM','api','apiText','apiJSON',
  'alert','setInterval','clearInterval','console','setTimeout','clearTimeout','localStorage',
  inline + `
  return { loadStatic, renderStatic, summaryText, expanded, NEW_KEY, initStaticCard, syncStaticOpen,
    isStaticOpen: () => staticOpen, putEntry };`);
const mod = fn(win, doc, (k, v) => win.I18N.t(k, v), win.I18N, win.HIST, win.CHART, win.RANGE, win.PROM,
  api, apiText, apiJSON, () => {}, () => 0, () => {}, console, () => {}, () => {}, localStorage);

let fail = 0;
const eq = (label, got, want) => {
  const ok = JSON.stringify(got) === JSON.stringify(want);
  if (!ok) fail++;
  console.log(`${ok ? 'ok  ' : 'FAIL'} ${label}: ${JSON.stringify(got)}${ok ? '' : ' want ' + JSON.stringify(want)}`);
};
const t = (k, v) => win.I18N.t(k, v);

(async () => {
  // ---- 摘要只列有值的类型 ----
  eq('摘要: A + AAAA + TTL', mod.summaryText(STATIC.nas), 'A 192.168.16.42 · AAAA fdfe::be24:11ff:fe64:3598 · TTL 600');
  eq('摘要: 只有 A', mod.summaryText(STATIC.op), 'A 192.168.16.254 · TTL 600');
  eq('摘要: 只有 TXT', mod.summaryText(STATIC.mail), 'TXT v=spf1 include:example.com ~all · TTL 3600');
  eq('摘要: 空条目显示 —', mod.summaryText({}), '—');

  // ---- 取数: /api/static -> 渲染到 #staticRows ----
  mod.expanded.clear();
  await mod.loadStatic();
  eq('取数走了 /api/static', staticCalls.some(c => c[0] === '/api/static'), true);
  const root = gid['staticRows'];
  const rowOf = (name) => root.children.find(r => r.dataset.name === name);
  eq('行数 = 1 新建 + 3 条目', root.children.length, 4);
  eq('第一条是新建行', /^＋ /.test(root.children[0].children[0].children[0].textContent), true);
  eq('计数徽标', gid['staticCount'].textContent, '· ' + t('static.entries', {n: 3}));

  const nasRow = rowOf('nas');
  const nasSummary = nasRow.children[0];
  const nasForm = nasRow.children[1];
  eq('摘要行: 名称 + 字段 + 折叠箭头', [nasSummary.children.length,
     nasSummary.children[0].textContent, /^A 192\.168\.16\.42/.test(nasSummary.children[1].textContent),
     nasSummary.children[2].textContent], [3, 'nas', true, '▾']);
  eq('默认全部收起', root.children.map(r => r.children[1].hidden), [true, true, true, true]);
  eq('aria-expanded=false', nasSummary.getAttribute('aria-expanded'), 'false');

  // ---- 点摘要展开 ----
  nasSummary.onclick();
  eq('点击展开: 表单可见', nasForm.hidden, false);
  eq('aria-expanded=true', nasSummary.getAttribute('aria-expanded'), 'true');
  eq('展开状态记在 expanded', mod.expanded.has('nas'), true);
  eq('表单里有 4 个字段 (A/AAAA/TXT/TTL)', nasForm.children[0].children.filter(c => c.tagName === 'input').length, 4);
  eq('展开后按钮: 保存 + 清空 + 写回配置',
     [nasForm.children[1].children[2].textContent, nasForm.children[1].children[3].textContent,
      nasForm.children[1].children[0].children[1].textContent.trim()],
     [t('static.save'), t('static.clear'), t('static.persist')]);
  eq('A 输入框带当前值', nasForm.children[0].children[1].value, '192.168.16.42');
  nasSummary.onclick();
  eq('再点收起', [nasForm.hidden, mod.expanded.has('nas')], [true, false]);

  // 展开状态在重渲染后保留
  nasSummary.onclick();
  await mod.loadStatic();
  const nasRow2 = rowOf('nas');
  eq('重渲染后仍展开', [nasRow2.children[1].hidden, mod.expanded.has('nas')], [false, true]);
  mod.expanded.clear();

  // ---- 新建行 ----
  await mod.loadStatic();
  const newRow = rowOf(mod.NEW_KEY);
  const newForm = newRow.children[1];
  newRow.children[0].onclick();
  eq('新建表单 5 个输入', newForm.children[0].children.filter(c => c.tagName === 'input').length, 5);
  eq('新建按钮文案', newForm.children[1].children[2].textContent, t('static.create'));
  eq('新建默认勾写回配置', newForm.children[1].children[0].children[0].checked, true);

  // ---- 卡片收起/展开 + 记忆 ----
  store['dae.staticOpen'] = '';
  mod.initStaticCard();
  eq('卡片默认收起 (body hidden)', gid['staticBody'].hidden, true);
  gid['staticHead'].onclick();
  eq('点标题展开', [gid['staticBody'].hidden, mod.isStaticOpen(), store['dae.staticOpen']], [false, true, '1']);
  eq('卡片带 open 类', gid['staticCard'].classList.contains('open'), true);
  gid['staticHead'].onclick();
  eq('再点收起并记住', [gid['staticBody'].hidden, store['dae.staticOpen']], [true, '0']);

  // ---- 空列表 ----
  staticData = {};
  await mod.loadStatic();
  eq('空列表提示', /static\.empty|还没有静态 DNS 条目|No static DNS/.test(gid['staticRows'].innerHTML), true);
  eq('空列表计数清空', gid['staticCount'].textContent, '');

  // ---- 409 冲突: 写回失败时输入框退回加载时的记录 ----
  staticData = STATIC;
  await mod.loadStatic();
  staticConflict = true;
  const fields = { a: { value: '7.7.7.7' }, aaaa: { value: '' }, txt: { value: '' }, ttl: { value: '30' } };
  const loaded = { a: ['1.1.1.1'], aaaa: ['::1'], txt: ['hello'], ttl: 600 };
  const btn = { textContent: '', disabled: false };
  await mod.putEntry('op', loaded, loaded, fields, true, btn);
  staticConflict = false;
  eq('冲突时 A 回滚', fields.a.value, '1.1.1.1');
  eq('冲突时 AAAA 回滚', fields.aaaa.value, '::1');
  eq('冲突时 TXT 回滚', fields.txt.value, 'hello');
  eq('冲突时 TTL 回滚', fields.ttl.value, '600');
  eq('写回走 PUT /api/static/op', staticCalls.some(c => c[0] === '/api/static/op' && c[1] === 'PUT'), true);

  console.log(fail ? 'FAIL' : 'ok   全部通过');
  process.exit(fail ? 1 : 0);
})();
