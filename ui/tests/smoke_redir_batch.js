// dae_redir: 行内只改下拉框 + "已修改"标记, 底部一次保存所有改动
const path = require('path');
const fs = require('fs');
const UI = path.join(__dirname, '..');

function el(tag) {
  const n = {
    tagName: tag, children: [], attrs: {}, style: {}, textContent: '', className: '', id: '',
    value: '', checked: true, disabled: false, selected: false,
    setAttribute(k, v) { this.attrs[k] = v; }, getAttribute(k) { return this.attrs[k]; },
    appendChild(c) {
      this.children.push(c);
      if (this.tagName === 'select' && c.selected) this.value = c.value;
      return c;
    },
    removeChild(c) { this.children = this.children.filter(x => x !== c); },
    set innerHTML(v) { if (v === '') this.children = []; this._html = v; },
    get innerHTML() { return this._html || ''; },
    querySelector() { return null; }, querySelectorAll: () => [],
    addEventListener() {},
    classList: {
      _s: new Set(), add(c) { this._s.add(c); }, remove(c) { this._s.delete(c); },
      toggle(c, on) { on ? this._s.add(c) : this._s.delete(c); }, contains(c) { return this._s.has(c); },
    },
  };
  return n;
}

const gid = {};
function findById(root, id) {
  if (!root) return null;
  if (root.id === id) return root;
  for (const c of root.children || []) {
    const hit = findById(c, id);
    if (hit) return hit;
  }
  return null;
}
const doc = {
  hidden: false, body: el('body'),
  documentElement: { style: {}, setAttribute() {}, classList: { add() {}, remove() {} } },
  getElementById: id => findById(doc.body, id) || (gid[id] = gid[id] || el('div')),
  createElement: tag => el(tag), createElementNS: (_, t) => el(t),
  createTextNode: text => ({ textContent: text, nodeType: 3 }),
  addEventListener() {}, querySelector: () => null, querySelectorAll: () => [],
};
// main 容器挂到 body 上, 让 getElementById('dirtyCount') 能找到新元素
doc.body.appendChild(gid['main'] = el('div'));
gid['main'].id = 'main';

const store = {};
const localStorage = { getItem: k => (k in store ? store[k] : null), setItem: (k, v) => { store[k] = String(v); } };
const win = {
  document: doc, localStorage,
  location: { pathname: '/ui/dae_redir.html', search: '', href: '', reload() {} },
  navigator: { languages: ['zh-CN'] }, matchMedia: () => ({ matches: false, addEventListener() {} }),
  history: { replaceState() {} }, URLSearchParams, URL, addEventListener() {},
};
win.window = win;
for (const f of ['theme.js', 'i18n.js']) {
  new Function('window','document','navigator','localStorage','location','history','URL','URLSearchParams','matchMedia',
    fs.readFileSync(UI + '/' + f, 'utf8'))(
    win, doc, win.navigator, localStorage, win.location, win.history, URL, URLSearchParams, win.matchMedia);
}

const src = fs.readFileSync(UI + '/dae_redir.html', 'utf8');
const inline = [...src.matchAll(/<script(?![^>]*\bsrc=)[^>]*>([\s\S]*?)<\/script>/g)].map(m => m[1])[0];

let fail = 0;
const eq = (label, got, want) => {
  const ok = JSON.stringify(got) === JSON.stringify(want);
  if (!ok) fail++;
  console.log(`${ok ? 'ok  ' : 'FAIL'} ${label}: ${JSON.stringify(got)}${ok ? '' : ' want ' + JSON.stringify(want)}`);
};

// 每次"打开页面"都重新加载脚本; apiJSON 按 group 决定成功/409
function loadPage(entries, conflictGroups) {
  const calls = [];
  const alerts = [];
  const apiJSON = async (url, o) => {
    calls.push({ url: String(url), body: o && o.body ? JSON.parse(o.body) : null, method: o && o.method });
    if (!o || o.method !== 'PUT') return entries;
    const group = decodeURIComponent(String(url).split('/').pop());
    if ((conflictGroups || []).includes(group)) throw new Error('redirect conflict: config says "mix"');
    return { persisted: { file: 'config.d/group.dae' } };
  };
  const fn = new Function('document','window','t','I18N','apiJSON','alert','setInterval','console','localStorage',
    inline + `return { render, load, saveAll, saveRedirect, dirtyRows, state: () => rowState };`);
  const mod = fn(doc, win, (k, v) => win.I18N.t(k, v), win.I18N, apiJSON,
    m => alerts.push(m), () => 0, console, localStorage);
  return { mod, calls, alerts };
}
const t = (k, v) => win.I18N.t(k, v);
const rowsOf = () => gid['main'].children[0].children;          // 卡片里的行
const barOf = () => gid['main'].children[1];                    // 底部操作条
const saveBtn = () => barOf().children[2];
const persistBox = () => barOf().children[1].children[0];
const countEl = () => barOf().children[0];
const markerOn = i => rowsOf()[i].children[3].classList.contains('on');

const entries = [
  { outbound: 'fb', redirect: 'mix' },
  { outbound: 'mix' },
  { outbound: 'us', redirect: 'v4' },
  { outbound: 'v4' },
];

(async () => {
  // ---- 结构: 行内没有 checkbox / 保存按钮, 底部一个全局的 ----
  {
    const { mod } = loadPage(entries);
    mod.render(entries);
    const row = rowsOf()[0];
    eq('行: 标签 / 箭头 / 下拉框 / 标记', row.children.map(c => c.tagName), ['span', 'span', 'select', 'span']);
    eq('行内没有 checkbox', row.children.some(c => c.tagName === 'input'), false);
    eq('行内没有按钮', row.children.some(c => c.tagName === 'button'), false);
    eq('底部: 计数 / 写回 / 保存 / 刷新', barOf().children.map(c => c.tagName), ['span', 'label', 'button', 'button']);
    eq('保存按钮初始禁用', saveBtn().disabled, true);
    eq('写回默认勾选', persistBox().checked, true);
    eq('只有两条重定向行', rowsOf().length, 2);
    eq('初始无标记', [0, 1].map(markerOn), [false, false]);
    {
      const style = src.match(/<style>([\s\S]*?)<\/style>/)[1];
      eq('下拉框有宽度上限', /select\s*\{[^}]*max-width:\s*280px/.test(style), true);
      eq('标记用 visibility 占位 (出现时不挤动下拉框)',
         /\.dirty\s*\{[^}]*visibility:\s*hidden/.test(style) &&
         /\.dirty\.on\s*\{[^}]*visibility:\s*visible/.test(style), true);
      // 标记紧跟在 dropdown 后面 (行 gap 就是间距), 不要额外的 auto margin / 预留宽度
      eq('标记不额外留白', /margin-left:\s*auto/.test(style) === false &&
         /min-width:\s*[0-9.]+em/.test(style) === false, true);
    }
    eq('初始无待保存计数', countEl().textContent, '');
  }

  // ---- 改一条: 该行出现标记, 保存可点 ----
  {
    const { mod } = loadPage(entries);
    mod.render(entries);
    rowsOf()[0].children[2].value = 'v4';
    rowsOf()[0].children[2].onchange();
    eq('第一条出现"已修改"', markerOn(0), true);
    eq('标记文案', rowsOf()[0].children[3].children[1].textContent, '已修改');
    eq('其它行不受影响', markerOn(1), false);
    eq('计数 1 条', countEl().textContent, '1 条待保存');
    eq('保存按钮可点', saveBtn().disabled, false);

    // 改回去标记消失
    rowsOf()[0].children[2].value = 'mix';
    rowsOf()[0].children[2].onchange();
    eq('改回原值后标记消失', [markerOn(0), saveBtn().disabled], [false, true]);
  }

  // ---- 改两条, 一次保存: 两条各带自己的 from ----
  {
    const { mod, calls, alerts } = loadPage(entries);
    mod.render(entries);
    rowsOf()[0].children[2].value = 'v4';   // fb: mix -> v4
    rowsOf()[0].children[2].onchange();
    rowsOf()[1].children[2].value = 'mix';  // us: v4 -> mix
    rowsOf()[1].children[2].onchange();
    eq('两条待保存', countEl().textContent, '2 条待保存');

    await saveBtn().onclick();
    eq('发了两条 PUT', calls.filter(c => c.method === 'PUT').map(c => [c.url.split('/').pop(), c.body]),
       [['fb', { to: 'v4', persist: true, from: 'mix' }], ['us', { to: 'mix', persist: true, from: 'v4' }]]);
    eq('保存后标记全清', [markerOn(0), markerOn(1)], [false, false]);
    eq('保存后计数清空 / 按钮禁用', [countEl().textContent, saveBtn().disabled], ['', true]);
    eq('两条成功提示', alerts[0], t('redir.savedN', { n: 2 }));
    eq('全部成功后重新拉了一次列表', calls.filter(c => c.method !== 'PUT').length, 1);
  }

  // ---- 一条冲突: 成功的清标记, 失败的行保留值 + 标记 ----
  {
    const { mod, alerts } = loadPage(entries, ['us']);
    mod.render(entries);
    rowsOf()[0].children[2].value = 'v4';
    rowsOf()[0].children[2].onchange();
    rowsOf()[1].children[2].value = 'mix';
    rowsOf()[1].children[2].onchange();

    await saveBtn().onclick();
    eq('冲突行仍标记, 成功行已清', [markerOn(0), markerOn(1)], [false, true]);
    eq('冲突行保留下拉框的值 (不吞用户的选择)', rowsOf()[1].children[2].value, 'mix');
    eq('冲突提示含条数', /1 条已保存, 1 条失败/.test(alerts[0]), true);
    eq('冲突提示带服务端原因', /conflict/.test(alerts[0]), true);
    eq('计数仍显示 1 条', countEl().textContent, '1 条待保存');
  }

  // ---- 不勾写回: PUT 不带 from ----
  {
    const { mod, calls } = loadPage(entries);
    mod.render(entries);
    persistBox().checked = false;
    rowsOf()[0].children[2].value = 'v4';
    rowsOf()[0].children[2].onchange();
    await saveBtn().onclick();
    eq('不写回时不发 from', calls.filter(c => c.method === 'PUT')[0].body, { to: 'v4', persist: false });
  }

  // ---- 空配置 ----
  {
    const { mod } = loadPage([]);
    mod.render([]);
    eq('没有重定向时给空态', /没有任何 outbound 重定向/.test(gid['main'].innerHTML), true);
  }

  console.log(fail ? 'FAIL' : 'ok   全部通过');
  process.exit(fail ? 1 : 0);
})();
