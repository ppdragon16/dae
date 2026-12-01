// 只有一个入口文件时: 不显示文件栏/下拉, 编辑区占满宽度
const path = require('path');
const fs = require('fs');
const UI = path.join(__dirname, '..');

function el(tag) {
  const n = {
    tagName: tag, children: [], attrs: {}, style: {}, textContent: '', className: '', id: '',
    hidden: false, disabled: false, value: '', selectionStart: 0, scrollTop: 0, scrollHeight: 0,
    _parent: null, _classes: new Set(),
    setAttribute(k, v) { this.attrs[k] = v; }, getAttribute(k) { return this.attrs[k]; },
    removeAttribute(k) { delete this.attrs[k]; },
    appendChild(c) { c._parent = n; n.children.push(c); return c; },
    removeChild(c) { n.children = n.children.filter(x => x !== c); },
    insertBefore(c) { c._parent = n; n.children.unshift(c); return c; },
    get clientWidth() { return 600; }, get clientHeight() { return 400; },
    getBoundingClientRect() {
      const isLine = n.className === 'mline' || n._classes.has('mline');
      const parent = n._parent;
      const idx = parent ? parent.children.indexOf(n) : 0;
      return { left: 0, top: isLine ? 12 + idx * 19.4 : 0, width: 600, height: 19.4 };
    },
    querySelector(sel) { this._q = this._q || {}; return this._q[sel] = this._q[sel] || el(sel); },
    querySelectorAll: () => [],
    addEventListener(ev, fn) { this._handlers = this._handlers || {}; this._handlers[ev] = fn; },
    classList: {
      add(c) { n._classes.add(c); }, remove(c) { n._classes.delete(c); },
      toggle(c, on) { on ? n._classes.add(c) : n._classes.delete(c); }, contains(c) { return n._classes.has(c); },
    },
    get innerHTML() { return this._html || ''; },
    set innerHTML(v) { if (v === '') this.children = []; this._html = v; },
  };
  return n;
}

const gid = {};
const doc = {
  hidden: false, head: el('head'), body: el('body'), activeElement: null,
  documentElement: { style: {}, setAttribute() {}, classList: { add() {}, remove() {} } },
  getElementById: id => (gid[id] = gid[id] || el('div')),
  createElement: el, createElementNS: (_, t) => el(t), createTextNode: t => ({ textContent: t }),
  createDocumentFragment() { const f = el('#fragment'); f.appendChild = c => { c._parent = f; f.children.push(c); return c; }; return f; },
  addEventListener(ev, fn) { doc._handlers = doc._handlers || {}; doc._handlers[ev] = fn; },
  querySelector: () => null, querySelectorAll: () => [],
};
for (const id of ['saveBtn', 'contentArea', 'statusBar', 'statusText', 'statsText', 'fileList',
  'fileSelect', 'filesHint', 'editingName', 'errLine', 'gutter', 'curLine', 'editorBody', 'mirror',
  'confLayout', 'filePane']) {
  gid[id] = el('div');
  gid[id].id = id;
}
gid['filePane'].className = 'card file-pane';
gid['confLayout'].className = 'conf-layout';

const win = {
  document: doc,
  localStorage: { getItem: () => null, setItem() {} },
  location: { pathname: '/ui/dae_conf.html', search: '', href: '', reload() {} },
  navigator: { languages: ['zh-CN'] }, matchMedia: () => ({ matches: false, addEventListener() {} }),
  history: { replaceState() {} }, URLSearchParams, URL, addEventListener() {},
};
win.window = win;
for (const f of ['theme.js', 'i18n.js', 'chart.js']) {
  new Function('window','document','navigator','localStorage','location','history','URL','URLSearchParams','matchMedia',
    fs.readFileSync(UI + '/' + f, 'utf8'))(
    win, doc, win.navigator, win.localStorage, win.location, win.history, URL, URLSearchParams, win.matchMedia);
}

function run(files) {
  const calls = [];
  const apiJSON = async url => {
    calls.push(String(url));
    if (String(url).includes('/api/config/files')) return { files };
    return { content: 'global {\n}\n' };
  };
  const src = fs.readFileSync(UI + '/dae_conf.html', 'utf8');
  const inline = [...src.matchAll(/<script(?![^>]*\bsrc=)[^>]*>([\s\S]*?)<\/script>/g)].map(m => m[1])[0];
  const fn = new Function('document','window','t','I18N','CHART','api','apiJSON','setTimeout','clearTimeout',
    'setInterval','clearInterval','console','localStorage', inline);
  fn(doc, win, (k, v) => win.I18N.t(k, v), win.I18N, win.CHART, async () => ({}), apiJSON,
    setTimeout, clearTimeout, () => 0, () => {}, console, localStorage);
  if (doc._handlers && doc._handlers.DOMContentLoaded) doc._handlers.DOMContentLoaded();
  return calls;
}

let fail = 0;
const eq = (label, got, want) => {
  const ok = JSON.stringify(got) === JSON.stringify(want);
  if (!ok) fail++;
  console.log(`${ok ? 'ok  ' : 'FAIL'} ${label}: ${JSON.stringify(got)}${ok ? '' : ' want ' + JSON.stringify(want)}`);
};

(async () => {
  // ---- 单个入口文件: 文件栏收起, 布局单列 ----
  run([{ name: 'config.dae', kind: 'entry', included: true, size: 1433 }]);
  await new Promise(r => setTimeout(r, 30));
  eq('文件栏隐藏', gid['filePane'].hidden, true);
  eq('布局改成单列', gid['confLayout'].classList.contains('solo'), true);
  eq('仍然打开了入口文件', gid['editingName'].textContent, 'config.dae');

  // ---- 多于一个文件: 文件栏显示 ----
  run([
    { name: 'config.dae', kind: 'entry', included: true, size: 1433 },
    { name: 'config.d/dns.dae', kind: 'include', included: true, size: 2100 },
  ]);
  await new Promise(r => setTimeout(r, 30));
  eq('多文件时显示文件栏', gid['filePane'].hidden, false);
  eq('多文件时是两列', gid['confLayout'].classList.contains('solo'), false);

  // ---- 空列表 (读取失败/没有文件): 保留文件栏以显示提示 ----
  run([]);
  await new Promise(r => setTimeout(r, 30));
  eq('空列表仍保留文件栏 (显示提示)', gid['filePane'].hidden, false);

  console.log(fail ? 'FAIL' : 'ok   全部通过');
  process.exit(fail ? 1 : 0);
})();
