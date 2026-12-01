// dae_conf: 文件栏/下拉、状态点、行号、当前行高亮、自动高度 (≤500 行)
const path = require('path');
const fs = require('fs');
const UI = path.join(__dirname, '..');

// 行高 19.4px, 内容从 12px 开始 —— 桩按"元素在父节点里的序号"伪造位置,
// 这样镜像量出来的 top 是确定的, 可以断言行号/高亮落在哪。
const LH = 19.4, PAD = 12;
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
      // 只有镜像里的行有纵向位置; 容器 (editorBody 等) 的 top 视为 0
      const isLine = n.className === 'mline' || n._classes.has('mline');
      const parent = n._parent;
      const idx = parent ? parent.children.indexOf(n) : 0;
      return { left: 0, top: isLine ? PAD + idx * LH : 0, width: 600, height: LH };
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
  // 片段: 把子节点直接收进一个临时容器 (appendChild 时再挂到真实父节点)
  createDocumentFragment() {
    const f = el('#fragment');
    const orig = f.appendChild;
    f.appendChild = c => { c._parent = f; f.children.push(c); return c; };
    return f;
  },
  addEventListener(ev, fn) { doc._handlers = doc._handlers || {}; doc._handlers[ev] = fn; },
  querySelector: () => null, querySelectorAll: () => [],
};
for (const id of ['saveBtn', 'contentArea', 'statusBar', 'statusText', 'statsText', 'fileList',
  'fileSelect', 'filesHint', 'editingName', 'errLine', 'gutter', 'curLine', 'editorBody', 'mirror']) {
  gid[id] = el('div');
  gid[id].id = id;
}
gid['contentArea'].tagName = 'textarea';

const store = {};
const win = {
  document: doc,
  localStorage: { getItem: k => (k in store ? store[k] : null), setItem: (k, v) => { store[k] = String(v); } },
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

const FILES = {
  files: [
    { name: 'config.dae', kind: 'entry', included: true, size: 1433 },
    { name: 'config.d/dns.dae', kind: 'include', included: true, size: 2100 },
    { name: 'config.d/route.dae', kind: 'include', included: true, size: 800 },
    { name: 'config.d/old.dae', kind: 'dir', included: false, size: 300 },
  ],
};
const CONTENT = { content: 'global {\n  log_level: info\n}\n\nrouting {\n  fallback: proxy\n}\n' };
const calls = [];
const apiJSON = async url => {
  calls.push(String(url));
  if (String(url).includes('/api/config/files')) return FILES;
  return CONTENT;
};
const api = async (url, o) => {
  calls.push([String(url), o && o.method]);
  throw new Error('HTTP 409 conflict');   // 保存失败: 校验状态与错误条
};

const src = fs.readFileSync(UI + '/dae_conf.html', 'utf8');
const inline = [...src.matchAll(/<script(?![^>]*\bsrc=)[^>]*>([\s\S]*?)<\/script>/g)].map(m => m[1])[0];
const fn = new Function('document','window','t','I18N','CHART','api','apiJSON','setTimeout','clearTimeout',
  'setInterval','clearInterval','console','localStorage', inline);
fn(doc, win, (k, v) => win.I18N.t(k, v), win.I18N, win.CHART, api, apiJSON,
  setTimeout, clearTimeout, () => 0, () => {}, console, localStorage);
// 页面代码都在 DOMContentLoaded 回调里, 从这里启动
const boot = () => { if (doc._handlers && doc._handlers.DOMContentLoaded) doc._handlers.DOMContentLoaded(); };
const fire = (node, ev, arg) => { const f = node._handlers && node._handlers[ev]; if (f) f(arg || {}); };

let fail = 0;
const eq = (label, got, want) => {
  const ok = JSON.stringify(got) === JSON.stringify(want);
  if (!ok) fail++;
  console.log(`${ok ? 'ok  ' : 'FAIL'} ${label}: ${JSON.stringify(got)}${ok ? '' : ' want ' + JSON.stringify(want)}`);
};
const t = (k, v) => win.I18N.t(k, v);
const rows = () => gid['fileList'].children;
const opts = () => gid['fileSelect'].children;

(async () => {
  // ---- 初始化: 打开入口文件, 侧栏与下拉都建好 ----
  boot();
  await new Promise(r => setTimeout(r, 30));
  eq('打开入口文件', gid['editingName'].textContent, 'config.dae');
  // 侧栏: 1 个根目录文件 + 1 行目录抬头 + 3 个缩进文件
  eq('侧栏行数 (文件 + 目录抬头)', rows().length, 5);
  const dirHead = rows().find(c => c.className === 'dir-head');
  eq('目录名单独一行', dirHead && dirHead.textContent, 'config.d/');
  const inDir = rows().filter(c => /in-dir/.test(c.className));
  eq('子目录里的文件缩进', inDir.length, 3);
  eq('文件名不带目录前缀', inDir.map(c => c.children[0].textContent), ['dns.dae', 'route.dae', 'old.dae']);
  eq('完整路径在 title 里', inDir[0].children[0].title, 'config.d/dns.dae');
  eq('整行 title 带路径/标记/大小', inDir[0].title, 'config.d/dns.dae · include · 2.05 KiB');
  eq('根目录文件不缩进', rows().filter(c => /file-item/.test(c.className) && !/in-dir/.test(c.className)).length, 1);

  // 下拉: 用 optgroup 分组
  const optGroups = gid['fileSelect'].children.filter(c => c.tagName === 'optgroup');
  eq('下拉有一个目录分组', optGroups.length, 1);
  eq('分组标签是目录名', optGroups[0].label, 'config.d/');
  eq('分组里的选项', optGroups[0].children.map(o => o.value),
     ['config.d/dns.dae', 'config.d/route.dae', 'config.d/old.dae']);
  eq('根目录文件在分组外', gid['fileSelect'].children[0].tagName, 'option');
  eq('选项文案带标记与大小', /dns\.dae · include · 2\.05 KiB/.test(optGroups[0].children[0].textContent), true);
  eq('当前项在下拉里被选中', gid['fileSelect'].children[0].selected, true);

  // ---- 行号: 6 行文本 → 6 个行号, 位置来自镜像测量 ----
  eq('行号数量 = 行数', gid['gutter'].children.length, 8);
  eq('行号文本', gid['gutter'].children.map(n => n.textContent),
     ['1', '2', '3', '4', '5', '6', '7', '8']);
  // 镜像测量: 第 i 行 top = 12 + i*19.4
  eq('行号 top 按镜像位置', gid['gutter'].children.slice(0, 4).map(n => parseFloat(n.style.top).toFixed(1)),
     ['12.0', '31.4', '50.8', '70.2']);

  // ---- 当前行: 光标在 log_level 那一行 (0-based 第 2 行, 显示为 2) ----
  const ta = gid['contentArea'];
  // 光标放到第 3 行的 log_level, 点一下让页面重画当前行
  ta.selectionStart = ta.value.indexOf('  log_level');
  fire(ta, 'click');
  eq('当前行高亮落在 log_level 行', gid['curLine'].style.top, '31.4px');
  eq('高亮有行高', gid['curLine'].style.height, '19.4px');
  eq('对应行号高亮', gid['gutter'].children.slice(0, 4).map(n => n.classList.contains('on')),
     [false, true, false, false]);

  // ---- 自动高度: 短文件按内容长高 ----
  eq('短文件不用固定高度', ta.classList.contains('long'), false);

  // ---- 超过 500 行: 退回固定高度 ----
  ta.value = Array.from({ length: 501 }, (_, i) => 'line ' + (i + 1)).join('\n');
  ta.scrollHeight = 9000;
  fire(ta, 'input');                  // 输入触发去抖重排
  await new Promise(r => setTimeout(r, 120));
  eq('长文件用固定高度', ta.classList.contains('long'), true);
  eq('长文件不写死内联高度', ta.style.height, '');
  eq('长文件行号数量', gid['gutter'].children.length, 501);

  // ---- 状态: 短标签 + title 详情, 失败额外一条 ----
  gid['fileSelect'].value = 'config.d/dns.dae';
  fire(gid['fileSelect'], 'change');
  await new Promise(r => setTimeout(r, 30));
  eq('状态短标签', gid['statusText'].textContent, t('conf.state.saved'));
  eq('完整消息在 title', /dns\.dae/.test(gid['statusBar'].title), true);
  eq('成功时没有错误条', gid['errLine'].classList.contains('on'), false);

  // 保存失败 -> 红色状态 + 错误条
  const saveBtn = gid['saveBtn'];
  fire(gid['saveBtn'], 'click');
  await new Promise(r => setTimeout(r, 20));
  eq('保存 PUT 到当前文件', calls.filter(c => Array.isArray(c)).map(c => c[0].split('?')[0]), ['/api/config/file']);
  eq('保存的是带目录的完整名字', /name=config\.d%2Fdns\.dae/.test(calls.filter(c => Array.isArray(c))[0][0]), true);
  eq('保存失败时状态是失败', gid['statusText'].textContent, t('conf.state.failed'));
  eq('错误条显示原因', gid['errLine'].classList.contains('on') && /HTTP/.test(gid['errLine'].textContent), true);

  // ---- 布局: 宽屏时文件栏分两级加宽, 让文件名尽量不被截断 ----
  {
    const src = fs.readFileSync(UI + '/dae_conf.html', 'utf8');
    eq('基础宽度 240px', /\.conf-layout\s*\{[^}]*grid-template-columns:\s*240px/.test(src), true);
    eq('1180px 起 300px', /@media \(min-width: 1180px\)\s*\{\s*\.conf-layout\s*\{\s*grid-template-columns:\s*300px/.test(src), true);
    eq('1440px 起 340px', /@media \(min-width: 1440px\)\s*\{\s*\.conf-layout\s*\{\s*grid-template-columns:\s*340px/.test(src), true);
    eq('页面比其它页宽 (1240px)', /#main\s*\{[^}]*max-width:\s*1240px/.test(src), true);
    // 标题行吸顶, 滚到文件末尾也能点到保存
    eq('编辑区标题吸顶', /\.editor-head\s*\{[^}]*position:\s*sticky/.test(src), true);
    eq('吸顶位置跟随顶栏高度', /\.editor-head\s*\{[^}]*top:\s*var\(--nav-h/.test(src), true);
    eq('文件栏吸顶也跟随顶栏高度', /\.file-pane\s*\{[^}]*top:\s*calc\(var\(--nav-h/.test(src), true);
  }

  console.log(fail ? 'FAIL' : 'ok   全部通过');
  process.exit(fail ? 1 : 0);
})();
