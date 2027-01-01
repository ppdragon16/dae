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
    get parentNode() { return this._parent; },
    setAttribute(k, v) { this.attrs[k] = v; }, getAttribute(k) { return this.attrs[k]; },
    removeAttribute(k) { delete this.attrs[k]; },
    appendChild(c) { c._parent = n; n.children.push(c); return c; },
    removeChild(c) { n.children = n.children.filter(x => x !== c); },
    insertBefore(c) { c._parent = n; n.children.unshift(c); return c; },
    get clientWidth() { return 600; }, get clientHeight() { return 400; },
    getBoundingClientRect() {
      // 只有镜像里的行有纵向位置; 编辑框本身在 120px 处 (标题行 + 卡片内边距)
      const isLine = n.className === 'mline' || n._classes.has('mline');
      const parent = n._parent;
      const idx = parent ? parent.children.indexOf(n) : 0;
      const top = isLine ? PAD + idx * LH : (n.id === 'contentArea' ? 120 : 0);
      return { left: 0, top, width: 600, height: LH };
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
  documentElement: {
    style: { _vars: {}, setProperty(k, v) { this._vars[k] = v; this[k] = v; }, getPropertyValue(k) { return this._vars[k] || ''; } },
    setAttribute() {}, classList: { add() {}, remove() {} },
  },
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
  querySelector: (sel) => (sel === '.editor-head' ? (gid['editorHead'] = gid['editorHead'] || el('div')) : null),
  querySelectorAll: () => [],
};
for (const id of ['saveBtn', 'contentArea', 'statusBar', 'confStatusText', 'fileList',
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
  history: { replaceState() {} }, URLSearchParams, URL, innerWidth: 1000, innerHeight: 800,
  // 手机键盘弹起时可视高度会缩: 页面的编辑框上限跟着它走
  visualViewport: { height: 800, addEventListener(ev, fn) { this._handlers = this._handlers || {}; this._handlers[ev] = fn; } },
  addEventListener(ev, fn) { (win._handlers = win._handlers || {}); (win._handlers[ev] = win._handlers[ev] || []).push(fn); },
  removeEventListener() {},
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
const CONTENT = { content: 'global {\n  log_level: info\n}\n\nrouting {\n  fallback: proxy\n}\n', sha256: 'sha-init' };
const calls = [];
const putBodies = [];
let fileHandler = null;
let putHandler = null;
const apiJSON = async (url, o) => {
  if (o && o.method) {
    calls.push([String(url), o.method]);
    putBodies.push(o.body ? JSON.parse(o.body) : null);
    if (putHandler) return putHandler(url, o);
    throw new Error('HTTP 400 validation failed'); // 保存失败: 校验状态与错误条
  }
  calls.push(String(url));
  if (String(url).includes('/api/config/files')) return FILES;
  if (fileHandler) return fileHandler(url, o);
  return CONTENT;
};
const api = async () => {
  throw new Error('unexpected raw api() call on save');
};

const src = fs.readFileSync(UI + '/dae_conf.html', 'utf8');
const inline = [...src.matchAll(/<script(?![^>]*\bsrc=)[^>]*>([\s\S]*?)<\/script>/g)].map(m => m[1])[0];
const fn = new Function('document','window','t','I18N','CHART','api','apiJSON','setTimeout','clearTimeout',
  'setInterval','clearInterval','console','localStorage', inline);
fn(doc, win, (k, v) => win.I18N.t(k, v), win.I18N, win.CHART, api, apiJSON,
  setTimeout, clearTimeout, () => 0, () => {}, console, win.localStorage);
// 页面代码都在 DOMContentLoaded 回调里, 从这里启动
const boot = () => { if (doc._handlers && doc._handlers.DOMContentLoaded) doc._handlers.DOMContentLoaded(); };
const fire = (node, ev, arg) => {
  const hs = node._handlers && node._handlers[ev];
  if (!hs) return;
  (Array.isArray(hs) ? hs : [hs]).forEach(f => f(arg || {}));
};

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

  // 下拉: 目录标题是 disabled 的 option (不用 optgroup: 有的手机浏览器能把
  // optgroup 标签选中, value 为空 -> 会去请求 file?name= 报 "name is required")
  const selOpts = gid['fileSelect'].children;
  eq('下拉条目全平铺', selOpts.every(o => o.tagName === 'option'), true);
  const dirOpt = selOpts.find(o => o.textContent === 'config.d/');
  eq('目录标题是一个不可选的选项', !!dirOpt && dirOpt.disabled === true && dirOpt.value === '', true);
  eq('目录里的文件', selOpts.filter(o => !o.disabled).map(o => o.value),
     ['config.dae', 'config.d/dns.dae', 'config.d/route.dae', 'config.d/old.dae']);
  eq('选项文案带标记与大小', /dns\.dae · include · 2\.05 KiB/.test(selOpts.find(o => o.value === 'config.d/dns.dae').textContent), true);
  eq('当前项在下拉里被选中', selOpts.find(o => o.value === 'config.dae').selected, true);

  // 镜像宽度必须与 textarea 的 clientWidth 一致 (有滚动条时内容更窄),
  // 否则折行位置不同 -> 行号/当前行高亮错位
  eq('镜像按编辑框 clientWidth 量宽', gid['mirror'].style.width, gid['contentArea'].clientWidth + 'px');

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

  // ---- 触屏编辑时收起文件卡, 但只在键盘真的弹起时; 收起后延迟 300ms 才回来 ----
  {
    const ta3 = gid['contentArea'];
    doc.activeElement = ta3;
    fire(ta3, 'focus');
    eq('只有焦点、没有键盘 -> 不收起', doc.body.classList.contains('conf-typing'), false);

    // 键盘弹起 (Chrome resizes-content: 布局视口从 800 缩到 420)
    win.innerHeight = 420;
    fire(win, 'resize');
    eq('键盘弹起 -> 收起文件卡', doc.body.classList.contains('conf-typing'), true);

    // 按键盘上的"收起": 焦点还在, 布局视口恢复
    win.innerHeight = 800;
    fire(win, 'resize');
    eq('刚收起时先不回来 (避开按钮被挤走)', doc.body.classList.contains('conf-typing'), true);
    await new Promise(r => setTimeout(r, 340));
    eq('300ms 后文件卡回来', doc.body.classList.contains('conf-typing'), false);

    // 老浏览器: 布局视口不变, 只有可视视口缩 (iOS 式)
    win.visualViewport.height = 300;
    fire(win.visualViewport, 'resize');
    eq('可视视口变小 -> 也判定键盘弹起', doc.body.classList.contains('conf-typing'), true);
    win.visualViewport.height = 800;
    fire(win.visualViewport, 'resize');
    await new Promise(r => setTimeout(r, 340));
    eq('可视视口恢复 -> 文件卡回来', doc.body.classList.contains('conf-typing'), false);

    doc.activeElement = null;
    fire(ta3, 'blur');
    await new Promise(r => setTimeout(r, 340));
  }

  // ---- 点保存不让编辑框失焦 (否则键盘收起、按钮被挤走) ----
  {
    const btn = gid['saveBtn'];
    let prevented = 0;
    fire(btn, 'pointerdown', { cancelable: true, preventDefault() { prevented++; } });
    eq('保存按钮的 pointerdown 被阻止 (保住焦点)', prevented, 1);
  }

  // 触屏上的内滚判定: 内容比可视高度高时, 行号跟着滚动
  {
    const ta2 = gid['contentArea'];
    ta2.value = 'a\nb\nc';
    ta2.scrollHeight = 900;           // 内容 900 > clientHeight 400
    ta2.scrollTop = 120;
    fire(ta2, 'input');
    await new Promise(r => setTimeout(r, 120));
    fire(ta2, 'scroll');
    eq('内滚时行号跟着平移', gid['gutter'].style.transform, 'translateY(-120px)');
    eq('当前行也平移', gid['curLine'].style.transform, 'translateY(-120px)');
  }

  // ---- 编辑框高度不再由内容决定: 撑满编辑区 (flex), 内容超出时自己滚 ----
  eq('不写内联高度 (交给 flex)', ta.style.height, '');
  eq('编辑框自己滚', /\.editor-wrap\s*\{[^}]*flex:\s*1 1 auto/.test(src) &&
     /#contentArea\s*\{[^}]*overflow:\s*auto/.test(src), true);
  eq('页面不滚 (conf-page 的 shell 裁剪)',
     /body\.conf-page \.page-shell\s*\{[^}]*overflow:\s*hidden/.test(src), true);
  eq('标题行不再靠 sticky (本来就不在滚动区里)',
     /\.editor-head\s*\{[^}]*position:\s*sticky/.test(src), false);

  // ---- 手机地址栏收起/展开: 只有高度变化时不该重排 ----
  const beforeGutter = gid['gutter'].children.length;
  ta.value = 'a\nb\nc\nd';
  win.innerWidth = 1000;              // 宽度没变
  fire(win, 'resize');
  await new Promise(r => setTimeout(r, 200));
  eq('宽度不变的 resize 不重排行号', gid['gutter'].children.length, beforeGutter);
  win.innerWidth = 700;               // 真变了宽度才重排
  fire(win, 'resize');
  await new Promise(r => setTimeout(r, 200));
  eq('宽度变化后重排', gid['gutter'].children.length, 4);

  // ---- 长文件: 同样不写内联高度 (不再有 500 行的切换, 一直自己滚) ----
  ta.value = Array.from({ length: 501 }, (_, i) => 'line ' + (i + 1)).join('\n');
  ta.scrollHeight = 9000;
  fire(ta, 'input');                  // 输入触发去抖重排
  await new Promise(r => setTimeout(r, 120));
  eq('长文件也走同一套 (无 .long 切换)', ta.classList.contains('long'), false);
  eq('长文件不写死内联高度', ta.style.height, '');
  eq('长文件行号数量', gid['gutter'].children.length, 501);

  // ---- 状态: 短标签 + title 详情, 失败额外一条 ----
  gid['fileSelect'].value = 'config.d/dns.dae';
  fire(gid['fileSelect'], 'change');
  await new Promise(r => setTimeout(r, 30));
  eq('状态短标签', gid['confStatusText'].textContent, t('conf.state.saved'));
  eq('完整消息在 title', /dns\.dae/.test(gid['statusBar'].title), true);
  eq('成功时没有错误条', gid['errLine'].classList.contains('on'), false);

  // 保存失败 -> 红色状态 + 错误条
  const saveBtn = gid['saveBtn'];
  fire(gid['saveBtn'], 'click');
  await new Promise(r => setTimeout(r, 20));
  eq('保存 PUT 到当前文件', calls.filter(c => Array.isArray(c)).map(c => c[0].split('?')[0]), ['/api/config/file']);
  eq('保存的是带目录的完整名字', /name=config\.d%2Fdns\.dae/.test(calls.filter(c => Array.isArray(c))[0][0]), true);
  eq('保存携带 expect_sha256', putBodies[0] && putBodies[0].expect_sha256, 'sha-init');
  eq('保存失败时状态是失败', gid['confStatusText'].textContent, t('conf.state.failed'));
  eq('错误条显示原因', gid['errLine'].classList.contains('on') && /HTTP 400/.test(gid['errLine'].textContent), true);

  // ---- 并发切换: 旧文件响应晚到不覆盖新切换的文件 ----
  {
    const pending = {};
    fileHandler = (url) => new Promise(r => { pending[String(url)] = r; });
    gid['fileSelect'].value = 'config.d/dns.dae';
    fire(gid['fileSelect'], 'change');
    gid['fileSelect'].value = 'config.d/route.dae';
    fire(gid['fileSelect'], 'change');
    pending['/api/config/file?name=config.d%2Froute.dae']({ content: 'route new', sha256: 'sha-route' });
    await new Promise(r => setTimeout(r, 20));
    pending['/api/config/file?name=config.d%2Fdns.dae']({ content: 'dns stale', sha256: 'sha-dns' });
    await new Promise(r => setTimeout(r, 20));
    eq('乱序响应不覆盖当前文件', [gid['editingName'].textContent, gid['contentArea'].value], ['config.d/route.dae', 'route new']);
    eq('记住当前成功选中的文件', store['dae.confFile'], 'config.d/route.dae');
    fileHandler = async () => { throw new Error('HTTP 500'); };
    gid['fileSelect'].value = 'config.d/dns.dae';
    fire(gid['fileSelect'], 'change');
    await new Promise(r => setTimeout(r, 20));
    eq('加载失败不覆盖已记住的文件', store['dae.confFile'], 'config.d/route.dae');
    fileHandler = null;
  }

  // ---- 记住选中的文件: 重新打开页面自动恢复 / 文件被删时回退入口 ----
  {
    const runFresh = async (savedFile) => {
      const fStore = savedFile ? { 'dae.confFile': savedFile } : {};
      const fGid = {};
      const fDoc = {
        hidden: false, head: el('head'), body: el('body'), activeElement: null,
        documentElement: {
          style: { _vars: {}, setProperty(k, v) { this._vars[k] = v; this[k] = v; }, getPropertyValue(k) { return this._vars[k] || ''; } },
          setAttribute() {}, classList: { add() {}, remove() {} },
        },
        getElementById: id => (fGid[id] = fGid[id] || el('div')),
        createElement: el, createElementNS: (_, t) => el(t), createTextNode: t => ({ textContent: t }),
        createDocumentFragment: () => el('#fragment'),
        addEventListener(ev, fn) { fDoc._handlers = fDoc._handlers || {}; fDoc._handlers[ev] = fn; },
        querySelector: (sel) => (sel === '.editor-head' ? (fGid['editorHead'] = fGid['editorHead'] || el('div')) : null),
        querySelectorAll: () => [],
      };
      for (const id of ['saveBtn', 'contentArea', 'statusBar', 'confStatusText', 'fileList',
        'fileSelect', 'filesHint', 'editingName', 'errLine', 'gutter', 'curLine', 'editorBody', 'mirror']) {
        fGid[id] = el('div');
        fGid[id].id = id;
      }
      fGid['contentArea'].tagName = 'textarea';
      const fWin = {
        document: fDoc,
        localStorage: {
          getItem: k => (k in fStore ? fStore[k] : null),
          setItem: (k, v) => { fStore[k] = String(v); },
          removeItem: k => { delete fStore[k]; },
        },
        location: { pathname: '/ui/dae_conf.html', search: '', href: '', reload() {} },
        navigator: { languages: ['zh-CN'] }, matchMedia: () => ({ matches: false, addEventListener() {} }),
        history: { replaceState() {} }, URLSearchParams, URL, innerWidth: 1000, innerHeight: 800,
        addEventListener() {}, removeEventListener() {},
      };
      fWin.window = fWin;
      for (const f of ['theme.js', 'i18n.js', 'chart.js']) {
        new Function('window','document','navigator','localStorage','location','history','URL','URLSearchParams','matchMedia',
          fs.readFileSync(UI + '/' + f, 'utf8'))(
          fWin, fDoc, fWin.navigator, fWin.localStorage, fWin.location, fWin.history, URL, URLSearchParams, fWin.matchMedia);
      }
      const fApiJSON = async (url) => {
        if (String(url).includes('/api/config/files')) return FILES;
        return CONTENT;
      };
      new Function('document','window','t','I18N','CHART','api','apiJSON','setTimeout','clearTimeout',
        'setInterval','clearInterval','console','localStorage', inline)(
        fDoc, fWin, (k, v) => fWin.I18N.t(k, v), fWin.I18N, fWin.CHART, api, fApiJSON,
        setTimeout, clearTimeout, () => 0, () => {}, console, fWin.localStorage);
      if (fDoc._handlers && fDoc._handlers.DOMContentLoaded) fDoc._handlers.DOMContentLoaded();
      await new Promise(r => setTimeout(r, 30));
      return { editing: fGid['editingName'].textContent, saved: fStore['dae.confFile'] };
    };
    const r1 = await runFresh('config.d/dns.dae');
    eq('重新打开恢复上次选中的文件', r1, { editing: 'config.d/dns.dae', saved: 'config.d/dns.dae' });
    const r2 = await runFresh('config.d/deleted.dae');
    eq('记住的文件已删除时回退入口并更新记录', r2, { editing: 'config.dae', saved: 'config.dae' });
  }

  // ---- localStorage 访问抛出 SecurityError 时仍可正常初始化并编辑入口文件 ----
  {
    const sGid = {};
    const sDoc = {
      hidden: false, head: el('head'), body: el('body'), activeElement: null,
      documentElement: {
        style: { _vars: {}, setProperty(k, v) { this._vars[k] = v; this[k] = v; }, getPropertyValue(k) { return this._vars[k] || ''; } },
        setAttribute() {}, classList: { add() {}, remove() {} },
      },
      getElementById: id => (sGid[id] = sGid[id] || el('div')),
      createElement: el, createElementNS: (_, t) => el(t), createTextNode: t => ({ textContent: t }),
      createDocumentFragment: () => el('#fragment'),
      addEventListener(ev, fn) { sDoc._handlers = sDoc._handlers || {}; sDoc._handlers[ev] = fn; },
      querySelector: (sel) => (sel === '.editor-head' ? (sGid['editorHead'] = sGid['editorHead'] || el('div')) : null),
      querySelectorAll: () => [],
    };
    for (const id of ['saveBtn', 'contentArea', 'statusBar', 'confStatusText', 'fileList',
      'fileSelect', 'filesHint', 'editingName', 'errLine', 'gutter', 'curLine', 'editorBody', 'mirror']) {
      sGid[id] = el('div');
      sGid[id].id = id;
    }
    sGid['contentArea'].tagName = 'textarea';
    const sWin = {
      document: sDoc,
      location: { pathname: '/ui/dae_conf.html', search: '', href: '', reload() {} },
      navigator: { languages: ['zh-CN'] }, matchMedia: () => ({ matches: false, addEventListener() {} }),
      history: { replaceState() {} }, URLSearchParams, URL, innerWidth: 1000, innerHeight: 800,
      addEventListener() {}, removeEventListener() {},
    };
    Object.defineProperty(sWin, 'localStorage', {
      get() { throw new Error('SecurityError'); },
      enumerable: true,
    });
    sWin.window = sWin;
    for (const f of ['theme.js', 'i18n.js', 'chart.js']) {
      new Function('window','document','navigator','localStorage','location','history','URL','URLSearchParams','matchMedia',
        fs.readFileSync(UI + '/' + f, 'utf8'))(
        sWin, sDoc, sWin.navigator, undefined, sWin.location, sWin.history, URL, URLSearchParams, sWin.matchMedia);
    }
    const sApiJSON = async (url) => (String(url).includes('/api/config/files') ? FILES : CONTENT);
    new Function('document','window','t','I18N','CHART','api','apiJSON','setTimeout','clearTimeout',
      'setInterval','clearInterval','console','localStorage', inline)(
      sDoc, sWin, (k, v) => sWin.I18N.t(k, v), sWin.I18N, sWin.CHART, api, sApiJSON,
      setTimeout, clearTimeout, () => 0, () => {}, console, undefined);
    if (sDoc._handlers && sDoc._handlers.DOMContentLoaded) sDoc._handlers.DOMContentLoaded();
    await new Promise(r => setTimeout(r, 30));
    eq('localStorage SecurityError 不阻塞初始化',
      [sGid['editingName'].textContent, sGid['contentArea'].readOnly, sGid['saveBtn'].disabled],
      ['config.dae', false, false]);
  }

  // ---- 保存期间锁定目标文件与编辑区, 取消在途切文件且后续切文件被忽略 ----
  {
    let resolveStaleLoad;
    let resolvePut;
    fileHandler = () => new Promise(r => { resolveStaleLoad = r; });
    putHandler = () => new Promise(r => { resolvePut = r; });
    gid['fileSelect'].value = 'config.d/dns.dae';
    fire(gid['fileSelect'], 'change');
    gid['contentArea'].value = 'route edited';
    fire(gid['saveBtn'], 'click');
    eq('保存期间编辑器只读且禁用保存', [gid['contentArea'].readOnly, gid['saveBtn'].disabled], [true, true]);
    eq('保存开始时回退下拉为目标文件', gid['fileSelect'].value, 'config.d/route.dae');
    resolveStaleLoad({ content: 'dns mid-save stale', sha256: 'sha-dns-mid' });
    gid['fileSelect'].value = 'config.dae';
    fire(gid['fileSelect'], 'change');
    await new Promise(r => setTimeout(r, 20));
    eq('保存期间在途与新建切换都不覆盖目标文件', [gid['editingName'].textContent, gid['contentArea'].value], ['config.d/route.dae', 'route edited']);
    resolvePut({ name: 'config.d/route.dae', status: 'saved', sha256: 'sha-route-2' });
    await new Promise(r => setTimeout(r, 20));
    eq('保存完成后恢复编辑', [gid['contentArea'].readOnly, gid['saveBtn'].disabled], [false, false]);
    fileHandler = null;
    putHandler = null;
  }

  // ---- 布局: 宽屏时文件栏分两级加宽, 让文件名尽量不被截断 ----
  {
    const src = fs.readFileSync(UI + '/dae_conf.html', 'utf8');
    eq('基础宽度 240px', /\.conf-layout\s*\{[^}]*grid-template-columns:\s*240px/.test(src), true);
    eq('1180px 起 300px', /@media \(min-width: 1180px\)\s*\{\s*\.conf-layout\s*\{\s*grid-template-columns:\s*300px/.test(src), true);
    eq('1440px 起 340px', /@media \(min-width: 1440px\)\s*\{\s*\.conf-layout\s*\{\s*grid-template-columns:\s*340px/.test(src), true);
    eq('页面比其它页宽 (1240px)', /#main\s*\{[^}]*max-width:\s*1240px/.test(src), true);
    // 标题行固定: 编辑区是定高 flex 列, 只有 textarea 自己滚 (不再靠 sticky)
    eq('编辑区标题行无可滚动祖先', /\.editor-head\s*\{[^}]*position:\s*sticky/.test(src), false);
    eq('编辑区撑满 (pane 是 flex 列)', /\.editor-pane\s*\{[^}]*display:\s*flex/.test(src) &&
       /\.editor-pane\s*\{[^}]*flex-direction:\s*column/.test(src), true);
    // 网格行: 桌面单行占满; 窄屏文件栏 auto + 编辑区占剩下
    // gutter 宽度按行数位数定, 且在量镜像之前 —— 否则量到的是旧 gutter 宽度下的折行,
    // textarea 变宽后镜像还按窄宽度折 -> 行号/高亮整体错一行
    eq('量行前先定 gutter 宽度',
       /setGutterWidth\(contentArea\.value\.split\('\\n'\)\.length\);\s*\n\s*measureLines\(\);/.test(src) &&
       /function setGutterWidth\(lines\)/.test(src), true);
    eq('renderGutter 复用 setGutterWidth', /setGutterWidth\(total\);/.test(src), true);
    eq('网格行定义', /\.conf-layout\s*\{[^}]*grid-template-rows:\s*minmax\(0, 1fr\)/.test(src) &&
       /@media \(max-width: 860px\)[\s\S]*?grid-template-rows:\s*auto minmax\(0, 1fr\)/.test(src), true);
    // 镜像宽度跟着编辑框的 clientWidth (滚动条占位), 不能再靠 left:0;right:0 拉满
    eq('镜像宽度由脚本同步', /\.mirror\s*\{[^}]*right:\s*auto/.test(src) &&
       /mirror\.style\.width = cw \+ 'px'/.test(src), true);
    eq('本页不滚页面', /body\.conf-page \.page-shell\s*\{[^}]*overflow:\s*hidden/.test(src) &&
       /body\.conf-page #main\s*\{[^}]*display:\s*flex/.test(src), true);
    // 触屏不再给编辑框设独立的 max-height 上限: 容器本身就是定高 + flex, 键盘弹起时
    // .page-shell 跟着缩, 编辑框自然填满剩下的高度
    eq('没有 --editor-max-h 上限', /--editor-max-h/.test(src), false);
    // 文件卡挪走后网格只剩编辑区: 行定义为单行 1fr
    eq('文件卡挪走后编辑区独占一行',
       /@media \(max-width: 860px\)[\s\S]*?body\.file-merged \.conf-layout\s*\{[^}]*grid-template-rows:\s*minmax\(0, 1fr\)/.test(src), true);
    // 触屏打字时收掉文件卡 -> 网格只剩编辑区: 列也要变单列, 否则在"桌面版网页"
    // (宽布局) 下编辑区会掉进 240px 的第一列
    eq('打字收文件卡时网格变单列',
       /@media \(max-width: 620px\), \(hover: none\) and \(pointer: coarse\)[\s\S]*?body\.conf-typing \.conf-layout\s*\{[^}]*grid-template-columns:\s*minmax\(0, 1fr\)/.test(src), true);
    eq('打字状态切换后重新量行',
       /function setTyping\(on\)[\s\S]*?if \(was !== on\) refreshEditor\(\);/.test(src), true);
    // 行号按内容坐标绝对定位, 盒子只有可视那么高: gutter 不能自己裁剪,
    // 否则被 max-height 压住时往下滚, 后面的行号永远出不来 (手机上的"行号没了")
    const gutterBlock = /\.gutter\s*\{([^}]*)\}/.exec(src);
    eq('gutter 不自己裁剪行号', gutterBlock && !/overflow:\s*hidden/.test(gutterBlock[1]), true);
    eq('裁剪交给外层 editor-wrap', /\.editor-wrap\s*\{[^}]*overflow:\s*hidden/.test(src), true);
    // 文件列表加载失败时不能打出 "name is required": 空名字不请求, 下拉空值不触发,
    // 且没打开过文件时会自动重试 (已打开过则保持原样)
    eq('空名字不发请求', /async function loadFile\(name(?:,\s*opts)?\)\s*\{\s*(?:\/\/[^\n]*\n\s*)*if \(!name\) return;/.test(src), true);
    eq('下拉空值不触发加载', /fileSelect\.addEventListener\('change', \(\) => \{\s*if \(fileSelect\.value\) loadFile\(fileSelect\.value\);/.test(src), true);
    eq('列表失败自动重试', /function scheduleFilesRetry\(\)/.test(src) &&
       /filesRetryTimer = setTimeout\(\(\) => \{[\s\S]*?loadFiles\(\);/.test(src), true);
    // 统计删掉后手机上也显示状态短标签 (只藏 Ctrl+S 提示), 且不与顶栏 #statusText 冲突
    eq('手机不隐藏状态标签', /#confStatusText\s*\{[^}]*display:\s*none/.test(src), false);
    eq('配置页不复用顶栏 #statusText', /id="statusText"/.test(src), false);
    eq('手机仍隐藏 Ctrl+S 提示', /\.kbd-hint\s*\{[^}]*display:\s*none/.test(src), true);
  }

  
  // ---- 窄屏: 文件下拉挪进编辑区标题行 (与 "Editor" 同一行), 文件卡不再单独占一行 ----
  {
    const head = doc.querySelector('.editor-head');
    const sel = gid['fileSelect'];
    const pane = gid['filePane'];
    // 静态节点在桩里没有父节点 (启动时会被当成窄屏挪进标题行): 手工放回文件卡,
    // 模拟宽屏下的真实 DOM, 再走一遍"窄屏→宽屏"
    pane.children.push(sel); sel._parent = pane;
    win.innerWidth = 700;
    fire(win, 'resize');
    eq('窄屏下拉挪进标题行', sel.parentNode === head, true);
    eq('窄屏文件卡隐藏', pane.classList.contains('moved-away'), true);
    eq('窄屏标记 file-merged (网格只剩编辑区)', doc.body.classList.contains('file-merged'), true);

    win.innerWidth = 1200;
    fire(win, 'resize');
    eq('宽屏文件卡恢复', pane.classList.contains('moved-away'), false);
    eq('宽屏去掉 file-merged', doc.body.classList.contains('file-merged'), false);
    if (sel.parentNode) eq('宽屏放回文件卡', sel.parentNode === pane, true);
    win.innerWidth = 700;
    fire(win, 'resize');
  }

console.log(fail ? 'FAIL' : 'ok   全部通过');
  process.exit(fail ? 1 : 0);
})();
