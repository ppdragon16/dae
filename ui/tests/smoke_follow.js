// 两个日志页的"自动跟随": 增量取数、尾部合并、条件暂停
const path = require('path');
const UI = path.join(__dirname, '..');

const fs = require('fs');
function el(tag) {
  const n = {
    tagName: tag, children: [], attrs: {}, style: {}, textContent: '', className: '', _html: '', value: '',
    checked: false, disabled: false, dataset: {}, innerHTML: '',
    setAttribute(k, v) { this.attrs[k] = v; }, getAttribute(k) { return this.attrs[k]; },
    appendChild(c) { this.children.push(c); return c; },
    querySelector() { return el('span'); }, querySelectorAll: () => [],
    addEventListener() {}, insertAdjacentHTML(pos, html) { this._inserted = (this._inserted || '') + html; },
    classList: { add() {}, remove() {}, toggle() {}, contains() { return false; } },
  };
  return n;
}
const byId = {};
const document = {
  hidden: false,
  documentElement: { style: {}, setAttribute() {}, classList: { add() {}, remove() {} }, scrollHeight: 1000 },
  body: { scrollHeight: 1000 },
  getElementById: id => (byId[id] = byId[id] || el('div')),
  createElement: el, createElementNS: (_, t) => el(t),
  addEventListener() {}, querySelector: () => null, querySelectorAll: () => [],
  scrollTo() {},
};
const store = {};
const localStorage = { getItem: k => store[k] ?? null, setItem: (k, v) => { store[k] = v; } };
const win = {
  document, localStorage, scrollY: 0, scrollTo() {},
  location: { pathname: '/ui/dae_log_raw.html', search: '', href: '', reload() {}, hash: '' },
  navigator: { languages: ['zh-CN'] }, matchMedia: () => ({ matches: false, addEventListener() {} }),
  history: { replaceState() {} }, URLSearchParams, URL,
  pageYOffset: 0,
};
win.window = win;
for (const f of ['theme.js', 'i18n.js']) {
  new Function('window','document','navigator','localStorage','location','history','URL','URLSearchParams','matchMedia',
    fs.readFileSync(UI + '/' + f, 'utf8'))(
    win, document, win.navigator, localStorage, win.location, win.history, URL, URLSearchParams, win.matchMedia);
}

let fail = 0;
const eq = (label, got, want) => {
  const ok = JSON.stringify(got) === JSON.stringify(want);
  if (!ok) fail++;
  console.log(`${ok ? 'ok  ' : 'FAIL'} ${label}: ${JSON.stringify(got)}${ok ? '' : ' want ' + JSON.stringify(want)}`);
};

// ---- dae_log_raw: mergeTail + followTick ----
function loadRawPage() {
  const src = fs.readFileSync(UI + '/dae_log_raw.html', 'utf8');
  const inline = [...src.matchAll(/<script(?![^>]*\bsrc=)[^>]*>([\s\S]*?)<\/script>/g)].map(m => m[1])[0];
  const fn = new Function('window','document','t','I18N','api','apiStream','performance','setTimeout','clearTimeout',
    'setInterval','console','localStorage', inline + `return { mergeTail, appendLines, rawLines: () => rawLines, setRaw: v => { rawLines = v; } };`);
  return fn(win, document, (k) => win.I18N.t(k), win.I18N, rawApi, () => ({ close() {} }),
    { now: () => 0 }, () => 0, () => {}, () => 0, console, localStorage);
}
let rawApiResponses = [];
let rawApi = async () => ({ ok: true, text: async () => rawApiResponses.shift() || '' });

// 先模拟"上次关掉了跟随": 页面脚本执行时就应把开关置为关闭 (markup 默认是开)
localStorage.setItem('dae.follow', '0');
document.getElementById('followToggle').checked = true;   // 模拟 markup 的默认值
const raw = loadRawPage();
eq('记住关闭状态', document.getElementById('followToggle').checked, false);

// 上次是开着的 (或没记录): 保持 markup 的默认开
localStorage.setItem('dae.follow', '1');
document.getElementById('followToggle').checked = true;
loadRawPage();
eq('记住打开状态', document.getElementById('followToggle').checked, true);
localStorage.removeItem && localStorage.removeItem('dae.follow');
eq('mergeTail: 前缀重叠', raw.mergeTail(['a', 'b', 'c'], ['c', 'd']), ['a', 'b', 'c', 'd']);
eq('mergeTail: 完全重叠', raw.mergeTail(['a', 'b'], ['a', 'b']), ['a', 'b']);
eq('mergeTail: 无重叠(轮转)', raw.mergeTail(['x', 'y'], ['a', 'b']), null);
eq('mergeTail: 空增量', raw.mergeTail(['a'], ['a']), ['a']);

// appendLines: 服务端推送的增量直接追加
raw.setRaw(['l1', 'l2']);
raw.appendLines(['l3', 'l4']);
eq('追加后行数', raw.rawLines(), ['l1', 'l2', 'l3', 'l4']);
eq('只把新行写进 DOM', (document.getElementById('logView')._inserted || '').match(/class="line"/g).length, 2);
eq('元信息显示增量', /\+2/.test(document.getElementById('logMeta').textContent), true);

// 追加时是否跟随滚动: 只有原本在底部才滚
const logViewEl = document.getElementById('logView');
function setScroll(top, height, total) {
  logViewEl.scrollTop = top; logViewEl.clientHeight = height; logViewEl.scrollHeight = total;
}
setScroll(600, 400, 1000);           // 底部: 600 + 400 = 1000
raw.appendLines(['n1']);
eq('原来在底部 -> 滚到底', logViewEl.scrollTop, 1000);
setScroll(100, 400, 1200);           // 不在底部
raw.appendLines(['n2']);
eq('不在底部 -> 不抢滚动', logViewEl.scrollTop, 100);

console.log(fail ? 'FAIL' : 'ok   全部通过');
process.exit(fail ? 1 : 0);
