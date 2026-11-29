// 顶栏运行时长: 格式化、隐藏/显示、标题里的启动时间
const path = require('path');
const UI = path.join(__dirname, '..');

const fs = require('fs');
function el(tag) {
  const n = {
    tagName: tag, children: [], attrs: {}, style: {}, textContent: '', hidden: false,
    className: '', id: '',
    setAttribute(k, v) { this.attrs[k] = v; }, getAttribute(k) { return this.attrs[k]; },
    appendChild(c) { this.children.push(c); return c; },
    insertBefore(c) { this.children.unshift(c); return c; },
    set textContent(v) { this._text = v; }, get textContent() { return this._text; },
    scrollIntoView() {}, addEventListener() {},
    classList: { add() {}, toggle() {}, remove() {} },
  };
  return n;
}
const src = fs.readFileSync(UI + '/nav.js', 'utf8');
const head = el('head'), body = el('body');
const byId = {};
const document = {
  head, body,
  documentElement: { style: {}, setAttribute() {}, classList: { add() {} } },
  createElement: el,
  getElementById: id => byId[id] || null,
  querySelector: () => null,
  querySelectorAll: () => [],
  addEventListener: (_, fn) => { document._ready = fn; },
};
const win = {
  document,
  location: { pathname: '/ui/', search: '', href: 'http://x/ui/', reload() {} },
  navigator: { languages: ['zh-CN'] },
  localStorage: { getItem: () => null, setItem() {} },
  history: { replaceState() {} },
  matchMedia: () => ({ matches: false, addEventListener() {} }),
  URLSearchParams, URL,
};
win.window = win;
for (const f of ['theme.js', 'i18n.js', 'nav.js']) {
  const code = fs.readFileSync(UI + '/' + f, 'utf8');
  new Function('window','document','navigator','localStorage','location','history','URL','URLSearchParams','matchMedia', code)(
    win, document, win.navigator, win.localStorage, win.location, win.history, URL, URLSearchParams, win.matchMedia);
}
document._ready && document._ready();

// 收集 nav 里插入的节点, 找出状态簇
const nav = body.children.find(c => c.className === 'topnav');
const controls = nav.children.find(c => c.className === 'nav-controls');
const status = controls.children.find(c => c.className === 'nav-status');
const up = status.children.find(c => c.className === 'nav-uptime');
byId['navUptime'] = up;

let fail = 0;
const eq = (label, got, want) => {
  const ok = JSON.stringify(got) === JSON.stringify(want);
  if (!ok) fail++;
  console.log(`${ok ? 'ok  ' : 'FAIL'} ${label}: ${JSON.stringify(got)}${ok ? '' : ' want ' + JSON.stringify(want)}`);
};

eq('初始隐藏', up.hidden, true);
eq('格式化 45s', win.NAV.fmtUptime(45), '45s');
eq('格式化 12m', win.NAV.fmtUptime(12 * 60), '12m');
eq('格式化 3h12m', win.NAV.fmtUptime(3 * 3600 + 12 * 60), '3h12m');
eq('格式化 2d4h', win.NAV.fmtUptime(2 * 86400 + 4 * 3600), '2d4h');

win.NAV.setStartedAt(Math.floor(Date.now() / 1000) - 3 * 3600 - 25 * 60);
eq('设置后可见', up.hidden, false);
eq('显示 3h25m', up.textContent, '3h25m');
eq('标题含"启动于"', /^启动于 /.test(up.title), true);
eq('标题里的 {time} 被替换成时间', /\d{1,2}:\d\d/.test(up.title) && !/\{time\}/.test(up.title), true);
console.log('  实际 title:', JSON.stringify(up.title));

win.NAV.setStartedAt(0);
eq('清零后隐藏', up.hidden, true);
eq('清零后清空文本', up.textContent, '');

console.log(fail ? 'FAIL' : 'ok   全部通过');
process.exit(fail ? 1 : 0);
