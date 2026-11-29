// dae_pri: 配置里没写 priority 的 filter 行 -> 输入框留空 + 占位提示 + 保存禁用
const path = require('path');
const UI = path.join(__dirname, '..');
const fs = require('fs');

function el(tag) {
  const n = {
    tagName: tag, children: [], attrs: {}, style: {}, textContent: '', className: '', value: '',
    placeholder: '', title: '', disabled: false, innerHTML: '', type: '', checked: false,
    setAttribute(k, v) { this.attrs[k] = v; }, getAttribute(k) { return this.attrs[k]; },
    appendChild(c) { this.children.push(c); return c; },
    addEventListener(ev, fn) { this['on' + ev] = fn; },
    querySelector() { return el('span'); }, querySelectorAll: () => [],
    classList: { add() {}, remove() {}, toggle() {}, contains() { return false; } },
  };
  return n;
}
const byId = {};
const document = {
  documentElement: { style: {}, classList: { add() {}, remove() {} }, setAttribute() {} },
  getElementById: id => (byId[id] = byId[id] || el('div')),
  createElement: el, createElementNS: (_, t) => el(t),
  createTextNode: t => ({ nodeValue: t }),
  addEventListener() {}, querySelector: () => null, querySelectorAll: () => [], body: el('body'),
};
const win = {
  document, localStorage: { getItem: () => null, setItem() {} },
  location: { pathname: '/ui/dae_pri.html', search: '', href: '' },
  navigator: { languages: ['zh-CN'] }, matchMedia: () => ({ matches: false, addEventListener() {} }),
  history: { replaceState() {} }, URLSearchParams, URL,
};
win.window = win;
for (const f of ['theme.js', 'i18n.js']) {
  new Function('window','document','navigator','localStorage','location','history','URL','URLSearchParams','matchMedia',
    fs.readFileSync(UI + '/' + f, 'utf8'))(
    win, document, win.navigator, localStorage, win.location, win.history, URL, URLSearchParams, win.matchMedia);
}

const src = fs.readFileSync(UI + '/dae_pri.html', 'utf8');
const inline = [...src.matchAll(/<script(?![^>]*\bsrc=)[^>]*>([\s\S]*?)<\/script>/g)].map(m => m[1])[0];
const fn = new Function('window','document','t','I18N','apiJSON','setInterval','console',
  inline + `return { groupByOwner, renderUnit };`);
const mod = fn(win, document, (k, v) => win.I18N.t(k, v), win.I18N, async () => [], () => 0, console);

let fail = 0;
const eq = (label, got, want) => {
  const ok = JSON.stringify(got) === JSON.stringify(want);
  if (!ok) fail++;
  console.log(`${ok ? 'ok  ' : 'FAIL'} ${label}: ${JSON.stringify(got)}${ok ? '' : ' want ' + JSON.stringify(want)}`);
};

const dialers = [
  // 同一条 filter 行上的两个 dialer (同一个 owner)
  { name: 'a1', subtag: 'x', owner: 'g#0', priority_spec: '1,2(,150ms)', priority: 1, priority_set: true, current_priority: 1 },
  { name: 'a2', subtag: 'x', owner: 'g#0', priority_spec: '1,2(,150ms)', priority: 1, priority_set: true, current_priority: 1 },
  // 没写 priority 的 filter 行
  { name: 'b1', subtag: 'y', owner: 'g#1', priority_spec: '0', priority: 0, priority_set: false, current_priority: 0 },
];
const units = mod.groupByOwner(dialers);
eq('两个 unit', units.length, 2);
eq('unit0 已设置', units[0].set, true);
eq('unit1 未设置', units[1].set, false);

const group = { outbound: 'g' };
const boxSet = mod.renderUnit(group, units[0]);
const controlsSet = boxSet.children[1].children;
eq('已设置: 输入框预填配置值', controlsSet[0].value, '1,2(,150ms)');
// 没改动时没什么可保存 (CAS 的 from 也会与文件一致)
eq('已设置: 未修改时保存禁用', controlsSet[2].disabled, true);
controlsSet[0].value = '2';
controlsSet[0].oninput();
eq('已设置: 改值后可保存', controlsSet[2].disabled, false);
// 清空 = 删除 priority 注解, 也必须可以保存
controlsSet[0].value = '';
controlsSet[0].oninput();
eq('已设置: 清空后可保存(删除注解)', controlsSet[2].disabled, false);
controlsSet[0].value = '1,2(,150ms)';
controlsSet[0].oninput();

const boxUnset = mod.renderUnit(group, units[1]);
const controlsUnset = boxUnset.children[1].children;
eq('未设置: 输入框留空', controlsUnset[0].value, '');
eq('未设置: 有占位提示', controlsUnset[0].placeholder, '未设置（默认 0）');
eq('未设置: 保存禁用', controlsUnset[2].disabled, true);
// 用户输入后才可保存
controlsUnset[0].value = '0';
controlsUnset[0].oninput();
eq('输入后可保存', controlsUnset[2].disabled, false);

console.log(fail ? 'FAIL' : 'ok   全部通过');
process.exit(fail ? 1 : 0);
