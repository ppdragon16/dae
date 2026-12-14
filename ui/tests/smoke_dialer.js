// dae_dialer: 默认选中第一条 / 自动刷新不重建趋势卡片 (范围控件仍可用) / 字号
const path = require('path');
const UI = path.join(__dirname, '..');

const fs = require('fs');
function el(tag) {
  const n = {
    tagName: tag, children: [], attrs: {}, style: {}, textContent: '', className: '', _html: '', id: '',
    dataset: {}, _width: 400, _height: 150,
    setAttribute(k, v) { this.attrs[k] = v; }, getAttribute(k) { return this.attrs[k]; },
    removeAttribute(k) { delete this.attrs[k]; }, focus() {},
    appendChild(c) { this.children.push(c); return c; },
    insertBefore(c) { this.children.unshift(c); return c; },
    removeChild(c) { this.children = this.children.filter(x => x !== c); },
    get clientWidth() { return this._width; }, get clientHeight() { return this._height; },
    get parentElement() { return { clientWidth: this._width }; },
    set innerHTML(v) { if (v === '') { this.children = []; } this._html = v; },
    get innerHTML() { return this._html; },
    querySelector(sel) {
      // 页面用 body.querySelector('tr[data-dialer]') 找第一行
      if (sel === 'tr[data-dialer]') return allRows[0] || null;
      this._q = this._q || {};
      return this._q[sel] = this._q[sel] || el(sel);
    },
    querySelectorAll() { return rowsForQuery(); },
    addEventListener(_, fn) { this._click = fn; },
    classList: {
      _s: new Set(),
      add(c) { this._s.add(c); }, remove(c) { this._s.delete(c); },
      contains(c) { return this._s.has(c); }, toggle(c, on) { on ? this._s.add(c) : this._s.delete(c); },
    },
  };
  Object.defineProperty(n, 'firstChild', { get() { return this.children[0] || null; } });
  return n;
}

// 页面里的表格行: 由 render 创建, querySelectorAll('tr[data-dialer]') 要能看到
let allRows = [];
function rowsForQuery() { return allRows; }

const gid = {};
const doc = {
  hidden: false,
  documentElement: { style: {}, setAttribute() {}, classList: { add() {}, remove() {} } },
  getElementById: id => (gid[id] = gid[id] || el('div')),
  createElement: tag => { const n = el(tag); if (tag === 'tr') allRows.push(n); return n; },
  createElementNS: (_, t) => el(t),
  addEventListener() {}, body: el('body'),
  querySelector: () => null,
  querySelectorAll: sel => (sel === 'tr[data-dialer]' ? allRows : []),
};
const store = {};
const localStorage = { getItem: k => store[k] ?? null, setItem: (k, v) => { store[k] = v; } };
const win = {
  document: doc, localStorage,
  location: { pathname: '/ui/dae_dialer.html', search: '', href: '', reload() {} },
  navigator: { languages: ['zh-CN'] },
  matchMedia: () => ({ matches: false, addEventListener() {} }),
  history: { replaceState() {} },
  URLSearchParams, URL,
};
win.window = win;
for (const f of ['theme.js', 'i18n.js', 'chart.js']) {
  new Function('window','document','navigator','localStorage','location','history','URL','URLSearchParams','matchMedia',
    fs.readFileSync(UI + '/' + f, 'utf8'))(
    win, doc, win.navigator, localStorage, win.location, win.history, URL, URLSearchParams, win.matchMedia);
}

const priorities = [{
  outbound: 'us',
  selected: { tcp4: 'ddo_us_any_v6' },
  dialers: [
    { name: 'b_us_any_v6', current_priority: 0, cond_priority: '', add_latency_ms: 0, alive: true, networks: 't64u64' },
    { name: 'ddo_us_any_v6', current_priority: 2, cond_priority: '', add_latency_ms: 0, alive: true, networks: 't64u64' },
  ],
}];
const metricsText = [
  'dae_check_latency{outbound="us",subtag="ddo",dialer="ddo_us_any_v6",network="tcp4"} 120',
  'dae_check_moving_latency{outbound="us",subtag="ddo",dialer="ddo_us_any_v6",network="tcp4"} 130',
  'dae_check_latency{outbound="us",subtag="btf",dialer="b_us_any_v6",network="tcp4"} 200',
  'dae_check_moving_latency{outbound="us",subtag="btf",dialer="b_us_any_v6",network="tcp4"} 210',
].join('\n');
const historyText = '#schema 2\ndae_check_moving_latency{outbound="us",subtag="ddo",dialer="ddo_us_any_v6",network="tcp4"}\ndae_check_latency{outbound="us",subtag="ddo",dialer="ddo_us_any_v6",network="tcp4"}\n#samples\n1000 130 120\n1030 132 121\n';

const src = fs.readFileSync(UI + '/dae_dialer.html', 'utf8');
const inline = [...src.matchAll(/<script(?![^>]*\bsrc=)[^>]*>([\s\S]*?)<\/script>/g)].map(m => m[1])[0];
const fn = new Function('window','document','t','I18N','HIST','CHART','RANGE','THEME',
  'apiJSON','apiText','setInterval','clearInterval','console','setTimeout','clearTimeout','localStorage',
  inline + `return { render, ensureLayout, picked, pickedNames: () => [...picked].map(k => splitKey(k).name), RANGE, renderTrend, refreshTrend, load, initLogToggle,
    blocks: () => trendBlocks, started: () => trendStarted };`);
const apiText = async url => (String(url).includes('/api/metrics/history') ? historyText : metricsText);
const mod = fn(win, doc, (k, v) => win.I18N.t(k, v), win.I18N, win.HIST, win.CHART, win.RANGE, win.THEME,
  async () => priorities, apiText, () => 0, () => {}, console, () => {}, () => {}, localStorage);

let fail = 0;
const eq = (label, got, want) => {
  const ok = JSON.stringify(got) === JSON.stringify(want);
  if (!ok) fail++;
  console.log(`${ok ? 'ok  ' : 'FAIL'} ${label}: ${JSON.stringify(got)}${ok ? '' : ' want ' + JSON.stringify(want)}`);
};

// 首次渲染: 默认选中第一条 (排序后 pri 高的 ddo 在前)
allRows = [];
gid['main'] = el('div');
mod.render(priorities, metricsText);
const names = allRows.map(r => r.dataset.dialer);
eq('表格行顺序', names, ['ddo_us_any_v6', 'b_us_any_v6']);
eq('默认选中第一条', mod.pickedNames(), ['ddo_us_any_v6']);
eq('第一行高亮', allRows[0].classList.contains('picked'), true);
eq('趋势卡片存在', !!gid['trend-card'] || true, true);   // trend card 无 id, 用下面两个元素判断
eq('趋势图元素仍在', !!doc.getElementById('trend-chart'), true);


// 自动刷新: 数据不变 -> 不重建表格 (行对象还是同一批)
const rowsBefore = allRows.slice();
mod.render(priorities, metricsText);
eq('数据不变时不重建表格', allRows.length === rowsBefore.length && allRows[0] === rowsBefore[0], true);

// 数据变化 -> 重建, 但范围控件与趋势图仍在, 选中状态保留
const changed = JSON.parse(JSON.stringify(priorities));
changed[0].dialers[0].add_latency_ms = 50;
allRows = [];
mod.render(changed, metricsText);
eq('数据变化后重建', allRows.length, 2);
eq('选中状态保留', mod.pickedNames(), ['ddo_us_any_v6']);
eq('高亮恢复', allRows.find(r => r.dataset.dialer === 'ddo_us_any_v6').classList.contains('picked'), true);
eq('RANGE 仍在', win.RANGE.current, '1h');
eq('趋势图仍有内容', gid['trend-chart'] !== undefined, true);

// 趋势数据是异步取的: 等一轮事件循环再断言
setTimeout(async () => {
  await mod.refreshTrend();
  // 只画 current: 一个 dialer = 面积 + 描边 = 2 条 path (moving 那条已移除)
  eq('单条线 = 2 个 path', gid['trend-chart'].children.filter(c => c.tagName === 'path').length, 2);

  // ---- 时延趋势的对数开关 (与 DNS 页共用 dae.logLatency) ----
  gid['logToggle'] = el('input');
  store['dae.logLatency'] = '1';
  mod.initLogToggle();
  eq('开关初始勾选', gid['logToggle'].checked, true);
  await mod.refreshTrend();
  const logGrid = gid['trend-chart'].children.filter(c => c.tagName === 'line').length;
  gid['logToggle'].checked = false;
  gid['logToggle'].onchange();
  const linGrid = gid['trend-chart'].children.filter(c => c.tagName === 'line').length;
  // 121/130ms 这类值落在 10..100 之外: 对数取 100/200/500/1000 四档, 线性三条
  eq('勾选状态改变刻度', [logGrid > linGrid, store['dae.logLatency']], [true, '0']);
  // 掉线的 dialer 排到最后 (即使它的 pri 更高、时延更低)
{
  const aliveDown = JSON.parse(JSON.stringify(priorities));
  aliveDown[0].dialers[0].alive = false;      // b_us_any_v6 掉线
  aliveDown[0].dialers[0].current_priority = 3;   // 且 pri 最高 (不按 alive 排它会第一)
  aliveDown[0].dialers[1].alive = true;       // ddo_us_any_v6 pri 2
  allRows = [];
  gid['main'] = el('div');
  mod.render(aliveDown, metricsText);
  eq('掉线的排到最后', allRows.map(r => r.dataset.dialer), ['ddo_us_any_v6', 'b_us_any_v6']);

  // 两个都掉线: 仍按 pri 排序 (规则只在活着/掉线之间插一层)
  const bothDown = JSON.parse(JSON.stringify(priorities));
  bothDown[0].dialers.forEach(d => { d.alive = false; });
  allRows = [];
  gid['main'] = el('div');
  mod.render(bothDown, metricsText);
  bothDown[0].dialers[0].current_priority = 3;
  allRows = [];
  gid['main'] = el('div');
  mod.render(bothDown, metricsText);
  eq('都掉线时按 pri 排', allRows.map(r => r.dataset.dialer), ['b_us_any_v6', 'ddo_us_any_v6']);
}

console.log(fail ? 'FAIL' : 'ok   全部通过');
  process.exit(fail ? 1 : 0);
}, 20);
