// dae_dialer: 选中的 dialer 记在 localStorage 里 (刷新/换页回来还在)
const path = require('path');
const fs = require('fs');
const UI = path.join(__dirname, '..');

function el(tag) {
  const n = {
    tagName: tag, children: [], attrs: {}, style: {}, textContent: '', className: '', id: '',
    dataset: {}, _width: 400, _height: 150,
    setAttribute(k, v) { this.attrs[k] = v; }, getAttribute(k) { return this.attrs[k]; },
    removeAttribute(k) { delete this.attrs[k]; }, focus() {},
    appendChild(c) { this.children.push(c); return c; },
    insertBefore(c) { this.children.unshift(c); return c; },
    removeChild(c) { this.children = this.children.filter(x => x !== c); },
    get clientWidth() { return this._width; }, get clientHeight() { return this._height; },
    get parentElement() { return { clientWidth: this._width }; },
    set innerHTML(v) { if (v === '') { this.children = []; } this._html = v; },
    get innerHTML() { return this._html || ''; },
    querySelector(sel) {
      if (sel === 'tr[data-dialer]') return allRows[0] || null;
      this._q = this._q || {};
      return this._q[sel] = this._q[sel] || el(sel);
    },
    querySelectorAll() { return allRows; },
    addEventListener(_, fn) { this._click = fn; },
    classList: {
      _s: new Set(), add(c) { this._s.add(c); }, remove(c) { this._s.delete(c); },
      contains(c) { return this._s.has(c); }, toggle(c, on) { on ? this._s.add(c) : this._s.delete(c); },
    },
  };
  Object.defineProperty(n, 'firstChild', { get() { return this.children[0] || null; } });
  return n;
}

let allRows = [];
const gid = {};
function makeDoc() {
  return {
    hidden: false,
    documentElement: { style: {}, setAttribute() {}, classList: { add() {}, remove() {} } },
    getElementById: id => (gid[id] = gid[id] || el('div')),
    createElement: tag => { const n = el(tag); if (tag === 'tr') allRows.push(n); return n; },
    createElementNS: (_, t) => el(t),
    addEventListener() {}, body: el('body'),
    querySelector: () => null,
    querySelectorAll: sel => (sel === 'tr[data-dialer]' ? allRows : []),
  };
}

const priorities = [{
  outbound: 'us',
  selected: {},
  dialers: [
    { name: 'd1', subtag: 'a', current_priority: 1, cond_priority: '', add_latency_ms: 0, alive: true, networks: 't64', owner: 'us#1', priority_spec: '1', priority_set: true },
    { name: 'd2', subtag: 'b', current_priority: 1, cond_priority: '', add_latency_ms: 0, alive: true, networks: 't64', owner: 'us#2', priority_spec: '1', priority_set: true },
    { name: 'd3', subtag: 'c', current_priority: 1, cond_priority: '', add_latency_ms: 0, alive: true, networks: 't64', owner: 'us#3', priority_spec: '1', priority_set: true },
  ],
}];
const metricsText = '';
const historyText = '#schema 1\ndae_check_latency{outbound="us",subtag="a",dialer="d1",network="tcp4"}\n#samples\n1000 10\n1030 11\n';

// 每次"打开页面"都重新加载页面脚本, 共用一个 localStorage
function loadPage(store, rows) {
  allRows = [];
  const doc = makeDoc();
  const localStorage = {
    getItem: k => (k in store ? store[k] : null),
    setItem: (k, v) => { store[k] = String(v); },
  };
  const win = {
    document: doc, localStorage,
    location: { pathname: '/ui/dae_dialer.html', search: '', href: '', reload() {} },
    navigator: { languages: ['zh-CN'] }, matchMedia: () => ({ matches: false, addEventListener() {} }),
    history: { replaceState() {} }, URLSearchParams, URL, addEventListener() {},
  };
  win.window = win;
  for (const f of ['theme.js', 'i18n.js', 'chart.js']) {
    new Function('window','document','navigator','localStorage','location','history','URL','URLSearchParams','matchMedia',
      fs.readFileSync(UI + '/' + f, 'utf8'))(
      win, doc, win.navigator, localStorage, win.location, win.history, URL, URLSearchParams, win.matchMedia);
  }
  const src = fs.readFileSync(UI + '/dae_dialer.html', 'utf8');
  const inline = [...src.matchAll(/<script(?![^>]*\bsrc=)[^>]*>([\s\S]*?)<\/script>/g)].map(m => m[1])[0];
  const fn = new Function('window','document','t','I18N','HIST','CHART','RANGE','THEME',
    'apiJSON','apiText','alert','setInterval','clearInterval','console','setTimeout','clearTimeout','localStorage',
    inline + `return { render, picked, togglePicked, loadPicked, savePicked, RANGE,
      renderTrend, groupPicked, minSeries,
      pickedLineCount: () => pickedUnitKeys().size,
      setHistory: (text) => { trendBlocks = HIST.blocks(text); },
      mergedSeries: () => {
        const g = groupPicked()[0];
        return g && g.members.length > 1 ? minSeries(trendBlocks || [], g.members) : [];
      } };`);
  const apiText = async url => (String(url).includes('/api/metrics/history') ? historyText : metricsText);
  const mod = fn(win, doc, (k, v) => win.I18N.t(k, v), win.I18N, win.HIST, win.CHART, win.RANGE, win.THEME,
    async () => (rows || priorities), apiText, () => {}, () => 0, () => {}, console, () => {}, () => {}, localStorage);
  mod.render(rows || priorities, metricsText);
  return { mod, doc, store, gid };
}

let fail = 0;
const eq = (label, got, want) => {
  const ok = JSON.stringify(got) === JSON.stringify(want);
  if (!ok) fail++;
  console.log(`${ok ? 'ok  ' : 'FAIL'} ${label}: ${JSON.stringify(got)}${ok ? '' : ' want ' + JSON.stringify(want)}`);
};

// 1) 第一次打开 (没有存储): 默认选中第一条并记下来
const store = {};
{
  const { mod } = loadPage(store);
  eq('首次默认选中第一条', [...mod.picked], ['d1']);
  eq('默认选择已写入 localStorage', store['dae.dialerPicked'], '["d1"]');
}

// 2) 用户点了 d2/d3: 立即持久化
{
  const { mod } = loadPage(store);
  mod.togglePicked('d2');
  mod.togglePicked('d3');
  mod.togglePicked('d1');   // 取消 d1
  eq('切换后集合', [...mod.picked].sort(), ['d2', 'd3']);
  eq('切换后写入 localStorage', JSON.parse(store['dae.dialerPicked']), ['d2', 'd3']);
}

// 3) 重新打开页面: 恢复上次的选择 (不会退回默认的 d1)
{
  const { mod, doc } = loadPage(store);
  eq('刷新后恢复选择', [...mod.picked].sort(), ['d2', 'd3']);
  eq('行高亮跟随', allRows.filter(r => r.classList.contains('picked')).map(r => r.dataset.dialer), ['d2', 'd3']);
}

// 4) 全部取消: 记成空数组, 再打开也不自动加回来
{
  const { mod } = loadPage(store);
  mod.togglePicked('d2');
  mod.togglePicked('d3');
  eq('全取消后为空', [...mod.picked], []);
  eq('空选择写入 localStorage', store['dae.dialerPicked'], '[]');
  const again = loadPage(store);
  eq('全取消后重开仍为空 (不退回默认)', [...again.mod.picked], []);
}

// 4b) 掉线 (alive=false) 但还在列表里: 保留 (临时抖动不能丢选择)
{
  const storeDead = { 'dae.dialerPicked': '["d2"]' };
  const p2 = JSON.parse(JSON.stringify(priorities));
  p2[0].dialers[1].alive = false;      // d2 掉线
  allRows = [];
  const doc = makeDoc();
  const localStorage = {
    getItem: k => (k in storeDead ? storeDead[k] : null),
    setItem: (k, v) => { storeDead[k] = String(v); },
  };
  const win = {
    document: doc, localStorage,
    location: { pathname: '/ui/dae_dialer.html', search: '', href: '', reload() {} },
    navigator: { languages: ['zh-CN'] }, matchMedia: () => ({ matches: false, addEventListener() {} }),
    history: { replaceState() {} }, URLSearchParams, URL, addEventListener() {},
  };
  win.window = win;
  for (const f of ['theme.js', 'i18n.js', 'chart.js']) {
    new Function('window','document','navigator','localStorage','location','history','URL','URLSearchParams','matchMedia',
      fs.readFileSync(UI + '/' + f, 'utf8'))(
      win, doc, win.navigator, localStorage, win.location, win.history, URL, URLSearchParams, win.matchMedia);
  }
  const src = fs.readFileSync(UI + '/dae_dialer.html', 'utf8');
  const inline = [...src.matchAll(/<script(?![^>]*\bsrc=)[^>]*>([\s\S]*?)<\/script>/g)].map(m => m[1])[0];
  const fn = new Function('window','document','t','I18N','HIST','CHART','RANGE','THEME',
    'apiJSON','apiText','alert','setInterval','clearInterval','console','setTimeout','clearTimeout','localStorage',
    inline + 'return { render, picked };');
  const mod = fn(win, doc, (k, v) => win.I18N.t(k, v), win.I18N, win.HIST, win.CHART, win.RANGE, win.THEME,
    async () => p2, async () => '', () => {}, () => 0, () => {}, console, () => {}, () => {}, localStorage);
  mod.render(p2, '');
  eq('掉线的 dialer 仍保留在记忆里', [...mod.picked], ['d2']);
  eq('掉线不写回 (记忆没变)', storeDead['dae.dialerPicked'], '["d2"]');
}

// 5) 记住的 dialer 被删掉了: 首次渲染时清掉
{
  const store2 = { 'dae.dialerPicked': '["gone","d2"]' };
  const { mod } = loadPage(store2);
  eq('不存在的 dialer 被剔除', [...mod.picked], ['d2']);
  eq('剔除结果写回', JSON.parse(store2['dae.dialerPicked']), ['d2']);
}

// 6) 坏数据 / 超过上限: 忽略/截断, 不抛异常
{
  const store3 = { 'dae.dialerPicked': 'not json' };
  const a = loadPage(store3);
  eq('坏 JSON 不抛异常, 走默认', [...a.mod.picked], ['d1']);

  const store4 = { 'dae.dialerPicked': '["d1","d2","d3","d1","d1","d1"]' };
  const b = loadPage(store4);
  eq('超过上限截断且去重', b.mod.picked.size <= 8, true);
}

// 7) 上限 8: 依次选 10 个, 只能进 8 个
{
  const many = { outbound: 'us', dialers: [] };
  for (let i = 0; i < 10; i++) {
    many.dialers.push({ name: 'n' + i, subtag: '', current_priority: 1, cond_priority: '', add_latency_ms: 0,
      alive: true, networks: 't64', owner: 'us#' + i, priority_spec: '1', priority_set: true });
  }
  const storeMany = { 'dae.dialerPicked': '[]' };   // 从空开始, 不触发默认选择
  const { mod } = loadPage(storeMany, [many]);
  for (let i = 0; i < 10; i++) mod.togglePicked('n' + i);
  eq('最多 8 条', mod.picked.size, 8);
  eq('前 8 个被选中', [...mod.picked], ['n0', 'n1', 'n2', 'n3', 'n4', 'n5', 'n6', 'n7']);
}


// 同组 dialer (共享 owner) 选中 >=2 时合并成一条: 每点取最小值, 图例用共同前缀 + 数量
{
  const shared = {
    outbound: 'us',
    selected: {},
    dialers: [
      { name: 'x-us-a1', subtag: 'ddo', current_priority: 2, cond_priority: '', add_latency_ms: 0,
        alive: true, networks: 't64', owner: 'us#1', priority_spec: '2', priority_set: true },
      { name: 'x-us-a2', subtag: 'ddo', current_priority: 2, cond_priority: '', add_latency_ms: 0,
        alive: true, networks: 't64', owner: 'us#1', priority_spec: '2', priority_set: true },
      { name: 'y-us-b1', subtag: 'ddo', current_priority: 1, cond_priority: '', add_latency_ms: 0,
        alive: true, networks: 't64', owner: 'us#2', priority_spec: '1', priority_set: true },
    ],
  };
  const storeShared = { 'dae.dialerPicked': '["x-us-a1","x-us-a2"]' };
  const page = loadPage(storeShared, [shared]);
  // 两行 history: a1 = 50/60, a2 = 40/80 -> 最小 = 40/60
  page.mod.setHistory('#schema 2\n' +
    'dae_check_latency{outbound="us",subtag="ddo",dialer="x-us-a1",network="tcp4"}\n' +
    'dae_check_latency{outbound="us",subtag="ddo",dialer="x-us-a2",network="tcp4"}\n' +
    '#samples\n' +
    '1000 50 40\n1030 60 80\n');
  page.mod.renderTrend();
  const items = page.gid['trend-legend'].children.map(c => (c._q && c._q['.name'] ? c._q['.name'].textContent : ''));
  eq('同组合并成一条', items, ['x-us-a · 2']);
  // 每点取最小: 40, 60
  const pts = page.mod.mergedSeries();
  eq('每点取组内最小值', pts.map(p => p.v), [40, 60]);
  // 只选组内一个时不合并
  page.mod.picked.delete('x-us-a2');
  page.mod.renderTrend();
  eq('单个选中不合并', page.gid['trend-legend'].children.length, 1);
}



// 上限按"折线条数"算: 同组里加第 9 个 dialer 不受限, 但第 9 条线不行
{
  const units = { outbound: 'us', selected: {}, dialers: [] };
  // 3 个 unit, 每个 3 个 dialer (共享 owner) + 6 个独立 unit
  for (let g = 0; g < 3; g++) {
    for (let i = 0; i < 3; i++) {
      units.dialers.push({ name: 'g' + g + '_d' + i, subtag: 's' + g, current_priority: 1, cond_priority: '',
        add_latency_ms: 0, alive: true, networks: 't64', owner: 'o' + g, priority_spec: '1', priority_set: true });
    }
  }
  for (let i = 0; i < 6; i++) {
    units.dialers.push({ name: 'solo' + i, subtag: 'z', current_priority: 1, cond_priority: '',
      add_latency_ms: 0, alive: true, networks: 't64', owner: 'os' + i, priority_spec: '1', priority_set: true });
  }
  const storeLines = { 'dae.dialerPicked': '[]' };
  const page = loadPage(storeLines, [units]);
  // 9 个 dialer 只占 3 条线 -> 全部允许
  for (const g of [0, 1, 2]) for (let i = 0; i < 3; i++) page.mod.togglePicked('g' + g + '_d' + i);
  eq('9 个 dialer 只占 3 条线', [page.mod.picked.size, page.mod.pickedLineCount()], [9, 3]);
  // 再加 5 个独立 unit -> 8 条线, 允许
  for (let i = 0; i < 5; i++) page.mod.togglePicked('solo' + i);
  eq('凑满 8 条线', page.mod.pickedLineCount(), 8);
  // 第 9 条线: 拒绝
  page.mod.togglePicked('solo5');
  eq('第 9 条线被拒', page.mod.pickedLineCount(), 8);
  eq('被拒的 dialer 未加入', page.mod.picked.has('solo5'), false);
  // 但同组里还能再加 (不新增线)
  page.mod.togglePicked('g0_d0');   // 先取消
  page.mod.togglePicked('g0_d0');   // 再加回: 组已在, 允许
  eq('同组加回不受限', page.mod.pickedLineCount(), 8);
}


console.log(fail ? 'FAIL' : 'ok   全部通过');
process.exit(fail ? 1 : 0);
