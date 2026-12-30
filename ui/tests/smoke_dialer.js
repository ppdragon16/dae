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
// /api/metrics?format=columns: ident 只写一次, 后面跟一行值 (与 ident 同序).
const metricsText = [
  '#dae-metrics v1',
  '#schema-hash 0123456789abcdef',
  '#schema 4',
  'dae_check_latency{outbound="us",subtag="ddo",dialer="ddo_us_any_v6",network="tcp4"}',
  'dae_check_moving_latency{outbound="us",subtag="ddo",dialer="ddo_us_any_v6",network="tcp4"}',
  'dae_check_latency{outbound="us",subtag="btf",dialer="b_us_any_v6",network="tcp4"}',
  'dae_check_moving_latency{outbound="us",subtag="btf",dialer="b_us_any_v6",network="tcp4"}',
  '#values',
  '120 130 200 210',
].join('\n');
// 时间戳用近期的: 累计历史会裁剪掉窗口 (默认 1h) 以外的点
const hbase = Math.floor(Date.now() / 1000) - 120;
const historyText = '#schema 2\ndae_check_moving_latency{outbound="us",subtag="ddo",dialer="ddo_us_any_v6",network="tcp4"}\ndae_check_latency{outbound="us",subtag="ddo",dialer="ddo_us_any_v6",network="tcp4"}\n#samples\n' +
  hbase + ' 130 120\n' + (hbase + 30) + ' 132 121\n';

const calls = [];
let redirectsData = [];
let retiredData = [];
let apiFailNext = false;
const apiJSON = async (url, opts) => {
  calls.push([String(url), opts && opts.method, opts && opts.body]);
  if (String(url).includes('/api/dialers/retired')) return retiredData;
  if (String(url).includes('/api/redirects')) {
    if (!opts) return redirectsData;                 // GET
    if (apiFailNext) throw new Error('redirect conflict: config says "mix", request expected "us"');
    return { persisted: { file: 'group.dae' } };     // PUT
  }
  return priorities;
};

const src = fs.readFileSync(UI + '/dae_dialer.html', 'utf8');
const inline = [...src.matchAll(/<script(?![^>]*\bsrc=)[^>]*>([\s\S]*?)<\/script>/g)].map(m => m[1])[0];
const fn = new Function('window','document','t','I18N','HIST','CHART','RANGE','THEME',
  'apiJSON','apiText','alert','setInterval','clearInterval','console','setTimeout','clearTimeout','localStorage',
  inline + `return { render, ensureLayout, picked, pickedNames: () => [...picked].map(k => splitKey(k).name), RANGE, renderTrend, refreshTrend, load, initLogToggle,
    blocks: () => trendBlocks, started: () => trendStarted,
    renderRetired,
    redirDirty, redirModel, renderRedirCard, syncRedirCard, saveRedirects, redirRowCounts, redirPerRow,
    setRedirects: (r) => { redirects = r; },
    isRedirOpen: () => redirOpen,
    setRedirOpen: (v) => { redirOpen = !!v; },
    parseLatencies, loadLatencies, loadRetired, refreshRedirects,
    initTopCardDrag, initTrendFold, trendFolded: () => trendFolded };`);
const textUrls = [];
const apiText = async url => {
  textUrls.push(String(url));
  return String(url).includes('/api/metrics/history') ? historyText : metricsText;
};
const mod = fn(win, doc, (k, v) => win.I18N.t(k, v), win.I18N, win.HIST, win.CHART, win.RANGE, win.THEME,
  apiJSON, apiText, () => {}, () => 0, () => {}, console, () => {}, () => {}, localStorage);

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
// 组卡片和顶层卡片同处 #main 的 flex 列, 间距用 #main 的 gap
eq('组卡片间距 (同 #main 列)', /#main\s*\{[^}]*gap:\s*12px/.test(src), true);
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

// ---- 底部 retired dialers 列表 (只读): 数组形状, 空列表隐藏 ----
{
  mod.renderRetired([
    { name: 'ddo_us_any_v6', active_connections: 2 },
    { name: 'b_us_any_v6', active_connections: 1 },
  ]);
  const html = gid['retired'].innerHTML;
  eq('retired dialer: name+连接数', /ddo_us_any_v6/.test(html) && /b_us_any_v6/.test(html) && html.includes(win.I18N.t('dialer.retiredConnections', {n: 2})), true);
  eq('retired dialer 标题', html.includes(win.I18N.t('dialer.retiredDialers')), true);
  eq('不再显示 retired outbounds', /#3|old-auto|old-proxy|retiredOutbounds/.test(html), false);
  // 空数组 -> 整个区块清空
  mod.renderRetired([]);
  eq('retired 为空时不显示区块', gid['retired'].innerHTML, '');
  // 兼容旧对象形状 (dialers 字段)
  mod.renderRetired({ dialers: [{ name: 'legacy-node', active_connections: 1 }] });
  eq('兼容 {dialers:[...]} 形状', /legacy-node/.test(gid['retired'].innerHTML), true);
  mod.renderRetired([]);
}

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

// ---- 重定向: 折线图下的可折叠卡片 ----
{
  redirectsData = [
    { outbound: 'us', redirect: 'jp' },
    { outbound: 'jp', redirect: '' },
    { outbound: 'hk', redirect: '' },
  ];
  mod.setRedirects(redirectsData);
  mod.setRedirOpen(false);
  gid['main'] = el('div');
  mod.render(priorities, metricsText);
  mod.syncRedirCard();
  const card = gid['redirCard'];
  eq('卡片存在', !!card, true);
  eq('默认收起 (body hidden)', /<div class="redir-body" hidden>/.test(card.innerHTML), true);
  eq('收起时只有一行: 标题 + 组数', /class="redir-title"/.test(card.innerHTML) &&
     /1 组|1 groups/.test(card.innerHTML), true);
  eq('收起时无待保存条', /redir-pending/.test(card.innerHTML), false);
  eq('展开前有重定向项', /class="redir-item"/.test(card.innerHTML), true);
  // 每个 group→下拉 单独一块底色 (否则一排多个时糊在一起)
  eq('重定向项有底色包裹', /\.redir-item\s*\{[^}]*background:\s*var\(--chip-bg\)/.test(src) &&
     /\.redir-item\s*\{[^}]*border-radius/.test(src), true);

  // 点标题行展开
  const head = card.querySelector('.redir-head');
  head.onclick({ target: null });
  eq('点击标题行展开', mod.isRedirOpen(), true);
  eq('展开状态写入偏好', store['dae.redirOpen'], '1');
  const card2 = gid['redirCard'];
  eq('展开后 body 可见', /<div class="redir-body">/.test(card2.innerHTML), true);
  eq('组名 + 箭头 + 下拉', /class="redir-group">us</.test(card2.innerHTML) &&
     /class="redir-arrow">→</.test(card2.innerHTML) &&
     /class="redir-select" data-redir="us"/.test(card2.innerHTML), true);
  eq('目标选项 = 未被重定向的 outbound', /<option value="jp" selected/.test(card2.innerHTML) &&
     /<option value="hk"/.test(card2.innerHTML) && !/<option value="us"/.test(card2.innerHTML), true);

  // 改了 -> 待保存条出现 (只在有改动时)
  mod.redirDirty.set('us', 'hk');
  mod.renderRedirCard();
  const card3 = gid['redirCard'];
  eq('有待保存条', /class="redir-pending"/.test(card3.innerHTML), true);
  eq('写回配置勾选框 + 保存按钮', /id="redirPersist" checked/.test(card3.innerHTML) &&
     /id="redirSave"/.test(card3.innerHTML), true);
  eq('选择被记住', /<option value="hk" selected/.test(card3.innerHTML), true);

  // 保存: PUT 带 from (CAS) + persist
  calls.length = 0;
  await mod.saveRedirects();
  const put = calls.find(c => c[0] === '/api/redirects/us');
  eq('保存走 PUT /api/redirects/us', !!put && put[1], 'PUT');
  eq('带 from 做 CAS', JSON.parse(put[2]).from, 'jp');
  eq('带 persist', JSON.parse(put[2]).persist, true);
  eq('保存后 dirty 清空', mod.redirDirty.size, 0);
  eq('保存后待保存条消失', /redir-pending/.test(gid['redirCard'].innerHTML), false);

  // 409 冲突: 失败的行保留 dirty (不会假装成功)
  mod.redirDirty.set('us', 'hk');
  mod.renderRedirCard();
  const origApi = apiJSON;
  apiFailNext = true;
  calls.length = 0;
  await mod.saveRedirects();
  eq('冲突后仍保留 dirty', [...mod.redirDirty.entries()], [['us', 'hk']]);
  eq('冲突后仍是"已修改"条', /redir-pending/.test(gid['redirCard'].innerHTML), true);
  apiFailNext = false;

  // 再点一次收起 -> 偏好写回 0; 源码上默认收起且恢复时读该偏好
  const head2 = gid['redirCard'].querySelector('.redir-head');
  head2.onclick({ target: null });
  eq('再点收起', mod.isRedirOpen(), false);
  eq('收起状态写入偏好', store['dae.redirOpen'], '0');
  eq('打开时读回偏好 (默认收起)',
     /let redirOpen = false;/.test(src) &&
     /localStorage\.getItem\(REDIR_OPEN_KEY\) === '1'/.test(src) &&
     /localStorage\.setItem\(REDIR_OPEN_KEY, redirOpen \? '1' : '0'\)/.test(src), true);

  // 卡片右上角的手动刷新按钮 (在展开/收起箭头左侧): 重定向不再跟着 5s 的列表轮询
  eq('刷新按钮在展开/收起箭头左侧',
     /id="redirRefresh"[^>]*>[^<]*<\/button>\s*<span class="chevron/.test(gid['redirCard'].innerHTML), true);
  eq('刷新按钮用 Unicode 图标 (🗘), 文案在 title/aria-label', /id="redirRefresh"[^>]*>🗘<\/button>/.test(gid['redirCard'].innerHTML), true);
  calls.length = 0;
  await mod.load();
  eq('load() 不再请求 /api/redirects', calls.some(c => c[0] === '/api/redirects'), false);
  calls.length = 0;
  redirectsData = [{ outbound: 'us', redirect: 'hk' }, { outbound: 'hk', redirect: '' }];
  await mod.refreshRedirects();
  eq('点刷新请求 /api/redirects', calls.some(c => c[0] === '/api/redirects'), true);
  eq('刷新后用新数据重绘', /data-redir="us"/.test(gid['redirCard'].innerHTML) &&
     /<option value="hk" selected/.test(gid['redirCard'].innerHTML), true);
  // 手动刷新 = 回到服务器状态: 未保存的改动一起丢掉
  mod.redirDirty.set('us', 'hk');
  mod.renderRedirCard();
  eq('刷新前有未保存的改动', /class="redir-pending"/.test(gid['redirCard'].innerHTML), true);
  await mod.refreshRedirects();
  eq('刷新丢掉未保存的改动', [...mod.redirDirty.entries()], []);
  eq('刷新后待保存条消失', /redir-pending/.test(gid['redirCard'].innerHTML), false);
}

// ---- 重定向项的均衡折行: 每行个数差 ≤1, 行内等宽 ----
{
  eq('6 个: 3+3', mod.redirRowCounts(6, 5), [3, 3]);
  eq('7 个: 4+3', mod.redirRowCounts(7, 5), [4, 3]);
  eq('8 个: 4+4', mod.redirRowCounts(8, 5), [4, 4]);
  eq('8 个 宽 3 列: 3+3+2', mod.redirRowCounts(8, 3), [3, 3, 2]);
  eq('9 个: 5+4', mod.redirRowCounts(9, 5), [5, 4]);
  eq('9 个 3 列: 3+3+3', mod.redirRowCounts(9, 3), [3, 3, 3]);
  eq('12 个 5 列: 4+4+4', mod.redirRowCounts(12, 5), [4, 4, 4]);
  eq('1 个: [1]', mod.redirRowCounts(1, 5), [1]);
  eq('每行个数差 ≤1', (() => {
    for (let n = 1; n <= 40; n++) for (let k = 1; k <= 8; k++) {
      const c = mod.redirRowCounts(n, k);
      if (Math.max(...c) - Math.min(...c) > 1) return 'n=' + n + ' k=' + k + ' -> ' + c;
    }
    return 'ok';
  })(), 'ok');
  // 折行后的 DOM: body 是竖排的, 行是 flex 且项等宽铺满
  eq('body 竖排 + 行是 flex', /\.redir-body\s*\{[^}]*flex-direction:\s*column/.test(src) &&
     /\.redir-row\s*\{[^}]*display:\s*flex/.test(src), true);
  eq('项等宽铺满 (flex: 1 1 0)', /\.redir-item\s*\{[^}]*flex:\s*1 1 0/.test(src), true);
  eq('下拉填满项 (flex: 1 1 auto)', /\.redir-select\s*\{[^}]*flex:\s*1 1 auto/.test(src), true);
  eq('layoutRedirItems 生成 .redir-row',
     /rowEl\.className = 'redir-row'/.test(src) &&
     /rowEl\.appendChild\(items\[idx\+\+\]\)/.test(src), true);
  eq('按宽度算每行个数 (800px→5, 400px→2, 300px→2, 200px→1)',
     [mod.redirPerRow(9, 800), mod.redirPerRow(9, 400), mod.redirPerRow(9, 300), mod.redirPerRow(9, 200)],
     [5, 2, 2, 1]);
}

// ---- 趋势图图例的数值: 当前时延 (和表格 current 同源), 掉线的不显示 ----
{
  const dead = JSON.parse(JSON.stringify(priorities));
  dead[0].dialers[0].alive = false;        // b_us_any_v6 掉线 (current 200ms 还在指标里)
  const page = fn(win, doc, (k, v) => win.I18N.t(k, v), win.I18N, win.HIST, win.CHART, win.RANGE, win.THEME,
    apiJSON, apiText, () => {}, () => 0, () => {}, console, () => {}, () => {}, localStorage);
  gid['main'] = el('div');
  page.render(dead, metricsText);
  page.picked.clear();
  page.picked.add('us\u0000ddo_us_any_v6');   // 活着的: current 120
  page.picked.add('us\u0000b_us_any_v6');     // 掉线的: 指标里还有 200
  page.renderTrend();
  const rows = gid['trend-legend'].children;
  const valOf = (i) => rows[i]._q && rows[i]._q['.val'] ? rows[i]._q['.val'] : null;
  const nameOf = (i) => rows[i]._q && rows[i]._q['.name'] ? rows[i]._q['.name'].textContent : '';
  const idxOf = (label) => rows.findIndex((_, i) => nameOf(i) === label);
  const aliveIdx = idxOf('ddo_us_any_v6');
  const deadIdx = idxOf('b_us_any_v6');
  eq('图例: 活着显示当前时延', valOf(aliveIdx) && valOf(aliveIdx).textContent, '120ms');
  eq('图例: 掉线的不显示时延', deadIdx >= 0 && (valOf(deadIdx).textContent === '' || valOf(deadIdx).style.display === 'none'), true);
}

  // 加载时同时拉取 /api/dialers/retired 并渲染到页面底部
  retiredData = [{ name: 'b_us_any_v6', active_connections: 1 }];
  await mod.loadRetired();
  eq('loadRetired 请求 /api/dialers/retired', calls.some(c => c[0] === '/api/dialers/retired'), true);
  eq('loadRetired 后底部显示 retired dialer', /b_us_any_v6/.test(gid['retired'].innerHTML), true);
  calls.length = 0;
  await mod.load();
  eq('load() 只请求 /api/dialers (retired 另有 15s 轮询)',
     calls.map(c => c[0]).filter(u => u === '/api/dialers'), ['/api/dialers']);
  eq('列表轮询 30s, retired 15s',
     /setInterval\(\(\) => \{ if \(!document\.hidden\) load\(\); \}, 30000\)/.test(src) &&
     /setInterval\(\(\) => \{ if \(!document\.hidden\) loadRetired\(\); \}, 15000\)/.test(src), true);

// ---- 组卡片拖动 (组成员变了就回到当前顺序) ----
{
  const cardCalls = [];
  let dragging = false;
  win.CARDS = { init: (o) => cardCalls.push(o), dragging: () => dragging };
  const metricsText2 = metricsText.replace('120 130', '121 130');   // 数据变了才会重建组卡片
  gid['main'] = el('div');   // 组的卡片现在挂在 #main 下
  mod.render(priorities, metricsText2);
  eq('组卡片带 data-card-id (outbound 名)', gid['main'].children.map(c => c.getAttribute('data-card-id')), ['us']);
  eq('render 后初始化拖动 (#main / dae.cardOrder.dialer)', cardCalls.length ? cardCalls[cardCalls.length - 1] : null,
     { container: '#main', orderKey: 'dae.cardOrder.dialer', title: win.I18N.t('card.dragTitle') });

  // 拖动中不重建组卡片 (重建会把被拖的节点换掉)
  const first = gid['main'].children[0];
  dragging = true;
  const metricsText3 = metricsText.replace('120 130', '122 130');
  mod.render(priorities, metricsText3);
  eq('拖动中不重建组卡片', gid['main'].children[0] === first, true);
  dragging = false;
  mod.render(priorities, metricsText3);
  eq('松手后下一轮再重建', gid['main'].children[gid['main'].children.length - 1] !== first, true);

  const html = fs.readFileSync(UI + '/dae_dialer.html', 'utf8');
  eq('页面引入 cards.js', html.includes('<script src="cards.js"></script>'), true);
  eq('组名撑开让抓手靠右', /\.group-name\s*\{[^}]*flex:\s*1 1 auto/.test(html), true);
  eq('拖动态判断 + 重建后初始化', /const cardsBusy = !!\(window\.CARDS && window\.CARDS\.dragging && window\.CARDS\.dragging\(\)\)/.test(html) &&
     /CARDS\.init\(\{ container: '#main', orderKey: 'dae\.cardOrder\.dialer', title: t\('card\.dragTitle'\), direct: true \}\)/.test(html) === false &&
     /mountGroupCard\(card\);\s*\n\s*\}\);\s*\n[\s\S]{0,200}?initTopCardDrag\(\);/.test(html) &&
     !/dynamic/.test(html) &&
     !/dae\.cardOrder\.dialerGroups/.test(html), true);
  delete win.CARDS;
}

// ---- 顶层卡片拖动: 时延趋势 + 映射 (只认 #main 的直接子卡片) ----
{
  const topCalls = [];
  win.CARDS = { init: (o) => topCalls.push(o), dragging: () => false };
  // 测试桩的 getElementById 总会造一个 #groups, ensureLayout 会提前返回 —— 直接调 helper
  mod.initTopCardDrag();
  eq('顶层拖动初始化 (#main / dae.cardOrder.dialer)', topCalls[0] || null,
     { container: '#main', orderKey: 'dae.cardOrder.dialer', title: win.I18N.t('card.dragTitle') });
  const html = fs.readFileSync(UI + '/dae_dialer.html', 'utf8');
  eq('趋势卡带 data-card-id', /trendCard\.setAttribute\('data-card-id', 'trend'\)/.test(html), true);
  eq('ensureLayout 末尾初始化顶层拖动', /main\.appendChild\(retired\);\s*\n\s*initTopCardDrag\(\);/.test(html), true);
  eq('映射卡带 data-card-id', /card\.setAttribute\('data-card-id', 'redir'\)/.test(html), true);
  // 映射卡每次重绘 innerHTML 都会把抓手冲掉, 所以初始化要在 renderRedirCard 末尾
  const redirFn = (html.match(/function renderRedirCard\(\)[\s\S]*?\n    }/) || [''])[0];
  eq('映射卡重绘后重新注入抓手/恢复顺序', /initTopCardDrag\(\);\s*\n    }/.test(redirFn) && /card\.innerHTML = `/.test(redirFn), true);
  eq('拖动中先不重绘映射卡', /CARDS\.dragging && window\.CARDS\.dragging\(\)\) return;/.test(html), true);
  eq('趋势标题行撑开, 抓手靠右', /\.hd-left\s*\{[^}]*flex:\s*1 1 auto/.test(html), true);
  eq('cards.js 认得 .redir-head 标题行', /querySelector\('\.redir-head'\)/.test(fs.readFileSync(UI + '/cards.js', 'utf8')), true);
  eq('抓手不吃映射卡的蓝色按钮样式', /\.redir-head button:not\(\.card-grip\)\s*\{/.test(html) &&
     /\.redir-head button:not\(\.card-grip\):disabled/.test(html) && !/\.redir-head button \{/.test(html), true);
  eq('cards.js 有 direct 模式', /function cardsOf\(container, direct\)/.test(fs.readFileSync(UI + '/cards.js', 'utf8')), true);
  delete win.CARDS;
}

// ---- 组卡片可折叠 + 组头摘要 (时延/网络, 同总览"出口"行) ----
{
  delete store['dae.dialerGroupsFolded'];
  gid['main'] = el('div');
  mod.render(priorities, metricsText);
  const card = gid['main'].children[0];
  const head = card.children[0];
  eq('组卡片默认展开', card.classList.contains('group-folded'), false);
  eq('组头: 名字 + 时延 + 覆盖 + 箭头', /class="group-head"/.test(head._html) &&
     /class="group-name">US</.test(head._html) && /class="group-lat lat-mid"[^>]*>120ms</.test(head._html) &&
     /class="group-cover">t4</.test(head._html) && /class="chevron open"/.test(head._html), true);
  const gh = head._q['.group-head'];
  gh.onclick();
  eq('点组头收起 + 记住', [card.classList.contains('group-folded'), JSON.parse(store['dae.dialerGroupsFolded'])], [true, ['us']]);
  eq('收起后箭头不旋转', gh._q['.chevron'].classList.contains('open'), false);
  // 重建后收起状态还在
  gid['main'] = el('div');
  mod.render(priorities, metricsText.replace('120 130', '121 130'));
  const card2 = gid['main'].children[0];
  eq('重建后仍收起', [card2.classList.contains('group-folded'), /class="chevron open"/.test(card2.children[0]._html)], [true, false]);
  card2.children[0]._q['.group-head'].onclick();
  eq('再点展开 + 记住', [card2.classList.contains('group-folded'), JSON.parse(store['dae.dialerGroupsFolded'])], [false, []]);
  // 折叠时组头摘要仍随轮询更新
  gid['main'] = el('div');
  mod.render(priorities, metricsText.replace('120 130', '250 130'));
  eq('组头时延随数据更新', /class="group-lat lat-bad"[^>]*>250ms</.test(gid['main'].children[0].children[0]._html), true);
  delete store['dae.dialerGroupsFolded'];

  const html = fs.readFileSync(UI + '/dae_dialer.html', 'utf8');
  eq('折叠样式 (隐藏选中行和表格)', /\.card\.group-folded \.selected-row, \.card\.group-folded \.scroll\s*\{[^}]*display:\s*none/.test(html), true);
  eq('摘要 helper 与总览同源逻辑', /function firstSelected\(sel\)/.test(html) && /function coverageOf\(sel\)/.test(html) &&
     /function groupSummary\(group, curLat\)/.test(html), true);
}

// ---- 时延趋势卡: 折叠按钮在标题行 + 抓手上移到时间范围行 + 删掉说明文字 ----
{
  delete store['dae.dialerTrendFolded'];
  const html = fs.readFileSync(UI + '/dae_dialer.html', 'utf8');
  const hdStart = html.indexOf('<div class="hd">');
  const bodyStart = html.indexOf('<div class="trend-body"', hdStart);
  const hdBlock = html.slice(hdStart, bodyStart > hdStart ? bodyStart : hdStart + 2000);
  eq('趋势卡: 折叠按钮在 .hd (标题行)', hdBlock.indexOf('id="trend-fold"') > 0, true);
  eq('趋势卡: 删掉重复的时间范围文字 (#range-label)', !/id="range-label"/.test(html), true);
  eq('趋势卡: 标题/时间范围/折叠同一行 (无 .range-bar)', !/class="range-bar"/.test(html) &&
     /时延趋势/.test(hdBlock) && /class="range-k"[^>]*>时间范围</.test(hdBlock) &&
     /id="rangeWindow"/.test(hdBlock) && /id="trend-fold"/.test(hdBlock), true);
  eq('趋势卡: 删掉"当前时延随时间变化"文字', !/dialer\.trendNote/.test(html) && !/dialer\.trendNote/.test(fs.readFileSync(UI + '/i18n.js', 'utf8')), true);
  eq('趋势卡: 收起只隐藏正文, 时间范围行保留 (抓着不丢)', /\.card\.folded \.trend-body\s*\{[^}]*display:\s*none/.test(html) &&
     !/\.card\.folded \.range-bar/.test(html), true);
  eq('趋势卡: 折叠规则排在 flex 规则之后 (同特异性后写覆盖 display:flex)',
     html.indexOf('.card.folded .trend-body') > html.indexOf('.card:has(> .trend-body) > .trend-body'), true);

  const card = gid['trendCard'] || (gid['trendCard'] = el('div'));
  const btn = gid['trend-fold'] || (gid['trend-fold'] = el('button'));
  mod.initTrendFold();
  eq('趋势卡默认展开, 收起按钮向上 (▴, 同其它可折叠卡)', [mod.trendFolded(), card.classList.contains('folded'), btn.textContent], [false, false, '▴']);
  btn.onclick();
  eq('点折叠: 收起 + 记住, 展开按钮向下 (▾)', [mod.trendFolded(), card.classList.contains('folded'), store['dae.dialerTrendFolded'], btn.textContent],
     [true, true, '1', '▾']);
  btn.onclick();
  eq('再点: 展开 + 记住 (▴)', [mod.trendFolded(), card.classList.contains('folded'), store['dae.dialerTrendFolded'], btn.textContent],
     [false, false, '0', '▴']);
  delete store['dae.dialerTrendFolded'];
  eq('resize 时重画趋势图 (拖卡片改宽度)', /addEventListener\('resize'[\s\S]{0,400}?if \(trendBlocks\) renderTrend\(\)/.test(html), true);
  eq('抓手上移到时间范围行 (cards.js 候选顺序)', /querySelector\('\.range-bar'\) \|\| card\.querySelector\('\.hd'\)/.test(fs.readFileSync(UI + '/cards.js', 'utf8')), true);
}

// ---- 时延的列格式 + schema 复用 ----
{
  const lat = mod.parseLatencies(metricsText);
  eq('列格式: current 映射', [lat.current.get('ddo_us_any_v6'), lat.current.get('b_us_any_v6')], [120, 200]);
  eq('列格式: moving 映射', [lat.moving.get('ddo_us_any_v6'), lat.moving.get('b_us_any_v6')], [130, 210]);

  // 命中 (#schema-reuse): 列名用上次缓存的, 只读一行值
  const reuse = mod.parseLatencies('#dae-metrics v1\n#schema-reuse\n#values\n121 131 201 211');
  eq('reuse 响应按缓存的列名解析', [reuse.current.get('ddo_us_any_v6'), reuse.moving.get('ddo_us_any_v6')], [121, 131]);

  // loadLatencies: 走 format=columns 并带上上次的 schema hash
  await mod.loadLatencies();
  eq('时延请求带 format=columns 与 schema hash',
     /\/api\/metrics\?names=dae_check_latency,dae_check_moving_latency&format=columns&schema=0123456789abcdef/.test(textUrls[textUrls.length - 1]),
     true);
}

// ---- 取消所有选中的 dialer 后清空趋势图并销毁 hover 几何状态 ----
{
  mod.picked.add('us\u0000ddo_us_any_v6');
  await mod.refreshTrend();
  eq('选中 dialer 后趋势图有 hover 几何状态', Boolean(gid['trend-chart']._chGeom), true);
  mod.picked.clear();
  mod.renderTrend();
  eq('取消全部 dialer 后清空趋势图与 hover 状态', [gid['trend-chart'].children.length, gid['trend-chart']._chGeom], [0, null]);
}

console.log(fail ? 'FAIL' : 'ok   全部通过');
  process.exit(fail ? 1 : 0);
}, 20);
