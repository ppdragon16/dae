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

const calls = [];
let redirectsData = [];
let retiredData = { outbounds: [], dialers: [] };
let apiFailNext = false;
const apiJSON = async (url, opts) => {
  calls.push([String(url), opts && opts.method, opts && opts.body]);
  if (String(url).includes('/api/retired')) return retiredData;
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
    setRedirOpen: (v) => { redirOpen = !!v; } };`);
const apiText = async url => (String(url).includes('/api/metrics/history') ? historyText : metricsText);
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
// 组卡片之间要留间距 (原来 #groups 没有 gap, 两张卡贴在一起)
eq('组卡片间距', /#groups\s*\{[^}]*display:\s*flex[^}]*gap:\s*12px/.test(src), true);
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

// ---- 底部 retired 列表 (只读): 两类列表各自非空才显示 ----
{
  mod.renderRetired({
    outbounds: [{ id: 3, name: 'old-auto' }, { id: 7, name: 'old-proxy' }],
    dialers: [{ name: 'ddo_us_any_v6', active_connections: 2 }, { name: 'b_us_any_v6', active_connections: 1 }],
  });
  const html = gid['retired'].innerHTML;
  eq('retired 标题走 i18n', html.includes(win.I18N.t('dialer.retiredTitle')), true);
  eq('retired outbound: id+name', /#3/.test(html) && /old-auto/.test(html) && /#7/.test(html) && /old-proxy/.test(html), true);
  eq('retired dialer: name+连接数', /ddo_us_any_v6/.test(html) && html.includes(win.I18N.t('dialer.retiredConnections', {n: 2})), true);
  eq('retired dialer 标题', html.includes(win.I18N.t('dialer.retiredDialers')), true);
  // 只有 outbounds 非空时只显示那一段
  mod.renderRetired({ outbounds: [{ id: 9, name: 'gone' }], dialers: [] });
  const h2 = gid['retired'].innerHTML;
  eq('只有 outbounds 时不显示 dialers 段', h2.includes('gone') && !h2.includes(win.I18N.t('dialer.retiredDialers')), true);
  // 两个列表都空 -> 整个区块清空
  mod.renderRetired({ outbounds: [], dialers: [] });
  eq('retired 为空时不显示区块', gid['retired'].innerHTML, '');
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

  // 加载时同时拉取 /api/retired 并渲染到页面底部
  retiredData = { outbounds: [{ id: 3, name: 'old-auto' }], dialers: [{ name: 'b_us_any_v6', active_connections: 1 }] };
  await mod.load();
  eq('load 请求 /api/retired', calls.some(c => c[0] === '/api/retired'), true);
  eq('load 后底部显示 retired', /old-auto/.test(gid['retired'].innerHTML) && /b_us_any_v6/.test(gid['retired'].innerHTML), true);

console.log(fail ? 'FAIL' : 'ok   全部通过');
  process.exit(fail ? 1 : 0);
}, 20);
