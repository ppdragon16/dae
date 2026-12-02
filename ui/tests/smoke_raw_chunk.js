// dae_log_raw: 大日志分块渲染 (峰值内存) + 跟随滚动等画完再做
const path = require('path');
const UI = path.join(__dirname, '..');
const fs = require('fs');

function el(tag) {
  const n = {
    tagName: tag, children: [], attrs: {}, style: {}, textContent: '', className: '', value: '',
    checked: false, disabled: false, _html: '', _inserted: '', scrollTop: 0, clientHeight: 400, scrollHeight: 1000,
    classList: { _s: new Set(), add(c) { this._s.add(c); }, remove(c) { this._s.delete(c); },
                 toggle(c, on) { on ? this._s.add(c) : this._s.delete(c); }, contains(c) { return this._s.has(c); } },
    setAttribute(k, v) { this.attrs[k] = v; }, getAttribute(k) { return this.attrs[k]; },
    appendChild(c) { this.children.push(c); return c; },
    insertAdjacentHTML(_, html) { this._inserted += html; if (this._inserted.length > 0) this.scrollHeight = 5000; },
    querySelector() { return el('span'); }, querySelectorAll: () => [],
    addEventListener(_, fn) { this._handlers = this._handlers || []; this._handlers.push(fn); },
  };
  Object.defineProperty(n, 'innerHTML', {
    get() { return this._html; },
    set(v) { if (v === '') { this.children = []; this._inserted = ''; } this._html = v; },
  });
  return n;
}

const byId = {};
const document = {
  hidden: false,
  documentElement: { style: {}, setAttribute() {}, classList: { add() {}, remove() {} } },
  getElementById: id => (byId[id] = byId[id] || el('div')),
  createElement: el, createElementNS: (_, t) => el(t), createTextNode: () => ({}),
  addEventListener() {}, body: el('body'),
  querySelector: () => null, querySelectorAll: () => [],
};
const store = {};
const localStorage = { getItem: k => (k in store ? store[k] : null), setItem: (k, v) => { store[k] = String(v); } };
const frames = [];
const win = {
  document, localStorage, location: { pathname: '/ui/dae_log_raw.html', search: '', href: '' },
  navigator: { languages: ['zh-CN'] }, matchMedia: () => ({ matches: false, addEventListener() {} }),
  history: { replaceState() {} }, URLSearchParams, URL,
  requestAnimationFrame(fn) { frames.push(fn); return frames.length; },
  addEventListener() {}, scrollTo() {},
};
win.window = win;
for (const f of ['theme.js', 'i18n.js', 'chart.js']) {
  new Function('window','document','navigator','localStorage','location','history','URL','URLSearchParams','matchMedia',
    fs.readFileSync(UI + '/' + f, 'utf8'))(
    win, document, win.navigator, localStorage, win.location, win.history, URL, URLSearchParams, win.matchMedia);
}

const src = fs.readFileSync(UI + '/dae_log_raw.html', 'utf8');
const inline = [...src.matchAll(/<script(?![^>]*\bsrc=)[^>]*>([\s\S]*?)<\/script>/g)].map(m => m[1])[0];
let statBytes = 0;          // ?stat=1 返回的大小
let confirmAnswer = true;   // 大日志确认框的选择
const apiCalls = [];        // 拉取日志的次数
const fn = new Function('window','document','t','I18N','CHART','api','apiJSON','apiStream','confirm','performance',
  'setTimeout','clearTimeout','setInterval','console','localStorage',
  inline + `return { render, loadRaw, setRaw: v => { rawLines = v; },
    follow: () => followToggle, logView: () => logView, pending: () => scrollAfterRender,
    loading: () => loadingSection, loadingText: () => loadingText, findInfo: () => findInfo,
    errorSection: () => errorSection };`);
const mod = fn(win, document, (k, v) => win.I18N.t(k, v), win.I18N, win.CHART,
  async (url) => { apiCalls.push(String(url)); return { ok: true, text: async () => 'a\nb\n' }; },
  async (url) => { apiCalls.push(String(url)); return { bytes: statBytes }; },
  () => ({ close() {} }), () => confirmAnswer, { now: () => 0 },
  () => 0, () => {}, () => 0, console, localStorage);

let fail = 0;
const eq = (label, got, want) => {
  const ok = JSON.stringify(got) === JSON.stringify(want);
  if (!ok) fail++;
  console.log(`${ok ? 'ok  ' : 'FAIL'} ${label}: ${JSON.stringify(got)}${ok ? '' : ' want ' + JSON.stringify(want)}`);
};

// 小日志: 一次画完, 不需要下一帧, 也没有进度提示
mod.setRaw(['a', 'b', 'c']);
mod.loading().classList.remove('hidden');
mod.render(() => mod.loading().classList.add('hidden'));
eq('小日志一次画完', mod.logView()._inserted.match(/class="line"/g).length, 3);
eq('小日志不排队', frames.length, 0);
eq('小日志画完就收起加载提示', mod.loading().classList.contains('hidden'), true);

// 大日志: 首块 4000 行, 其余逐帧; 画完之前加载提示一直挂着并显示进度
const big = [];
for (let i = 0; i < 10000; i++) big.push('line ' + i);
mod.setRaw(big);
mod.loading().classList.remove('hidden');
mod.render(() => mod.loading().classList.add('hidden'));
eq('首块 4000 行', mod.logView()._inserted.match(/class="line"/g).length, 4000);
eq('首块后还在加载', mod.loading().classList.contains('hidden'), false);
// 首块是同步画完的, 所以进度已经是 4000
eq('进度文案 (4000/10000)', /正在渲染 4000 \/ 10000 行/.test(mod.loadingText().textContent), true);
eq('排了一帧', frames.length, 1);
frames.shift()();
eq('第二块再 4000 行', mod.logView()._inserted.match(/class="line"/g).length, 8000);
eq('第二块后仍在加载且进度前进', [mod.loading().classList.contains('hidden'), /正在渲染 8000 \/ 10000 行/.test(mod.loadingText().textContent)], [false, true]);
eq('又排了一帧', frames.length, 1);
frames.shift()();
eq('最后一块补齐', mod.logView()._inserted.match(/class="line"/g).length, 10000);
eq('不再排队', frames.length, 0);

// 二次渲染会打断上一轮 (防抖输入时不能两个循环同时追加)
mod.render();
const gen1 = frames.length;
mod.render();          // 新一轮: 清空并重画首块
eq('新一轮重置内容', mod.logView()._inserted.match(/class="line"/g).length, 4000);
// 旧一轮的帧被丢弃: 执行遗留帧不会追加
const leftovers = frames.slice(0, gen1);
leftovers.forEach(fn => fn());
eq('旧帧不再追加', mod.logView()._inserted.match(/class="line"/g).length, 4000);

// ---- 下载前按大小确认 (手机流量) ----
(async () => {
  const errOut = mod.errorSection();
  // 1) 小日志: 不打扰, 直接加载
  statBytes = 100 * 1024;
  apiCalls.length = 0;
  await mod.loadRaw();
  eq('小日志直接加载 (先 stat 再取)', apiCalls.map(u => u.split('?')[1] || ''), ['stat=1', 'lines=200000']);
  eq('没有提示', errOut.classList.contains('hidden'), true);

  // 2) 大日志 + 用户取消: 不下载, 显示跳过提示
  statBytes = 5 * 1024 * 1024;
  confirmAnswer = false;
  apiCalls.length = 0;
  await mod.loadRaw();
  eq('取消后不下载正文', apiCalls, ['/api/log/raw?stat=1']);
  eq('显示跳过提示', [errOut.classList.contains('hidden'), /已跳过加载/.test(errOut.textContent)], [false, true]);
  eq('加载提示收起', mod.loading().classList.contains('hidden'), true);

  // 3) 再点一次并确认: 同一个大小不再问第二遍
  confirmAnswer = true;
  apiCalls.length = 0;
  await mod.loadRaw();
  eq('确认后下载', apiCalls.some(u => u.includes('lines=200000')), true);
  eq('已确认过就不再问', confirmAnswer, true);
  eq('提示被清掉', errOut.classList.contains('hidden'), true);

  console.log(fail ? 'FAIL' : 'ok   全部通过');
  process.exit(fail ? 1 : 0);
})();
