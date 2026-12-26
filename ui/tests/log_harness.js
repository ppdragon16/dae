// 共享的 dae_log.html 测试外壳: 桩 DOM + 页面脚本 + 注入 __dbg (raw 视图的内部函数
// 都在 DOMContentLoaded 回调里, 测试通过挂在 window 上的 __dbg 拿到它们)。
// smoke_follow.js / smoke_raw_chunk.js 用它; smoke_log_page.js 有自己的外壳。
const fs = require('fs');
const path = require('path');
const UI = path.join(__dirname, '..');

function el(tag) {
  const n = {
    tagName: tag, children: [], attrs: {}, style: {}, textContent: '', className: '', id: '', value: '',
    checked: false, disabled: false, hidden: false, dataset: {}, _html: '', scrollTop: 0,
    clientHeight: 400, scrollHeight: 1000,
    classList: { _s: new Set(), add(c) { this._s.add(c); }, remove(c) { this._s.delete(c); },
      toggle(c, on) { on === undefined ? (this._s.has(c) ? this._s.delete(c) : this._s.add(c)) : (on ? this._s.add(c) : this._s.delete(c)); },
      contains(c) { return this._s.has(c); } },
    setAttribute(k, v) { this.attrs[k] = v; }, getAttribute(k) { return this.attrs[k]; },
    appendChild(c) { c._parent = n; c.parentNode = n; n.children.push(c); return c; },
    removeChild(c) { c.parentNode = null; n.children = n.children.filter(x => x !== c); },
    querySelector() { return el('span'); },
    querySelectorAll(sel) {
      if (sel === 'mark') return Array.from((n._html || '').matchAll(/<mark[^>]*>/g)).map(() => el('mark'));
      return [];
    },
    addEventListener(ev, fn) { (n._ev = n._ev || {})[ev] = fn; },
    getBoundingClientRect() { return { top: 0, left: 0, right: 0, bottom: 0, width: 0, height: 0 }; },
    insertAdjacentHTML(pos, html) {
      if (pos === 'beforeend') { n._html = (n._html || '') + html; n.scrollHeight = 5000; }
    },
    scrollIntoView() {}, scrollTo() {}, focus() {}, click() {},
  };
  Object.defineProperty(n, 'innerHTML', {
    get() { return n._html; },
    set(v) { if (v === '') { n.children = []; n._html = ''; } n._html = v; },
  });
  return n;
}

// opts: { rawText, statBytes, confirmAnswer(false 表示大文件取消), lines, store, hash, blocked }
function bootLogPage(opts) {
  const options = opts || {};
  const byId = {};
  const doc = {
    hidden: false,
    documentElement: { style: {}, setAttribute() {}, classList: { add() {}, remove() {} } },
    body: el('body'), head: el('head'),
    getElementById: id => (byId[id] = byId[id] || el('div')),
    createElement: el, createElementNS: (_, t) => el(t), createTextNode: t => ({ textContent: t }),
    addEventListener(ev, fn) { (doc._ev = doc._ev || {})[ev] = fn; },
    querySelector: () => null, querySelectorAll: () => [], scrollTo() {},
  };
  byId['page-size'] = el('select');
  byId['page-size'].value = '100';
  byId['followToggle'] = el('input');
  byId['followToggle'].checked = true;
  byId['rawFollowToggle'] = el('input');
  byId['rawFollowToggle'].checked = true;

  const store = options.store || {};
  const win = {
    document: doc,
    localStorage: {
      getItem: (k) => (k in store ? store[k] : null),
      setItem: (k, v) => { store[k] = String(v); },
    },
    location: { pathname: '/ui/dae_log.html', search: '', href: '', hash: options.hash || '' },
    navigator: { languages: ['zh-CN'] }, matchMedia: () => ({ matches: false, addEventListener() {} }),
    history: { replaceState(_s, _t, url) { win.location.hash = String(url || ''); } }, URLSearchParams, URL,
    addEventListener() {}, removeEventListener() {}, setTimeout, clearTimeout, setInterval: () => 0,
    performance: { now: () => 0 }, pageXOffset: 0, pageYOffset: 0, innerWidth: 1200, innerHeight: 800,
    requestAnimationFrame: (fn) => { frames.push(fn); return frames.length; },
  };
  win.window = win;
  const frames = [];

  const urls = [];
  const streams = [];
  // api.js 的 api/apiJSON/apiStream 都在页面脚本的同一作用域里 (覆盖同名参数),
  // 它们最终走 fetch: 所以这里给的是 fetch 桩。
  const fetchStub = async (url, opts) => {
    const u = String(url);
    if (u.includes('/api/status')) return { ok: true, status: 200, json: async () => ({ ok: true }) };
    if (u.includes('/api/clients')) return { ok: true, status: 200, json: async () => ({ clients: {} }) };
    if (u.includes('/api/log/raw')) {
      if (u.includes('stat=1')) return { ok: true, status: 200, json: async () => ({ bytes: options.statBytes || 10 }) };
      if (u.includes('stream=1')) {
        return { ok: true, status: 200, body: { getReader: () => ({ read: () => new Promise(() => {}) }) } };
      }
      urls.push(u);
      return { ok: true, status: 200, text: async () => (options.rawText || '') };
    }
    if (u.includes('stream=1')) {
      return { ok: true, status: 200, body: { getReader: () => ({ read: () => new Promise(() => {}) }) } };
    }
    urls.push(u);
    const lines = options.lines || [];
    return {
      ok: true, status: 200,
      text: async () => lines.join('\n') + (lines.length ? '\n' : ''),
      headers: { get: () => String(lines.length) },
    };
  };
  const api = async (url) => fetchStub(url);
  const apiJSON = async (url) => {
    const resp = await fetchStub(url);
    return resp.json ? resp.json() : {};
  };
  const apiStream = () => ({ close() {} });
  const confirms = [];
  const confirm = (msg) => {
    confirms.push(msg);
    return options.confirmAnswer === undefined ? true : options.confirmAnswer;
  };

  // chart.js 单独执行 (它把 CHART 挂在 window 上; 与 api.js 同处一个作用域会撞名字)
  new Function('window', 'document', fs.readFileSync(UI + '/chart.js', 'utf8'))(win, doc);
  const shared = ['theme.js', 'i18n.js', 'api.js']
    .map(f => fs.readFileSync(UI + '/' + f, 'utf8')).join('\n;\n');
  const prelude = `
const I18N = window.I18N;
const t = window.t ? window.t : (k) => k;
const CHART = window.CHART || {};
const RANGE = window.RANGE;
const THEME = window.THEME;
const NAV = window.NAV;
`;
  const src = fs.readFileSync(UI + '/dae_log.html', 'utf8');
  let inline = [...src.matchAll(/<script(?![^>]*\bsrc=)[^>]*>([\s\S]*?)<\/script>/g)].map(m => m[1])[0];
  // 调试钩子: 注在页面闭包内部 (启动代码之后), 拿到 raw 视图的内部状态
  const anchor = "      setMode(initialParams.mode === 'raw' ? 'raw' : savedMode);\n    });";
  if (!inline.includes(anchor)) throw new Error('log_harness: 页面里找不到注入点');
  inline = inline.replace(anchor,
    "      setMode(initialParams.mode === 'raw' ? 'raw' : savedMode);\n" +
    '      window.__dbg = { mergeTail, appendLines, render, loadRaw, setMode, rawFollowAllowed,\n' +
    '        rawLines: () => rawLines, setRaw: v => { rawLines = v; },\n' +
    '        findInput: () => findInput, filterToggle: () => filterToggle,\n' +
    '        rawFollowToggle: () => rawFollowToggle, logView: () => logView,\n' +
    '        pending: () => scrollAfterRender, loading: () => rawLoadingSection,\n' +
    '        loadingText: () => rawLoadingText, errorSection: () => rawErrorSection,\n' +
    '        logMode: () => logMode };\n' +
    '    });');

  const fn = new Function('window','document','api','apiJSON','apiStream','fetch','localStorage','navigator',
    'history','location','URL','URLSearchParams','matchMedia','setTimeout','clearTimeout','setInterval','console',
    'confirm', 'requestAnimationFrame',
    shared + '\n;\n' + prelude + inline);
  fn(win, doc, api, apiJSON, apiStream, fetchStub, win.localStorage, win.navigator,
    win.history, win.location, URL, URLSearchParams, win.matchMedia,
    (f) => setTimeout(f, 0), clearTimeout, () => 0, console, confirm, win.requestAnimationFrame);

  return {
    win, doc, byId, urls, streams, frames, confirms,
    dbg: () => win.__dbg,
    fire: () => doc._ev && doc._ev.DOMContentLoaded && doc._ev.DOMContentLoaded(),
  };
}

module.exports = { el, bootLogPage };
