// 顶栏状态簇: 探测 /api/status (所有页面共用), 401 时弹登录, 结果通过事件通知页面
const path = require('path');
const fs = require('fs');
const UI = path.join(__dirname, '..');

function el(tag) {
  const n = {
    tagName: tag, children: [], attrs: {}, style: {}, textContent: '', className: '', hidden: false,
    _width: 340,
    setAttribute(k, v) { this.attrs[k] = v; }, getAttribute(k) { return this.attrs[k]; },
    removeAttribute(k) { delete this.attrs[k]; },
    appendChild(c) { this.children.push(c); return c; },
    insertBefore(c) { this.children.unshift(c); return c; },
    removeChild(c) { this.children = this.children.filter(x => x !== c); },
    get clientWidth() { return this._width; },
    contains(node) { return this.children.includes(node); },
    addEventListener(ev, fn) { this._handlers = this._handlers || {}; this._handlers[ev] = fn; },
    classList: {
      _s: new Set(), add(c) { this._s.add(c); }, remove(c) { this._s.delete(c); },
      toggle(c, on) { on ? this._s.add(c) : this._s.delete(c); }, contains(c) { return this._s.has(c); },
    },
  };
  return n;
}

// statuses: /api/status 依次返回的状态码 (最后一个重复使用)
function load(statuses, opts) {
  opts = opts || {};
  const docs = {};
  const events = [];
  const calls = { fetch: [], ensure: 0 };
  const queue = statuses.slice();
  const doc = {
    hidden: false, head: el('head'), body: el('body'),
    documentElement: { style: {}, setAttribute() {}, classList: { add() {}, remove() {} } },
    getElementById: id => (docs[id] = docs[id] || el('div')),
    createElement: el, createElementNS: (_, t) => el(t),
    addEventListener(ev, fn) { doc._handlers = doc._handlers || {}; doc._handlers[ev] = fn; },
    querySelector: () => null, querySelectorAll: () => [],
    dispatchEvent(ev) { events.push(ev); if (doc._handlers && doc._handlers[ev.type]) doc._handlers[ev.type](ev); return true; },
  };
  const store = {};
  const win = {
    document: doc,
    CustomEvent: class { constructor(type, init) { this.type = type; this.detail = init && init.detail; } },
    localStorage: { getItem: k => (k in store ? store[k] : null), setItem: (k, v) => { store[k] = String(v); } },
    location: { pathname: '/ui/dae_conn.html', search: '', href: '', reload() {} },
    navigator: { languages: ['zh-CN'] },
    matchMedia: () => ({ matches: false, addEventListener() {} }),
    history: { replaceState() {} },
    URLSearchParams, URL,
    fetch: async url => {
      calls.fetch.push(String(url));
      const code = queue.length > 1 ? queue.shift() : queue[0];
      if (code === 200) {
        return {
          ok: true, status: 200,
          json: async () => Object.assign(
            { started_at: Math.floor(Date.now() / 1000) - 3600 },
            opts.statusBody || {}
          ),
        };
      }
      return { ok: false, status: code, json: async () => ({}) };
    },
    ensureSession: async () => {
      calls.ensure++;
      if (opts.ensureFails) throw new Error('需要 API Token');
    },
    addEventListener() {}, removeEventListener() {},
    setInterval: () => 0,
  };
  win.window = win;
  for (const f of ['theme.js', 'i18n.js', 'nav.js']) {
    new Function('window','document','navigator','localStorage','location','history','URL','URLSearchParams','matchMedia',
      fs.readFileSync(UI + '/' + f, 'utf8'))(
      win, doc, win.navigator, win.localStorage, win.location, win.history, URL, URLSearchParams, win.matchMedia);
  }
  if (doc._handlers && doc._handlers.DOMContentLoaded) doc._handlers.DOMContentLoaded();
  return { win, doc, docs, events, calls };
}

let fail = 0;
const eq = (label, got, want) => {
  const ok = JSON.stringify(got) === JSON.stringify(want);
  if (!ok) fail++;
  console.log(`${ok ? 'ok  ' : 'FAIL'} ${label}: ${JSON.stringify(got)}${ok ? '' : ' want ' + JSON.stringify(want)}`);
};
const wait = () => new Promise(r => setTimeout(r, 20));

(async () => {
  // ---- 已有会话: 直接连上, 不弹框 ----
  {
    const env = load([200]);
    await wait();
    eq('已登录: 状态点变绿', env.docs['dot'].className, 'dot ok');
    eq('已登录: 文案', env.docs['statusText'].textContent, '已连接');
    eq('已登录: 不弹框', env.calls.ensure, 0);
    eq('已登录: 事件 ok', env.events.map(e => e.detail.state), ['ok']);
    // 运行时长由 started_at 推算 (1 小时前)
    eq('运行时长显示', /1h/.test(env.docs['navUptime'].textContent), true);
  }

  // ---- 401: 弹一次登录框, 成功后重探 ----
  {
    const env = load([401, 200]);
    await wait();
    eq('401 弹一次登录框', env.calls.ensure, 1);
    eq('401 后重探了两次', env.calls.fetch.filter(u => u === '/api/status').length, 2);
    eq('登录后状态点变绿', env.docs['dot'].className, 'dot ok');
    eq('事件序列', env.events.map(e => e.detail.state), ['ok']);
  }

  // ---- 401 且取消: 停在"需要 token", 只重试一次 ----
  {
    const env = load([401, 401], { ensureFails: true });
    await wait();
    eq('取消后只弹一次', env.calls.ensure, 1);
    eq('取消后不再重探', env.calls.fetch.filter(u => u === '/api/status').length, 1);
    eq('提示需要 token', env.docs['statusText'].textContent, '未登录（进入页面时输入 token）');
    eq('状态点是灰的', env.docs['dot'].className, 'dot bad');
    eq('事件 needToken', env.events.map(e => e.detail.state), ['needToken']);
  }

  // ---- 5xx: 接口错误 ----
  {
    const env = load([500]);
    await wait();
    eq('接口错误文案', env.docs['statusText'].textContent, env.win.I18N.t('status.apiError', { status: 500 }));
    eq('事件 apiError', env.events.map(e => e.detail.state), ['apiError']);
  }

  // ---- log_level 高于 info: 标灰 log 入口, 但不隐藏 (点进去能看到原因) ----
  {
    const env = load([200], { statusBody: { log_level: 'warn', log_events_blocked: true } });
    await wait();
    const findLog = (n) => {
      if (n && n.attrs && n.attrs['data-nav'] === 'dae_log.html') return n;
      for (const c of n.children || []) {
        const hit = findLog(c);
        if (hit) return hit;
      }
      return null;
    };
    const link = findLog(env.doc.body) || findLog(env.docs['main']);
    eq('标灰 log 入口', !!(link && link.classList.contains('nav-blocked')), true);
    eq('入口仍在 (没隐藏)', !!link, true);
    eq('说明文案', link && link.title, env.win.I18N.t('nav.logBlocked'));
  }
  {
    const env = load([200], { statusBody: { log_level: 'info' } });
    await wait();
    const findLog = (n) => {
      if (n && n.attrs && n.attrs['data-nav'] === 'dae_log.html') return n;
      for (const c of n.children || []) {
        const hit = findLog(c);
        if (hit) return hit;
      }
      return null;
    };
    const link = findLog(env.doc.body) || findLog(env.docs['main']);
    eq('info 时不标灰', !!(link && !link.classList.contains('nav-blocked')), true);
  }

  // ---- 网络不可达 ----
  {
    const env = load([200]);
    await wait();                       // 先让首轮探测跑完
    const events = [];
    env.doc._handlers['dae-status'] = e => events.push(e.detail);
    env.win.fetch = async () => { throw new Error('Failed to fetch'); };
    env.win.NAV.probeStatus(false);
    await wait();
    eq('不可达文案', env.docs['statusText'].textContent, env.win.I18N.t('status.unreachable'));
    eq('不可达事件带原因', [events.length, events[0].state, events[0].error], [1, 'unreachable', 'Failed to fetch']);
  }

  console.log(fail ? 'FAIL' : 'ok   全部通过');
  process.exit(fail ? 1 : 0);
})();
