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
  const htmlClasses = new Set();
  const doc = {
    hidden: false, head: el('head'), body: el('body'),
    documentElement: {
      style: {}, setAttribute() {},
      classList: {
        add(c) { htmlClasses.add(c); },
        remove(c) { htmlClasses.delete(c); },
        contains(c) { return htmlClasses.has(c); },
      },
    },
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
    addEventListener(ev, fn) { win._handlers = win._handlers || {}; win._handlers[ev] = fn; },
    removeEventListener() {},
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

  // ---- 网络恢复 / 切回页面 / 页面 API 成功: 立即重探, 不用等下一次 30s 轮询 ----
  {
    const env = load([200]);
    await wait();
    const st = env.docs['statusText'];
    const okBody = { started_at: Math.floor(Date.now() / 1000) - 3600 };
    const down = () => { env.win.fetch = async () => { throw new Error('Failed to fetch'); }; };
    let nStatus = 0;
    const up = () => {
      env.win.fetch = async (url) => {
        if (String(url) === '/api/status') nStatus++;
        return { ok: true, status: 200, json: async () => okBody };
      };
    };
    down();
    env.win.NAV.probeStatus(false);
    await wait();
    eq('断网: 顶栏显示不可达', st.textContent, env.win.I18N.t('status.unreachable'));

    // 页面自己的 API 请求已经成功 (api.js 派发 dae-api-ok) -> 顶栏马上重探
    up();
    env.doc.dispatchEvent(new env.win.CustomEvent('dae-api-ok'));
    await wait();
    eq('dae-api-ok: 立刻恢复已连接', [st.textContent, env.docs['dot'].className], ['已连接', 'dot ok']);

    // 状态正常时再来 dae-api-ok 不额外发 /api/status
    const before = nStatus;
    env.doc.dispatchEvent(new env.win.CustomEvent('dae-api-ok'));
    await wait();
    eq('状态已是 ok: dae-api-ok 不额外探测', nStatus, before);

    // online 事件
    down();
    env.win.NAV.probeStatus(false);
    await wait();
    up();
    env.win._handlers.online();
    await wait();
    eq('online: 立刻重探', st.textContent, '已连接');

    // 页面隐藏后切回来
    down();
    env.win.NAV.probeStatus(false);
    await wait();
    up();
    env.doc.hidden = false;
    env.doc.dispatchEvent(new env.win.CustomEvent('visibilitychange'));
    await wait();
    eq('visibilitychange: 切回页面立刻重探', st.textContent, '已连接');

    const navSrc = fs.readFileSync(UI + '/nav.js', 'utf8');
    const apiSrc = fs.readFileSync(UI + '/api.js', 'utf8');
    eq('nav.js 监听 online / visibilitychange / dae-api-ok',
       /addEventListener\('online'/.test(navSrc) && /'visibilitychange'/.test(navSrc) && /'dae-api-ok'/.test(navSrc), true);
    eq('api.js 成功请求派发 dae-api-ok', /new CE\('dae-api-ok'\)/.test(apiSrc) && /notifyApiOk\(\);/.test(apiSrc), true);
  }

  // ---- 状态缓存与免门控首屏: 不隐藏 body, 200 写 sessionStorage 并通知 markSessionOk, 刷新时同步恢复 ----
  {
    const sessionData = {};
    const mkSession = (data) => ({
      getItem: k => (k in data ? data[k] : null),
      setItem: (k, v) => { data[k] = String(v); },
      removeItem: k => { delete data[k]; },
    });
    function loadWithSession(statuses, data, opts) {
      opts = opts || {};
      const docs = {};
      const calls = { fetch: 0, markSessionOk: 0, clearAll: 0 };
      const queue = statuses.slice();
      const htmlClasses = new Set();
      const doc = {
        hidden: false, head: el('head'), body: el('body'),
        documentElement: {
          style: {}, setAttribute() {},
          classList: {
            add(c) { htmlClasses.add(c); },
            remove(c) { htmlClasses.delete(c); },
            contains(c) { return htmlClasses.has(c); },
          },
        },
        getElementById: id => (docs[id] = docs[id] || el('div')),
        createElement: el, createElementNS: (_, t) => el(t),
        addEventListener(ev, fn) { doc._handlers = doc._handlers || {}; doc._handlers[ev] = fn; },
        querySelector: () => null,
        querySelectorAll: (sel) => {
          if (sel === '[data-i18n],[data-i18n-placeholder],[data-i18n-title]') {
            const out = [];
            const walk = (n) => {
              if (!n) return;
              if (n.attrs && (n.attrs['data-i18n'] || n.attrs['data-i18n-placeholder'] || n.attrs['data-i18n-title'])) {
                out.push(n);
              }
              for (const c of n.children || []) walk(c);
            };
            walk(doc.body);
            return out;
          }
          return [];
        },
        dispatchEvent() { return true; },
      };
      // 补齐 i18n.js applyI18n 依赖的 closest/hasAttribute
      const origCreate = doc.createElement;
      doc.createElement = (tag) => {
        const n = origCreate(tag);
        n.closest = () => null;
        n.hasAttribute = (k) => k in n.attrs;
        return n;
      };
      const store = {};
      const win = {
        document: doc,
        CustomEvent: class { constructor(type, init) { this.type = type; this.detail = init && init.detail; } },
        localStorage: { getItem: k => (k in store ? store[k] : null), setItem: (k, v) => { store[k] = String(v); } },
        sessionStorage: mkSession(data),
        location: { pathname: '/ui/dae_conn.html', search: '', href: '', reload() {} },
        navigator: { languages: ['zh-CN'] },
        matchMedia: () => ({ matches: false, addEventListener() {} }),
        history: { replaceState() {} },
        URLSearchParams, URL,
        markSessionOk() { calls.markSessionOk++; },
        UI_SNAP: { clearAll() { calls.clearAll++; } },
        fetch: () => {
          calls.fetch++;
          if (opts.hang) return new Promise(() => {});
          const code = queue.length > 1 ? queue.shift() : queue[0];
          if (code === 'err') return Promise.reject(new Error('offline'));
          if (code === 200) {
            return Promise.resolve({
              ok: true, status: 200,
              json: async () => Object.assign({ started_at: Math.floor(Date.now() / 1000) - 3600 }, opts.statusBody || {}),
            });
          }
          return Promise.resolve({ ok: false, status: code, json: async () => ({}) });
        },
        addEventListener() {}, removeEventListener() {}, setInterval: () => 0,
      };
      win.window = win;
      for (const f of ['theme.js', 'i18n.js', 'nav.js']) {
        new Function('window','document','navigator','localStorage','location','history','URL','URLSearchParams','matchMedia',
          fs.readFileSync(UI + '/' + f, 'utf8'))(
          win, doc, win.navigator, win.localStorage, win.location, win.history, URL, URLSearchParams, win.matchMedia);
      }
      doc._handlers.DOMContentLoaded();
      return { win, doc, docs, calls, htmlClasses };
    }

    // 1. #topnav-bg 只设置主题底色, 不再用 nav-ready 隐藏 body
    const env1 = loadWithSession([200], sessionData);
    const bgStyle = env1.doc.head.children.find(c => c.id === 'topnav-bg');
    const oldGate = env1.doc.head.children.find(c => c.id === 'topnav-gate');
    eq('注入 #topnav-bg 设置背景色且无 #topnav-gate 隐藏 body',
       [!!bgStyle, /visibility:\s*hidden/.test(bgStyle ? bgStyle.textContent : ''), !!oldGate],
       [true, false, false]);
    await wait();
    const cached1 = JSON.parse(sessionData['dae.navStatus'] || 'null');
    eq('200 OK 写入 sessionStorage 并调用 markSessionOk',
       [cached1 && cached1.state, cached1 && cached1.startedAt > 0, env1.calls.markSessionOk],
       ['ok', true, 1]);

    // 2. 刷新页面 (fetch 挂起未返回): 同步恢复 dot/文案/uptime/两行布局, 同步调用 markSessionOk, 且 I18N.apply 不覆盖回 checking
    const env2 = loadWithSession([200], sessionData, { hang: true });
    eq('缓存有效时同步调用 markSessionOk 跳过重复探针', env2.calls.markSessionOk, 1);
    const nav2 = env2.win.NAV.nav();
    const controls2 = nav2.children.find(c => c.className === 'nav-controls');
    const status2 = controls2.children.find(c => c.className === 'nav-status');
    const dot2 = status2.children.find(c => c.id === 'dot');
    const text2 = status2.children.find(c => c.id === 'statusText');
    const up2 = status2.children.find(c => c.id === 'navUptime');
    eq('刷新首帧同步恢复 dot ok / 已连接 / data-i18n / uptime',
       [dot2.className, text2.textContent, text2.attrs['data-i18n'], up2.hidden, /1h/.test(up2.textContent)],
       ['dot ok', '已连接', 'status.connected', false, true]);
    env2.win.I18N.apply(env2.doc);
    eq('I18N.apply 不会把已连接覆盖回检查中', text2.textContent, '已连接');

    // 验证窄桌面宽度下首帧即按缓存 status 进入两行
    const env2b = loadWithSession([200], sessionData, { hang: true });
    const nav2b = env2b.win.NAV.nav();
    const items2b = nav2b.children.find(c => c.className === 'nav-items');
    const controls2b = nav2b.children.find(c => c.className === 'nav-controls');
    nav2b._width = 980;
    items2b.scrollWidth = 700;
    Object.defineProperty(controls2b, 'offsetWidth', { configurable: true, get: () => 290 });
    env2b.win.NAV.applyNarrow();
    eq('缓存状态下窄桌面直接判为两行', nav2b.classList.contains('nav-collide'), true);

    // 3. 过期缓存 (>60s) 被忽略
    const staleData = { 'dae.navStatus': JSON.stringify({ state: 'ok', startedAt: 1000, logBlocked: false, ts: Date.now() - 61000 }) };
    const env3 = loadWithSession([200], staleData, { hang: true });
    const nav3 = env3.win.NAV.nav();
    const text3 = nav3.children.find(c => c.className === 'nav-controls').children.find(c => c.className === 'nav-status').children.find(c => c.id === 'statusText');
    const up3 = nav3.children.find(c => c.className === 'nav-controls').children.find(c => c.className === 'nav-status').children.find(c => c.id === 'navUptime');
    eq('过期缓存被忽略', [text3.textContent, up3.hidden], [env3.win.I18N.t('status.checking'), true]);

    // 4. 401 / 500 / 网络错误清除 sessionStorage 缓存
    const s401 = Object.assign({}, sessionData);
    const env401 = loadWithSession([401], s401);
    await wait();
    eq('401 清除 sessionStorage 缓存并调用 UI_SNAP.clearAll',
       ['dae.navStatus' in s401, env401.calls.clearAll], [false, 1]);

    const s500 = Object.assign({}, sessionData);
    loadWithSession([500], s500);
    await wait();
    eq('500 清除 sessionStorage 缓存', 'dae.navStatus' in s500, false);

    const sErr = Object.assign({}, sessionData);
    loadWithSession(['err'], sErr);
    await wait();
    eq('网络异常清除 sessionStorage 缓存', 'dae.navStatus' in sErr, false);
  }

  console.log(fail ? 'FAIL' : 'ok   全部通过');
  process.exit(fail ? 1 : 0);
})();
