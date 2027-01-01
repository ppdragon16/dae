// 全 8 个面板的防闪烁校验:
//   1. 每个 HTML 都有 <link rel="expect" href="#page-end" blocking="render"> 与 <span id="page-end" hidden></span>
//   2. 7 个非 index 面板在 DOMContentLoaded 同步阶段 (任何异步请求尚未返回前) 就能从 UI_SNAP 水合出内容
const path = require('path');
const fs = require('fs');
const UI = path.join(__dirname, '..');

let fail = 0;
const eq = (label, got, want) => {
  const ok = JSON.stringify(got) === JSON.stringify(want);
  if (!ok) fail++;
  console.log(`${ok ? 'ok  ' : 'FAIL'} ${label}: ${JSON.stringify(got)}${ok ? '' : ' want ' + JSON.stringify(want)}`);
};

function makeSS() {
  const m = {};
  return {
    data: m,
    get length() { return Object.keys(m).length; },
    key: i => Object.keys(m)[i] || null,
    getItem: k => (k in m ? m[k] : null),
    setItem: (k, v) => { m[k] = String(v); },
    removeItem: k => { delete m[k]; },
  };
}

function makeEl(tag, byId) {
  const n = {
    tagName: tag, children: [], attrs: {}, style: {}, textContent: '', className: '', _id: '',
    hidden: false, checked: false, disabled: false, readOnly: false, value: '', selectionStart: 0,
    scrollTop: 0, scrollHeight: 0, clientHeight: 150, clientWidth: 600, dataset: {},
    _parent: null, _html: '', _handlers: {},
    get parentNode() { return this._parent; },
    get parentElement() { return { clientWidth: this.clientWidth || 600 }; },
    get firstChild() { return this.children[0] || null; },
    setAttribute(k, v) { this.attrs[k] = v; },
    getAttribute(k) { return this.attrs[k]; },
    removeAttribute(k) { delete this.attrs[k]; },
    appendChild(c) { c._parent = n; n.children.push(c); return c; },
    insertBefore(c, ref) {
      c._parent = n;
      const idx = ref ? n.children.indexOf(ref) : -1;
      if (idx >= 0) n.children.splice(idx, 0, c);
      else n.children.push(c);
      return c;
    },
    removeChild(c) { n.children = n.children.filter(x => x !== c); },
    remove() { if (n._parent) n._parent.removeChild(n); },
    focus() {}, scrollIntoView() {}, scrollTo() {},
    getBoundingClientRect() { return { top: 0, left: 0, right: 600, bottom: 200, width: 600, height: 20 }; },
    getContext() {
      return {
        scale() {}, clearRect() {}, beginPath() {}, moveTo() {}, lineTo() {}, stroke() {}, fillText() {},
        set strokeStyle(_) {}, set fillStyle(_) {}, set font(_) {}, set textAlign(_) {}, set lineWidth(_) {},
      };
    },
    insertAdjacentHTML(pos, html) { if (pos === 'beforeend') n._html += html; },
    querySelector(sel) {
      this._q = this._q || {};
      if (!this._q[sel]) this._q[sel] = makeEl(sel, byId);
      return this._q[sel];
    },
    querySelectorAll(sel) {
      if (sel === 'mark') return Array.from((n._html || '').matchAll(/<mark[^>]*>/g)).map(() => makeEl('mark', byId));
      return [];
    },
    addEventListener(ev, fn) { (n._handlers[ev] = n._handlers[ev] || []).push(fn); },
    removeEventListener() {},
    classList: {
      _s: new Set(),
      add(c) { this._s.add(c); },
      remove(c) { this._s.delete(c); },
      contains(c) { return this._s.has(c); },
      toggle(c, on) { const v = on === undefined ? !this._s.has(c) : !!on; v ? this._s.add(c) : this._s.delete(c); return v; },
    },
    set innerHTML(v) { if (v === '') this.children = []; this._html = v; },
    get innerHTML() { return this._html || ''; },
  };
  Object.defineProperty(n, 'id', {
    get() { return this._id; },
    set(v) { this._id = v; if (v && byId) byId[v] = n; },
  });
  return n;
}

function makeEnv(pathname, ss, opts) {
  opts = opts || {};
  const byId = {};
  const doc = {
    hidden: false, activeElement: null,
    head: makeEl('head', byId), body: makeEl('body', byId),
    documentElement: {
      style: { setProperty(k, v) { this[k] = v; }, getPropertyValue() { return '#000'; } },
      setAttribute() {}, classList: { add() {}, remove() {} },
    },
    getElementById: id => {
      if (opts.strictIds) return byId[id] || null;
      return (byId[id] = byId[id] || makeEl('div', byId));
    },
    createElement: tag => makeEl(tag, byId),
    createElementNS: (_, tag) => makeEl(tag, byId),
    createTextNode: text => ({ textContent: text }),
    createDocumentFragment: () => makeEl('#fragment', byId),
    addEventListener(ev, fn) { (doc._ev = doc._ev || {})[ev] = fn; },
    removeEventListener() {},
    querySelector: () => null,
    querySelectorAll: () => [],
  };
  const lsStore = opts.ls || {};
  const localStorage = {
    getItem: k => (k in lsStore ? lsStore[k] : null),
    setItem: (k, v) => { lsStore[k] = String(v); },
    removeItem: k => { delete lsStore[k]; },
  };
  const win = {
    document: doc, localStorage, sessionStorage: ss,
    location: { pathname, search: '', href: '', hash: opts.hash || '', reload() {} },
    navigator: { languages: ['zh-CN'] },
    matchMedia: () => ({ matches: false, addEventListener() {} }),
    history: { replaceState(_s, _t, url) { win.location.hash = String(url || ''); } },
    URLSearchParams, URL, innerWidth: 1200, innerHeight: 800, devicePixelRatio: 1,
    addEventListener(ev, fn) { (win._ev = win._ev || {})[ev] = fn; },
    removeEventListener() {},
    getComputedStyle: () => ({ getPropertyValue: () => '#000' }),
    CARDS: { init() {} },
    EXPLAIN: { open() {}, fail() {}, close() {} },
  };
  win.window = win;
  for (const f of ['theme.js', 'i18n.js', 'chart.js']) {
    new Function('window','document','navigator','localStorage','location','history','URL','URLSearchParams','matchMedia',
      fs.readFileSync(UI + '/' + f, 'utf8'))(
      win, doc, win.navigator, localStorage, win.location, win.history, URL, URLSearchParams, win.matchMedia);
  }
  const apiMod = new Function('window','document','fetch','prompt','AbortController','TextDecoder','console','setTimeout','clearTimeout',
    fs.readFileSync(UI + '/api.js', 'utf8') + '\nreturn { UI_SNAP, loadClients, clientLabel, describeClient, splitHostPort, attachSrcCell, dstPopup, clientPopup, togglePopup, lookupIPOf };')(
    win, doc, opts.fetch || (() => new Promise(() => {})), () => 'tok', AbortController, TextDecoder, console, () => 0, () => {});
  return { win, doc, byId, localStorage, apiMod, lsStore };
}

function inlineOf(file) {
  const src = fs.readFileSync(path.join(UI, file), 'utf8');
  return [...src.matchAll(/<script(?![^>]*\bsrc=)[^>]*>([\s\S]*?)<\/script>/g)].map(m => m[1])[0];
}

function seed(ss, key, data, tsOffsetMs) {
  ss.setItem('dae.snap.' + key, JSON.stringify({ ts: Date.now() + (tsOffsetMs || 0), data }));
}

const flush = () => new Promise(r => setTimeout(r, 25));

(async () => {
  // ---- 1. 全 8 个 HTML 都有 render-blocking expect + #page-end ----
  const ALL_PAGES = [
    'index.html', 'dae_conf.html', 'dae_log.html', 'dae_dns.html',
    'dae_dialer.html', 'dae_traffic.html', 'dae_conn.html', 'dae_buffer.html',
  ];
  for (const p of ALL_PAGES) {
    const html = fs.readFileSync(path.join(UI, p), 'utf8');
    const headEnd = html.indexOf('</head>');
    const bodyEnd = html.lastIndexOf('</body>');
    const expectIdx = html.indexOf('<link rel="expect" href="#page-end" blocking="render">');
    const markerIdx = html.indexOf('<span id="page-end" hidden></span>');
    eq(`${p}: <head> 含 expect render-blocking 且 </body> 前含 #page-end`,
      [expectIdx > 0 && expectIdx < headEnd, markerIdx > headEnd && markerIdx < bodyEnd],
      [true, true]);
  }

  // ---- 2. dae_buffer.html 同步水合 ----
  {
    const ss = makeSS();
    seed(ss, 'buffer', {
      retained: { buffers: 10, bytes: 1024 * 1024 },
      budget: { total_bytes: 16 * 1024 * 1024 },
      pools: [{ class: '4096B', gets: 10, puts: 8, L1_hit: 8, L2_hit: 0, pool_hit: 0, alloc: 2, demoted: 0, occupancy: 1, l1_occupancy: 1, l2_occupancy: 0, l1_cap: 8, max: 16, bytes: 4096 }],
      quic: [],
    });
    const env = makeEnv('/ui/dae_buffer.html', ss);
    new Function('document','window','t','I18N','CHART','apiJSON','setTimeout','clearTimeout','setInterval','clearInterval','console','localStorage','togglePopup',
      inlineOf('dae_buffer.html'))(
      env.doc, env.win, env.win.I18N.t, env.win.I18N, env.win.CHART, () => new Promise(() => {}),
      () => 0, () => {}, () => 0, () => {}, console, env.localStorage, env.apiMod.togglePopup);
    env.doc._ev.DOMContentLoaded();
    eq('dae_buffer: 首帧同步渲染汇总与池卡片 (非加载中)',
      env.byId['main'].children.length >= 2 && /1\.00 MiB/.test(env.byId['main'].children[0].innerHTML), true);
  }

  // ---- 3. dae_traffic.html 同步水合 (恢复 prev 计算真实差值速率 + 并行刷新历史) ----
  {
    const ss = makeSS();
    const now = Date.now();
    const hbase = Math.floor(now / 1000) - 90;
    const histBlocks = envBlocks([
      '#schema 1', 'dae_traffic_bytes{outbound="us",subtag="a",dialer="d1",network="tcp4"}',
      '#samples', `${hbase} 1000`, `${hbase + 30} 4000`, `${hbase + 60} 7000`,
    ].join('\n'));
    seed(ss, 'trafficLive', {
      up: [100, 200], down: [300, 400],
      rate: { up: 2048, down: 4096, upTotal: 10000, downTotal: 20000 },
      prev: { up: 10000, down: 20000, at: now - 1000 },
    });
    seed(ss, 'trafficHistory', { range: '30m', blocks: histBlocks });
    const env = makeEnv('/ui/dae_traffic.html', ss, { ls: { 'dae.rangeWindow': '30m' } });
    let histCalls = 0;
    let resolvePoll;
    const apiJSON = () => new Promise(r => { resolvePoll = r; });
    const apiText = async () => { histCalls++; return ''; };
    new Function('window','document','t','I18N','HIST','CHART','RANGE','THEME','apiText','apiJSON','getComputedStyle','setInterval','console','localStorage','onPageVisible',
      inlineOf('dae_traffic.html'))(
      env.win, env.doc, env.win.I18N.t, env.win.I18N, env.win.HIST, env.win.CHART, env.win.RANGE, env.win.THEME,
      apiText, apiJSON, env.win.getComputedStyle, () => 0, console, env.localStorage, () => {});
    env.doc._ev.DOMContentLoaded();
    eq('dae_traffic: 首帧同步显示缓存速率与历史图且并行触发 refreshHistory',
      [env.byId['v-up'].textContent, env.byId['v-down'].textContent, env.byId['rate-chart'].children.length > 0, histCalls],
      ['2.00 KiB/s', '4.00 KiB/s', true, 1]);
    resolvePoll({ upTotal: 12048, downTotal: 24096 });
    await flush();
    eq('dae_traffic: 恢复 prev 后首次实时刷新给出非零差值速率',
      /KiB\/s/.test(env.byId['v-up'].textContent) && env.byId['v-up'].textContent !== '0 B/s', true);
  }

  // ---- 4. dae_dns.html 同步水合 (history + static + top) ----
  {
    const ss = makeSS();
    const hbase = Math.floor(Date.now() / 1000) - 90;
    const histBlocks = envBlocks([
      '#schema 3', 'dae_dns_cache_size', 'dae_dns_queries_total{qtype="A"}', 'dae_dns_upstream_latency_us{upstream="udp://1.1.1.1:53"}',
      '#samples', `${hbase} 10 100 5000`, `${hbase + 30} 12 120 4000`, `${hbase + 60} 15 150 3000`,
    ].join('\n'));
    seed(ss, 'dnsHistory', { range: '30m', blocks: histBlocks });
    seed(ss, 'dnsStatic', { nas: { a: ['192.168.1.2'], ttl: 600 } });
    seed(ss, 'dnsTop', { window: '1h', report: { tracked: 42, domains: [{ name: 'example.com', queries: 10, share: 0.5 }] } });
    const env = makeEnv('/ui/dae_dns.html', ss, { ls: { 'dae.rangeWindow': '30m', topWindow: '1h' } });
    new Function('window','document','t','I18N','HIST','CHART','RANGE','api','apiText','apiJSON','alert','setInterval','clearInterval','console','setTimeout','clearTimeout','localStorage',
      inlineOf('dae_dns.html'))(
      env.win, env.doc, env.win.I18N.t, env.win.I18N, env.win.HIST, env.win.CHART, env.win.RANGE,
      () => new Promise(() => {}), () => new Promise(() => {}), () => new Promise(() => {}),
      () => {}, () => 0, () => {}, console, () => 0, () => {}, env.localStorage);
    env.doc._ev.DOMContentLoaded();
    eq('dae_dns: 首帧同步水合 3 个顶部指标、静态条目与 Top 域名',
      [env.byId['v-cache'].textContent, env.byId['v-upstreams'].textContent, env.byId['v-queries'].textContent,
       env.byId['staticRows'].children.length >= 2, env.byId['top-body'].children.length >= 1],
      ['15', '1', '150', true, true]);
  }

  // ---- 5. dae_dialer.html 同步水合 (list + lat + redirects + retired + trend) ----
  {
    const ss = makeSS();
    const hbase = Math.floor(Date.now() / 1000) - 90;
    const trendBlocks = envBlocks([
      '#schema 1', 'dae_check_latency{outbound="us",subtag="a",dialer="d1",network="tcp4"}',
      '#samples', `${hbase} 50`, `${hbase + 30} 60`, `${hbase + 60} 55`,
    ].join('\n'));
    seed(ss, 'dialerList', [{ outbound: 'us', selected: { tcp4: 'd1' }, dialers: [{ name: 'd1', current_priority: 1, add_latency_ms: 0, alive: true, networks: 't4' }] }]);
    seed(ss, 'dialerLat', { current: [['d1', 55]], moving: [['d1', 58]] });
    seed(ss, 'dialerRedirects', [{ outbound: 'mix', redirect: 'us' }, { outbound: 'us', redirect: '' }]);
    seed(ss, 'dialerRetired', [{ name: 'old-d', active_connections: 2 }]);
    seed(ss, 'dialerTrend', { range: '30m', blocks: trendBlocks });
    const env = makeEnv('/ui/dae_dialer.html', ss, { ls: { 'dae.rangeWindow': '30m', 'dae.dialerPicked': JSON.stringify(['us\u0000d1']) } });
    // 让 syncRedirCard 找不到尚未创建的 #redirCard, 并在 #main 下创建它
    const origGet = env.doc.getElementById;
    env.doc.getElementById = id => (id === 'redirCard' ? (env.byId[id] || null) : origGet(id));
    new Function('window','document','t','I18N','HIST','CHART','RANGE','THEME','apiJSON','apiText','alert','setInterval','clearInterval','console','setTimeout','clearTimeout','localStorage','onPageVisible',
      inlineOf('dae_dialer.html'))(
      env.win, env.doc, env.win.I18N.t, env.win.I18N, env.win.HIST, env.win.CHART, env.win.RANGE, env.win.THEME,
      () => new Promise(() => {}), () => new Promise(() => {}), () => {}, () => 0, () => {}, console, () => 0, () => {}, env.localStorage, () => {});
    env.doc._ev.DOMContentLoaded();
    const mainKids = env.byId['main'].children;
    const hasLat = JSON.stringify(mainKids.map(c => c.innerHTML || '')).includes('55ms');
    const allHtml = collectHtml(env.byId['main']);
    eq('dae_dialer: 首帧同步水合趋势图、组卡片时延、重定向卡与 retired 列表',
      [env.byId['trend-chart'].children.length > 0, hasLat || /55ms/.test(allHtml), /redir-item/.test(allHtml), /old-d/.test(env.byId['retired'].innerHTML)],
      [true, true, true, true]);
  }

  // ---- 6. dae_conn.html 同步水合 (使用缓存 clients 显示设备名, 且不伪造关闭条目) ----
  {
    const ss = makeSS();
    seed(ss, 'clients', { '192.168.16.10': { name: 'my-mac', mac: 'aa:bb:cc:dd:ee:ff' } });
    seed(ss, 'connList', {
      connections: [{ id: 1, network: 'tcp', src: '192.168.16.10:1234', dst: '1.1.1.1:443', domain: 'example.com', outbound: 'us', dialer: 'd1', up: 100, down: 200, age: 5 }],
      closed: [],
    });
    const hbase = Math.floor(Date.now() / 1000) - 90;
    seed(ss, 'connTrend', {
      range: '30m',
      blocks: envBlocks(['#schema 1', 'dae_active_connections{outbound="us",subtag="a"}', '#samples', `${hbase} 2`, `${hbase + 30} 3`].join('\n')),
    });
    const env = makeEnv('/ui/dae_conn.html', ss, { strictIds: true, ls: { 'dae.rangeWindow': '30m' } });
    for (const id of ['main', 'trend-chart', 'trend-legend', 'trend-now', 'trend-range', 'rangeWindow']) {
      const e = makeEl('div', env.byId);
      e.id = id;
    }
    let streamHandler = null;
    const apiStream = (_url, h) => { streamHandler = h; return { close() {} }; };
    new Function('window','document','t','I18N','HIST','CHART','RANGE','apiJSON','apiText','apiStream','loadClients','clientLabel','describeClient','splitHostPort','clientPopup','dstPopup','midEllipsis','setInterval','clearInterval','console','setTimeout','clearTimeout','localStorage','alert','EXPLAIN',
      inlineOf('dae_conn.html'))(
      env.win, env.doc, env.win.I18N.t, env.win.I18N, env.win.HIST, env.win.CHART, env.win.RANGE,
      () => new Promise(() => {}), () => new Promise(() => {}), apiStream,
      env.apiMod.loadClients, env.apiMod.clientLabel, env.apiMod.describeClient, env.apiMod.splitHostPort,
      env.apiMod.clientPopup, env.apiMod.dstPopup, (s) => s,
      () => 0, () => {}, console, () => 0, () => {}, env.localStorage, () => {}, env.win.EXPLAIN);
    env.doc._ev.DOMContentLoaded();
    const tbody = env.byId['body'] && env.byId['body'].querySelector('tbody');
    const rowText = tbody && tbody.children[0] ? tbody.children[0].children.map(c => c.textContent).join('|') : '';
    eq('dae_conn: 首帧同步水合设备名与趋势图',
      [/my-mac/.test(rowText), env.byId['trend-chart'].children.length > 0], [true, true]);
    await flush();
    // 首个真实 snapshot 不含 id=1: 因为 hydrate 不填 prevConns, 不该把它伪造成"已关闭"
    streamHandler.onMessage({ type: 'snapshot', connections: [] });
    eq('dae_conn: 首份真实 snapshot 不伪造已关闭条目', /已关闭/.test(env.byId['body'].querySelector('#connMeta').textContent), false);
  }

  // ---- 7. dae_conf.html 同步水合 (只读预览直到服务端校验, 防止旧缓存覆盖) ----
  {
    const ss = makeSS();
    seed(ss, 'confFiles', { files: [{ name: 'config.dae', kind: 'entry', included: true, size: 20 }], current: 'config.dae' });
    seed(ss, 'confFile', { name: 'config.dae', content: 'old content' });
    const env = makeEnv('/ui/dae_conf.html', ss);
    let resolveFile;
    let puts = 0;
    const apiJSON = async (url, opt) => {
      if (opt && opt.method === 'PUT') { puts++; return { status: 'saved', sha256: 'sha-v2' }; }
      if (String(url).includes('/api/config/files')) return { files: [{ name: 'config.dae', kind: 'entry', included: true, size: 25 }] };
      return new Promise(r => { resolveFile = r; });
    };
    new Function('document','window','t','I18N','CHART','api','apiJSON','setTimeout','clearTimeout','setInterval','clearInterval','console','localStorage',
      inlineOf('dae_conf.html'))(
      env.doc, env.win, env.win.I18N.t, env.win.I18N, env.win.CHART, () => new Promise(() => {}), apiJSON,
      () => 0, () => {}, () => 0, () => {}, console, env.localStorage);
    env.doc._ev.DOMContentLoaded();
    eq('dae_conf: 首帧同步水合且保持只读与禁用保存',
      [env.byId['contentArea'].value, env.byId['editingName'].textContent, env.byId['contentArea'].readOnly, env.byId['saveBtn'].disabled],
      ['old content', 'config.dae', true, true]);
    (env.byId['saveBtn']._handlers.click || []).forEach(fn => fn());
    await flush();
    eq('dae_conf: 未校验前点击保存不发 PUT', puts, 0);
    resolveFile({ content: 'server content', sha256: 'sha-v1' });
    await flush();
    eq('dae_conf: 服务端校验后更新内容并解锁编辑',
      [env.byId['contentArea'].value, env.byId['contentArea'].readOnly, env.byId['saveBtn'].disabled],
      ['server content', false, false]);
  }
  {
    const ss = makeSS();
    seed(ss, 'confFiles', { files: [{ name: 'config.dae', kind: 'entry', included: true, size: 20 }], current: 'config.dae' });
    seed(ss, 'confFile', { name: 'config.dae', content: 'stale content' });
    const env = makeEnv('/ui/dae_conf.html', ss);
    let retries = 0;
    const apiJSON = async () => { throw new Error('offline'); };
    new Function('document','window','t','I18N','CHART','api','apiJSON','setTimeout','clearTimeout','setInterval','clearInterval','console','localStorage',
      inlineOf('dae_conf.html'))(
      env.doc, env.win, env.win.I18N.t, env.win.I18N, env.win.CHART, () => new Promise(() => {}), apiJSON,
      (_fn, ms) => { if (ms === 5000) retries++; return retries; }, () => {}, () => 0, () => {}, console, env.localStorage);
    env.doc._ev.DOMContentLoaded();
    await flush();
    eq('dae_conf: 缓存水合期间列表失败不吞错并保持只读且重试',
      [env.byId['errLine'].classList.contains('on'), env.byId['filesHint'].textContent, env.byId['contentArea'].readOnly, env.byId['saveBtn'].disabled, retries],
      [true, env.win.I18N.t('conf.loadFilesFailed'), true, true, 1]);
  }
  {
    const ss = makeSS();
    seed(ss, 'confFiles', { files: [{ name: 'config.dae', kind: 'entry', included: true, size: 20 }], current: 'config.dae' });
    seed(ss, 'confFile', { name: 'config.dae', content: 'stale content' });
    const env = makeEnv('/ui/dae_conf.html', ss);
    let retries = 0;
    const apiJSON = async (url) => {
      if (String(url).includes('/api/config/files')) return { files: [{ name: 'config.dae', kind: 'entry', included: true, size: 20 }] };
      throw new Error('timeout');
    };
    new Function('document','window','t','I18N','CHART','api','apiJSON','setTimeout','clearTimeout','setInterval','clearInterval','console','localStorage',
      inlineOf('dae_conf.html'))(
      env.doc, env.win, env.win.I18N.t, env.win.I18N, env.win.CHART, () => new Promise(() => {}), apiJSON,
      (_fn, ms) => { if (ms === 5000) retries++; return retries; }, () => {}, () => 0, () => {}, console, env.localStorage);
    env.doc._ev.DOMContentLoaded();
    await flush();
    eq('dae_conf: 列表成功但首读文件失败时保持只读并调度重试',
      [env.byId['errLine'].classList.contains('on'), env.byId['contentArea'].readOnly, env.byId['saveBtn'].disabled, retries],
      [true, true, true, 1]);
  }
  {
    const ss = makeSS();
    seed(ss, 'confFiles', { files: [
      { name: 'config.dae', kind: 'entry', included: true, size: 20 },
      { name: 'config.d/dns.dae', kind: 'include', included: true, size: 30 },
    ], current: 'config.dae' });
    seed(ss, 'confFile', { name: 'config.dae', content: 'entry content' });
    const env = makeEnv('/ui/dae_conf.html', ss, { ls: { 'dae.confFile': 'config.d/dns.dae' } });
    const fetched = [];
    const apiJSON = async (url) => {
      fetched.push(String(url));
      if (String(url).includes('/api/config/files')) {
        return { files: [
          { name: 'config.dae', kind: 'entry', included: true, size: 20 },
          { name: 'config.d/dns.dae', kind: 'include', included: true, size: 30 },
        ] };
      }
      return { content: 'dns content', sha256: 'sha-dns' };
    };
    new Function('document','window','t','I18N','CHART','api','apiJSON','setTimeout','clearTimeout','setInterval','clearInterval','console','localStorage',
      inlineOf('dae_conf.html'))(
      env.doc, env.win, env.win.I18N.t, env.win.I18N, env.win.CHART, () => new Promise(() => {}), apiJSON,
      () => 0, () => {}, () => 0, () => {}, console, env.localStorage);
    env.doc._ev.DOMContentLoaded();
    eq('dae_conf: 记住的文件与缓存不一致时不闪旧文件内容',
      [env.byId['contentArea'].value, env.byId['editingName'].textContent], ['', '']);
    await flush();
    eq('dae_conf: 按记住的文件加载目标配置',
      [env.byId['editingName'].textContent, env.byId['contentArea'].value, fetched.some(u => u.includes('config.d%2Fdns.dae'))],
      ['config.d/dns.dae', 'dns content', true]);
  }

  // ---- 8. dae_log.html 同步水合 (表格模式 & raw 模式) ----
  {
    const sampleLine = 'time="Dec 02 13:02:25" level=info msg="[TCP4] 192.168.16.10:1234 <-> example.com:443" network=tcp4 outbound=mix policy=p dialer=d';
    const ss = makeSS();
    seed(ss, 'logTable', { total: 5, lines: [sampleLine] });
    let failTable;
    const env = makeEnv('/ui/dae_log.html', ss);
    env.byId['page-size'] = makeEl('select', env.byId);
    env.byId['page-size'].value = '100';
    env.byId['followToggle'] = makeEl('input', env.byId);
    env.byId['followToggle'].checked = true;
    env.byId['rawFollowToggle'] = makeEl('input', env.byId);
    env.byId['rawFollowToggle'].checked = true;
    let streamCount = 0;
    const api = () => new Promise((_res, rej) => { failTable = rej; });
    const apiStream = () => { streamCount++; return { close() {} }; };
    new Function('window','document','I18N','t','api','apiJSON','apiStream','fetch','localStorage','navigator','history','location','URL','URLSearchParams','matchMedia','setTimeout','clearTimeout','setInterval','console','confirm','requestAnimationFrame','loadClients','clientLabel','describeClient','splitHostPort','attachSrcCell','dstPopup','lookupIPOf','midEllipsis','EXPLAIN',
      inlineOf('dae_log.html'))(
      env.win, env.doc, env.win.I18N, env.win.I18N.t, api, async () => ({}), apiStream, () => new Promise(() => {}),
      env.localStorage, env.win.navigator, env.win.history, env.win.location, URL, URLSearchParams,
      env.win.matchMedia, () => 0, () => {}, () => 0, console, () => true, fn => fn(),
      env.apiMod.loadClients, env.apiMod.clientLabel, env.apiMod.describeClient, env.apiMod.splitHostPort,
      env.apiMod.attachSrcCell, env.apiMod.dstPopup, env.apiMod.lookupIPOf, (s) => s, env.win.EXPLAIN);
    env.doc._ev.DOMContentLoaded();
    eq('dae_log(table): 首帧水合显示表格行且不隐藏、不提前开流',
      [env.byId['table-body'].children.length, env.byId['table-section'].classList.contains('hidden'), streamCount],
      [1, false, 0]);
    failTable(new Error('log_level_too_high'));
    await flush();
    eq('dae_log(table): 首刷失败(如 409)时隐藏过期表格并清掉缓存',
      [env.byId['table-section'].classList.contains('hidden'), ss.getItem('dae.snap.logTable')],
      [true, null]);

    // raw 模式
    const ssR = makeSS();
    seed(ssR, 'logRaw', { totalCount: 2, lines: ['raw line 1', 'raw line 2'] });
    const envR = makeEnv('/ui/dae_log.html', ssR, { hash: '#mode=raw' });
    envR.byId['page-size'] = makeEl('select', envR.byId);
    envR.byId['page-size'].value = '100';
    envR.byId['followToggle'] = makeEl('input', envR.byId);
    envR.byId['followToggle'].checked = true;
    envR.byId['rawFollowToggle'] = makeEl('input', envR.byId);
    envR.byId['rawFollowToggle'].checked = true;
    new Function('window','document','I18N','t','api','apiJSON','apiStream','fetch','localStorage','navigator','history','location','URL','URLSearchParams','matchMedia','setTimeout','clearTimeout','setInterval','console','confirm','requestAnimationFrame','loadClients','clientLabel','describeClient','splitHostPort','attachSrcCell','dstPopup','lookupIPOf','midEllipsis','EXPLAIN',
      inlineOf('dae_log.html'))(
      envR.win, envR.doc, envR.win.I18N, envR.win.I18N.t, () => new Promise(() => {}), () => new Promise(() => {}), () => ({ close() {} }),
      () => new Promise(() => {}), envR.localStorage, envR.win.navigator, envR.win.history, envR.win.location,
      URL, URLSearchParams, envR.win.matchMedia, () => 0, () => {}, () => 0, console, () => true, fn => fn(),
      envR.apiMod.loadClients, envR.apiMod.clientLabel, envR.apiMod.describeClient, envR.apiMod.splitHostPort,
      envR.apiMod.attachSrcCell, envR.apiMod.dstPopup, envR.apiMod.lookupIPOf, (s) => s, envR.win.EXPLAIN);
    envR.doc._ev.DOMContentLoaded();
    eq('dae_log(raw): 首帧水合显示 #logView 且隐藏加载提示',
      [/raw line 1/.test(envR.byId['logView'].innerHTML), envR.byId['logView'].classList.contains('hidden'), envR.byId['rawLoadingSection'].classList.contains('hidden')],
      [true, false, true]);
  }

  console.log(fail ? 'FAIL' : 'ok   全部通过');
  process.exit(fail ? 1 : 0);
})();

function envBlocks(text) {
  const out = [];
  let block = null, need = 0;
  for (const line of text.split('\n')) {
    if (!line) continue;
    if (line.startsWith('#schema ')) { need = parseInt(line.slice(8), 10) || 0; block = { schema: [], rows: [] }; out.push(block); continue; }
    if (line === '#samples') continue;
    if (!block) continue;
    if (block.schema.length < need) { block.schema.push(line); continue; }
    const f = line.split(' ');
    const row = [parseInt(f[0], 10)];
    for (let i = 1; i < f.length; i++) row.push(parseInt(f[i], 10));
    block.rows.push(row);
  }
  return out;
}

function collectHtml(node) {
  if (!node) return '';
  let s = node.innerHTML || '';
  for (const c of node.children || []) s += collectHtml(c);
  return s;
}
