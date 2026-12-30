// SPDX-License-Identifier: AGPL-3.0-only

// ---- dae control API helpers (shared by all pages) ----
// 刷新/切页首屏快照缓存: 统一挂在 sessionStorage (同标签页内有效),
// 始终通过 window.sessionStorage 访问以兼容 Node 测试桩。
const SNAP_PREFIX = 'dae.snap.';
const SNAP_DEFAULT_MAX_LEN = 512 * 1024;
const SNAP_KNOWN_KEYS = [
  'dae.navStatus',
  'dae.indexRealtime',
  'dae.indexHistory',
  SNAP_PREFIX + 'clients',
  SNAP_PREFIX + 'buffer',
  SNAP_PREFIX + 'trafficLive',
  SNAP_PREFIX + 'trafficHistory',
  SNAP_PREFIX + 'dnsHistory',
  SNAP_PREFIX + 'dnsStatic',
  SNAP_PREFIX + 'dnsTop',
  SNAP_PREFIX + 'dialerList',
  SNAP_PREFIX + 'dialerLat',
  SNAP_PREFIX + 'dialerRetired',
  SNAP_PREFIX + 'dialerRedirects',
  SNAP_PREFIX + 'dialerTrend',
  SNAP_PREFIX + 'connList',
  SNAP_PREFIX + 'connTrend',
  SNAP_PREFIX + 'confFiles',
  SNAP_PREFIX + 'confFile',
  SNAP_PREFIX + 'logTable',
  SNAP_PREFIX + 'logRaw',
];

function snapStorage() {
  try {
    return (typeof window !== 'undefined' && window && window.sessionStorage) || null;
  } catch (_) {
    return null;
  }
}

function snapReadEntry(key, ttlMs) {
  const ss = snapStorage();
  if (!ss || !ss.getItem) return null;
  try {
    const raw = ss.getItem(SNAP_PREFIX + key);
    if (!raw) return null;
    const obj = JSON.parse(raw);
    if (!obj || typeof obj.ts !== 'number') return null;
    const age = Date.now() - obj.ts;
    if (age < -5000) return null;
    if (typeof ttlMs === 'number' && age > ttlMs) return null;
    return obj;
  } catch (_) {
    return null;
  }
}

function snapRead(key, ttlMs) {
  const entry = snapReadEntry(key, ttlMs);
  return entry ? entry.data : null;
}

function snapRemoveRaw(ss, fullKey) {
  try {
    if (ss.removeItem) ss.removeItem(fullKey);
    else if (ss.setItem) ss.setItem(fullKey, '');
  } catch (_) {}
}

function snapWrite(key, data, maxLen) {
  const ss = snapStorage();
  if (!ss || !ss.setItem) return false;
  const fullKey = SNAP_PREFIX + key;
  const limit = maxLen || SNAP_DEFAULT_MAX_LEN;
  let json;
  try {
    json = JSON.stringify({ ts: Date.now(), data });
  } catch (_) {
    return false;
  }
  if (!json || json.length > limit) return false;
  try {
    ss.setItem(fullKey, json);
    return true;
  } catch (_) {
    // QuotaExceededError: 淘汰最旧的其他 dae.snap.* 条目后再试一次
    try {
      let oldestKey = null;
      let oldestTs = Infinity;
      const len = typeof ss.length === 'number' ? ss.length : 0;
      if (ss.key && len > 0) {
        for (let i = 0; i < len; i++) {
          const k = ss.key(i);
          if (!k || k === fullKey || k.indexOf(SNAP_PREFIX) !== 0) continue;
          let ts = 0;
          try {
            const parsed = JSON.parse(ss.getItem(k) || 'null');
            if (parsed && typeof parsed.ts === 'number') ts = parsed.ts;
          } catch (_) {}
          if (ts < oldestTs) { oldestTs = ts; oldestKey = k; }
        }
      }
      if (oldestKey) {
        snapRemoveRaw(ss, oldestKey);
        ss.setItem(fullKey, json);
        return true;
      }
    } catch (_) {}
    return false;
  }
}

function snapRemove(key) {
  const ss = snapStorage();
  if (!ss) return;
  snapRemoveRaw(ss, SNAP_PREFIX + key);
}

function snapClearAll() {
  const ss = snapStorage();
  if (!ss) return;
  const keys = new Set(SNAP_KNOWN_KEYS);
  try {
    const len = typeof ss.length === 'number' ? ss.length : 0;
    if (ss.key && len > 0) {
      for (let i = 0; i < len; i++) {
        const k = ss.key(i);
        if (k && (k.indexOf(SNAP_PREFIX) === 0 ||
            k === 'dae.navStatus' ||
            k === 'dae.indexRealtime' ||
            k === 'dae.indexHistory')) {
          keys.add(k);
        }
      }
    }
  } catch (_) {}
  keys.forEach(k => snapRemoveRaw(ss, k));
}

const UI_SNAP = {
  read: snapRead,
  readEntry: snapReadEntry,
  write: snapWrite,
  remove: snapRemove,
  clearAll: snapClearAll,
};
if (typeof window !== 'undefined' && window) window.UI_SNAP = UI_SNAP;

// 认证走 cookie 会话: 第一次调用时若还没有会话, 用输入的 token 调
// POST /api/auth/login 换一个 HttpOnly cookie; 之后浏览器对每个 /api 请求
// 自动附带, 脚本本身不再接触 token (HttpOnly 也读不到)。
let sessionPending = null;
// 已确认有有效会话: 一次成功探测(或 401 失效)之后, 后面的 api() 不再每次都先发
// 一个 /api/status 探针。面板每秒轮询时, 之前每次都会多带一个探针请求
// (traffic/index 都是每秒 2 个请求而不是 1 个)。会话失效时由 api() 的 401 分支
// 把这里清回未知, 下一次调用再走探测/登录流程。
let sessionOk = false;
// 用户把 token 输入框取消了: 本页不再自动弹 (面板每秒轮询会把框弹成连环),
// 刷新页面后才会再弹。顶栏仍会显示"需要 Token"。
let promptSuppressed = false;

async function apiErrorMessage(resp) {
  let msg = `HTTP ${resp.status}`;
  try {
    const body = await resp.json();
    if (body && body.message) msg = body.message;
  } catch (_) {}
  return msg;
}

// 多个调用方同时发现"没有会话"时只登录一次: 顶栏的状态探测和页面第一次 api()
// 会在加载时几乎同时触发, 否则会连着弹两个输入框。
function markSessionOk() {
  sessionOk = true;
  promptSuppressed = false;
}

async function ensureSession(force = false) {
  if (sessionOk && !force) return;
  if (sessionPending) return sessionPending;
  if (promptSuppressed) throw new Error('需要 API Token（刷新页面后重新输入）');
  sessionPending = (async () => {
    const probe = await fetch('/api/status');
    if (probe.ok) { // 已有有效会话
      sessionOk = true;
      return;
    }
    // 只有 401 才是"没有会话 / 会话失效". 403 / 429 / 5xx (api_token 未配置、
    // 认证限流、反代在服务重启期间回的 502/503) 都是暂时性的: 不能当成没登录去
    // 弹 token 框 (cookie 其实是好的), 抛错让调用方/顶栏显示 API 不可用,
    // 下一轮再探 — 会话状态保持未知, 服务恢复后自动继续.
    if (probe.status !== 401) {
      throw new Error('API 暂时不可用: HTTP ' + probe.status);
    }
    const token = prompt('请输入 API Token（api_token，将与服务端换取 HttpOnly 会话 cookie）:');
    if (!token) {
      promptSuppressed = true;
      throw new Error('需要 API Token（刷新页面后重新输入）');
    }
    const resp = await fetch('/api/auth/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ token })
    });
    if (!resp.ok) throw new Error('登录失败: ' + await apiErrorMessage(resp));
    sessionOk = true;
  })();
  try {
    return await sessionPending;
  } finally {
    sessionPending = null;
  }
}

// /api 请求拿到响应 = 网络和 API 服务都是通的: 告诉顶栏 (nav.js 监听 dae-api-ok)
// 马上重探一次状态. 顶栏当前已是 ok 时不发请求, 所以平时没有额外开销.
function notifyApiOk() {
  try {
    var CE = (typeof CustomEvent === 'function') ? CustomEvent
      : (typeof window !== 'undefined' && window.CustomEvent) ? window.CustomEvent : null;
    if (CE && document && document.dispatchEvent) document.dispatchEvent(new CE('dae-api-ok'));
  } catch (_) {}
}

async function api(path, opts = {}) {
  await ensureSession();
  const resp = await fetch(path, opts);
  if (resp.status === 401) {
    // 会话失效（如服务端换了 api_token）: 清掉本地状态让下次重新探测/登录。
    // 不在这里主动 logout: 那会删掉 dae_token cookie, 而单次 401 可能只是瞬时
    // 的 (服务重启/代理抖动), 删了之后连本来有效的会话也回不来了; 下次探测若
    // 仍是 401, 登录流程会用新 cookie 覆盖旧的.
    sessionOk = false;
    clientsTable = null;
    clientsLoadedAt = 0;
    macNameIndex = null;
    snapClearAll();
    throw new Error('会话已失效，刷新页面重新登录');
  }
  notifyApiOk();
  return resp;
}
async function apiText(path, opts = {}) {
  const resp = await api(path, opts);
  if (!resp.ok) throw new Error(await apiErrorMessage(resp));
  return resp.text();
}
async function apiJSON(path, opts = {}) {
  const resp = await api(path, opts);
  if (!resp.ok) throw new Error(await apiErrorMessage(resp));
  return resp.json();
}

// ---- NDJSON 长连接 ----
// 服务端一行一个 JSON 对象 (如 /api/log/raw?stream=1、/api/connections?stream=1)。
// 返回句柄: { close() }。断线或服务端关闭时回调 onError, 由页面决定是否重连。
function apiStream(path, handlers) {
  const onMessage = (handlers && handlers.onMessage) || (() => {});
  const onError = (handlers && handlers.onError) || (() => {});
  const ctrl = new AbortController();
  let closed = false;

  (async () => {
    try {
      await ensureSession();
      const resp = await fetch(path, { signal: ctrl.signal });
      if (resp.status === 401) {
        sessionOk = false;
        clientsTable = null;
        clientsLoadedAt = 0;
        macNameIndex = null;
        snapClearAll();
      }
      if (!resp.ok) throw new Error('HTTP ' + resp.status);
      notifyApiOk();
      const reader = resp.body.getReader();
      const decoder = new TextDecoder();
      let buf = '';
      for (;;) {
        const { value, done } = await reader.read();
        if (done) break;
        buf += decoder.decode(value, { stream: true });
        let idx;
        while ((idx = buf.indexOf('\n')) >= 0) {
          const line = buf.slice(0, idx);
          buf = buf.slice(idx + 1);
          if (!line.trim()) continue;
          let msg;
          try { msg = JSON.parse(line); } catch (_) { continue; }
          onMessage(msg);
        }
      }
      if (!closed) onError(new Error('stream ended'));
    } catch (err) {
      if (!closed) onError(err);
    }
  })();

  return {
    close() {
      closed = true;
      try { ctrl.abort(); } catch (_) {}
    }
  };
}

// 回到页面时执行一次。后台标签页的定时器会被浏览器节流 (Chrome 对长时间隐藏的
// 页面可以压到一分钟一次), 所以"回来先刷一次 + 重建定时器"才是即时的。
function onPageVisible(fn) {
  if (!document || !document.addEventListener) return;
  document.addEventListener('visibilitychange', () => {
    if (!document.hidden) fn();
  });
}

// ---- 客户端名字 (GET /api/clients) ----
// 面板拿源地址标设备名: 名字 -> MAC -> 原地址。整张表一次取回, 之后复用;
// 拿不到就退回地址, 面板功能不受影响。
let clientsTable = null;
let clientsLoading = null;
let clientsLoadedAt = 0;
// 名字表 5 分钟刷一次: 长期开着的面板也能看到新上线的设备
const CLIENTS_TTL_MS = 5 * 60 * 1000;

(function hydrateClients() {
  const entry = snapReadEntry('clients', CLIENTS_TTL_MS);
  if (entry && entry.data && typeof entry.data === 'object') {
    clientsTable = entry.data;
    clientsLoadedAt = entry.ts;
  }
})();

async function loadClients() {
  if (clientsTable && Date.now() - clientsLoadedAt < CLIENTS_TTL_MS) return clientsTable;
  if (!clientsLoading) {
    clientsLoading = apiJSON('/api/clients')
      .then(d => {
        clientsTable = (d && d.clients) || {};
        clientsLoadedAt = Date.now();
        macNameIndex = null;
        snapWrite('clients', clientsTable, 128 * 1024);
        return clientsTable;
      })
      .catch(() => (clientsTable = clientsTable || {}))
      .finally(() => { clientsLoading = null; });
  }
  return clientsLoading;
}

// "[2408::1]:443" / "1.2.3.4:443" / "fe80::1%eth0" -> "2408::1" / "1.2.3.4" / "fe80::1"
function clientAddrKey(s) {
  s = String(s || '').trim();
  if (!s) return '';
  if (s[0] === '[') {
    const i = s.indexOf(']');
    if (i > 0) s = s.slice(1, i);
  } else {
    const colons = s.split(':').length - 1;
    if (colons === 1) s = s.slice(0, s.indexOf(':'));   // v4:port
  }
  const pct = s.indexOf('%');
  if (pct >= 0) s = s.slice(0, pct);
  s = s.toLowerCase();
  // 连接面板的 src 是 IPv4-mapped 的 IPv6 ("::ffff:192.168.16.99"), 而名字表
  // 的键是裸 IPv4 (服务端 Unmap 过): 映射回去才能命中
  const mapped = /^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/.exec(s);
  if (mapped) s = mapped[1];
  return s;
}

// 日志页的 src 单元格是 "[TCP4] 1.2.3.4:443" / "[DNS] [fdfe::1]:64242",
// 连接页的是裸 "1.2.3.4:443": 把协议标签拆出来, 名字以外原样保留。
// 标签里不会有冒号, 所以不会把 "[2408::1]:443" 误当成标签。
// "host:port" / "[v6]:port" -> { host, port }; 没有端口时 port 为空。
// 两个面板都用它 (以前只有连接面板有一份 splitAddr)。
function splitHostPort(s) {
  const m = String(s || '').match(/^\[?(.*?)\]?:(\d+)$/);
  return m ? { host: m[1], port: m[2] } : { host: s || '', port: '' };
}

function splitClientCell(cell) {
  const s = String(cell || '').trim();
  const m = /^\[([A-Za-z][A-Za-z0-9()_-]*)\]\s+(.+)$/.exec(s);
  if (m) return { tag: m[1], addr: m[2] };
  return { tag: '', addr: s };
}

// MAC -> 名字的索引: 日志行里自带 mac="..." (连客户端网卡的真实来源),
// 所以即使邻居表项过期、甚至地址从没被主机看到过, 也能按 MAC 查到名字。
let macNameIndex = null;
function rebuildMacNameIndex() {
  macNameIndex = {};
  if (!clientsTable) return macNameIndex;
  for (const key in clientsTable) {
    const c = clientsTable[key];
    if (c && c.mac && c.name && !macNameIndex[c.mac]) macNameIndex[c.mac] = c.name;
  }
  return macNameIndex;
}
function nameByMac(mac) {
  const key = String(mac || '').toLowerCase();
  if (!key) return '';
  if (!macNameIndex) rebuildMacNameIndex();
  return macNameIndex[key] || '';
}

// 单元格对应的客户端信息: 地址 / MAC / 名字, 供 popup 展示。
// macHint 是日志行自带的那一行的来源 MAC, 优先级: 表里的名字(按地址) ->
// 按该 MAC 查到的名字 -> 表里的 MAC -> 行里的 MAC。
function describeClient(cell, macHint) {
  const { addr } = splitClientCell(cell);
  const key = clientAddrKey(addr);
  const c = key && clientsTable && clientsTable[key];
  const mac = (c && c.mac) || String(macHint || '').toLowerCase() || '';
  return {
    addr: key,
    mac: mac,
    name: (c && c.name) || nameByMac(mac),
  };
}

// 取单元格对应的显示名 (名字 -> MAC -> '' 由调用方退回地址);
// macHint 是该行日志自带的来源 MAC。
// 中间省略: 尾部保留可读部分 —— 默认最后两段域名 (注册域 + TLD) 以及末尾端口,
// 省略号落在中间, 长度填满 maxLen (省略后不会明显变短)。日志面板的目标/域名列
// 和连接面板的目标列共用这一份, 差异用参数表达。
//   midEllipsis('b2607f…3300.proxy.googlers.com:443', 40)
//     -> 'b2607f8b048001000006895d…googlers.com:443'
// opts.reservePort: 端口 (:443 / ]:443) 原样保留 (默认 true)
// opts.tailLabels:  尾部保留几段 (默认 2)
function midEllipsis(text, maxLen, opts) {
  const o = opts || {};
  if (!text || !maxLen || text.length <= maxLen) return text;
  const tailLabels = o.tailLabels === undefined ? 2 : o.tailLabels;
  // 先把末尾端口摘掉, 让域名部分单独算: 端口永远原样贴在最后
  let body = text;
  let port = '';
  if (o.reservePort !== false) {
    const m = /(:\d{1,5})$/.exec(text);
    if (m && m.index > 0) {
      port = m[1];
      body = text.slice(0, m.index);
    }
  }
  // 尾部 = 最后 tailLabels 段
  let tail = '';
  if (tailLabels > 0 && body.indexOf('.') >= 0) {
    const parts = body.split('.');
    if (parts.length > tailLabels) tail = parts.slice(-tailLabels).join('.');
  }
  const budget = maxLen - 1 - port.length;
  // 尾巴不可用 (没有点/太长/预算不够) 时退回对称的中间省略, 仍填满 maxLen
  if (!tail || tail.length >= budget - 2) {
    const keep = Math.max(2, Math.floor((maxLen - 1) / 2));
    return text.slice(0, keep) + '…' + text.slice(-(maxLen - 1 - keep));
  }
  const head = body.slice(0, budget - tail.length).replace(/\.+$/, '');
  return head + '…' + tail + port;
}

function clientLabel(cell, macHint) {
  const info = describeClient(cell, macHint);
  const label = info.name || info.mac || '';
  if (!label) return '';
  const { tag } = splitClientCell(cell);
  return tag ? '[' + tag + '] ' + label : label;
}

// ---- 弹窗 (src 设备信息 / dst 域名反查共用) ----
// 两个面板的 src 和 dst 都用这一个实现: 固定定位 (打开后不跟滚动和重画跑),
// 点它自己 / ✕ / 同一格 / 空白 / Esc 关闭; 正在选文字 (拖选或长按) 时不关。
let popupEl = null;
let popupAnchor = null;
let popupStyleReady = false;

function injectPopupStyle() {
  if (popupStyleReady || document.getElementById('client-popup-style')) return;
  popupStyleReady = true;
  const style = document.createElement('style');
  style.id = 'client-popup-style';
  style.textContent = `
#client-popup {
  position: fixed;
  z-index: 260;
  max-width: calc(100vw - 16px);
  padding: 8px 10px 9px;
  border-radius: 10px;
  border: 1px solid var(--divider-color, #ddd);
  background: var(--card-bg, #fff);
  color: var(--text-color, #111);
  box-shadow: 0 6px 18px rgba(0, 0, 0, .18);
  font-size: 12px;
  cursor: pointer;
  -webkit-user-select: text;
  user-select: text;
  -webkit-touch-callout: default;
}
#client-popup .cp-head {
  font-weight: 600;
  padding-right: 14px;
  margin-bottom: 4px;
  word-break: break-all;
}
#client-popup .cp-kv { display: flex; gap: 8px; padding: 1px 0; }
#client-popup .cp-kv .k { color: var(--grey, #888); min-width: 2.6em; }
#client-popup .cp-kv .v { word-break: break-all; }
#client-popup .cp-title {
  margin-top: 4px;
  font-size: 11.5px;
  color: var(--grey, #888);
}
#client-popup .cp-list { max-height: 15rem; overflow-y: auto; }
#client-popup .cp-list .cp-kv { padding: 3px 0; border-top: 1px solid var(--divider-color, #eee); }
#client-popup .cp-list .cp-kv:first-child { border-top: 0; }
#client-popup .cp-note { color: var(--grey, #888); padding-right: 14px; }
#client-popup .cp-close {
  position: absolute;
  top: 4px;
  right: 6px;
  border: 0;
  background: none;
  color: var(--grey, #888);
  font-size: 15px;
  line-height: 1;
  cursor: pointer;
}
/* 可点的单元格 (两个面板共用这个观感) */
td.alias-toggle, td.lookup-cell, td.text-toggle { cursor: pointer; }
`;
  document.head.appendChild(style);
}

// 用户正在弹窗里选文字 (鼠标拖选或手机长按): 这时不能关, 否则选区立刻没了
function popupHasSelection() {
  if (typeof window === 'undefined' || !window.getSelection) return false;
  const sel = window.getSelection();
  return !!(sel && !sel.isCollapsed && String(sel.toString()).length > 0);
}

function closePopup() {
  if (popupEl && popupEl.parentNode) popupEl.parentNode.removeChild(popupEl);
  popupEl = null;
  popupAnchor = null;
}

// spec: { head, rows: [[k, v]], title, list: [[k, v]], note }
function renderPopupContent(el, spec) {
  el.innerHTML = '';
  const closeBtn = document.createElement('button');
  closeBtn.className = 'cp-close';
  closeBtn.innerHTML = '&times;';
  closeBtn.title = _t('common.close');
  closeBtn.addEventListener('click', (e) => { e.stopPropagation(); closePopup(); });
  el.appendChild(closeBtn);

  if (spec.head) {
    const head = document.createElement('div');
    head.className = 'cp-head';
    head.textContent = spec.head;
    el.appendChild(head);
  }
  const kv = (k, v, box) => {
    const row = document.createElement('div');
    row.className = 'cp-kv';
    const key = document.createElement('span');
    key.className = 'k';
    key.textContent = k;
    const val = document.createElement('span');
    val.className = 'v';
    val.textContent = v;
    row.appendChild(key);
    row.appendChild(val);
    box.appendChild(row);
  };
  (spec.rows || []).forEach(([k, v]) => kv(k, v, el));
  if (spec.title) {
    const title = document.createElement('div');
    title.className = 'cp-title';
    title.textContent = spec.title;
    el.appendChild(title);
  }
  if (spec.list && spec.list.length) {
    const list = document.createElement('div');
    list.className = 'cp-list';
    spec.list.forEach(([k, v]) => kv(k, v, list));
    el.appendChild(list);
  }
  if (spec.note) {
    const note = document.createElement('div');
    note.className = 'cp-note';
    note.textContent = spec.note;
    el.appendChild(note);
  }
}

function showPopup(anchor, spec) {
  injectPopupStyle();
  const el = document.createElement('div');
  el.id = 'client-popup';
  el.addEventListener('click', (e) => {
    if (popupHasSelection()) return;   // 刚选完文字, 别关
    e.stopPropagation();
    closePopup();
  });
  renderPopupContent(el, spec);
  document.body.appendChild(el);
  popupEl = el;
  popupAnchor = anchor;
  positionPopup(el, anchor);
}

function updatePopup(spec) {
  if (!popupEl) return;
  renderPopupContent(popupEl, spec);
  positionPopup(popupEl, popupAnchor);
}

// 同一个单元格再点一次 = 关掉; 返回是否真的打开了
function togglePopup(anchor, build) {
  if (popupEl && popupAnchor === anchor) {
    closePopup();
    return false;
  }
  closePopup();
  showPopup(anchor, build());
  return true;
}

// 视口坐标, 定位一次就够 (之后滚动/重画都不动它)
function positionPopup(el, anchor) {
  if (!anchor || !anchor.getBoundingClientRect) return;
  const rect = anchor.getBoundingClientRect();
  const br = el.getBoundingClientRect();
  const vw = window.innerWidth || document.documentElement.clientWidth || 0;
  const vh = window.innerHeight || document.documentElement.clientHeight || 0;
  let left = rect.right + 8;
  let top = rect.top;
  if (left + br.width > vw - 8) left = rect.left - br.width - 8;
  if (left < 8) { left = 8; top = rect.bottom + 8; }
  if (top + br.height > vh - 8) top = Math.max(8, vh - br.height - 8);
  el.style.left = left + 'px';
  el.style.top = top + 'px';
}

// _t: 本地别名 (check_keys.js 认识这个写法), 没有 i18n 时退回 key
function _t(k, vars) {
  return typeof t === 'function' ? t(k, vars) : k;
}

// ---- src: 设备信息 ----
function clientPopup(anchor, cellText, macHint) {
  const info = describeClient(cellText, macHint);
  const rows = [];
  if (info.addr) rows.push([_t('log.bubble.ip'), info.addr]);
  if (info.mac) rows.push([_t('log.bubble.mac'), info.mac]);
  if (info.name) rows.push([_t('log.bubble.name'), info.name]);
  if (!rows.length) rows.push([_t('log.bubble.ip'), _t('log.bubble.unknown')]);
  togglePopup(anchor, () => ({ head: cellText, rows }));
}

// 单元格对应的地址, 只在它确实是 IP 时返回 (域名不用反查)
function lookupIPOf(cellText) {
  const { addr } = splitClientCell(cellText);
  const key = clientAddrKey(addr);
  if (!key) return '';
  if (key.indexOf(':') >= 0) return key;                      // IPv6
  return /^\d{1,3}(\.\d{1,3}){3}$/.test(key) ? key : '';    // IPv4
}

// ---- 目标地址详情: 域名:端口 / IP:端口 ----
// 两个面板共用。缺域名就只显示 IP, 缺 IP 就只显示域名, 两个都没有就显示整段原文。
// opts: { domain, ip, port, head, text, lookup }
//   lookup: 只有 IP、没有域名时, 顺便反查这个 IP 见过的域名 (列表)
function dstPopup(anchor, opts) {
  const o = opts || {};
  // IPv6 要带方括号再拼端口, 否则 fdfe:...:7177:53 看不出哪个是端口
  const withPort = (host) => {
    if (!host) return '';
    if (!o.port) return host;
    const bare = host.charAt(0) === '[' ? host : (host.indexOf(':') >= 0 ? '[' + host + ']' : host);
    return bare + ':' + o.port;
  };
  const domain = withPort(o.domain);
  const ip = withPort(o.ip);
  const lookup = !!(o.lookup && o.ip && !o.domain);
  const build = (list) => {
    const spec = { head: o.head || '' };
    if (domain || ip) {
      spec.rows = [];
      if (domain) spec.rows.push([_t('log.bubble.domain'), domain]);
      if (ip) spec.rows.push([_t('log.bubble.ip'), ip]);
    } else {
      spec.rows = [[_t('common.fullText'), o.text || '']];
    }
    if (lookup) {
      if (list && list.length) {
        spec.title = _t('log.lookup.title', { n: list.length });
        spec.list = list;
      } else {
        spec.note = list ? _t('log.lookup.notFound') : _t('log.lookup.pending');
      }
    }
    return spec;
  };
  if (!togglePopup(anchor, () => build(null))) return;
  if (!lookup) return;
  const host = o.ip;
  apiJSON('/api/lookup/' + encodeURIComponent(host)).then((results) => {
    if (popupAnchor !== anchor) return;
    const list = (results || []).map(r => [r.qname, 'TTL ' + parseInt(r.ttl, 10)]);
    updatePopup(build(list));
  }).catch((err) => {
    if (popupAnchor !== anchor) return;
    const spec = build([]);
    spec.note = _t('log.lookup.failed', { msg: err.message });
    updatePopup(spec);
  });
}

// ---- 被省略的长文本: 点一下看全文 ----
// 表格里 midEllipsis 截断过的单元格, 桌面靠 title 悬停, 手机没有 hover, 所以再
// 给一个点击入口 (与其它单元格一致: 再点一次关掉, 点空白/Esc 也关)。
function textPopup(anchor, label, text) {
  togglePopup(anchor, () => ({
    head: label || '',
    rows: [[_t('common.fullText'), text]],
  }));
}

function attachTextCell(td, text, label) {
  if (!td) return;
  td.classList.add('text-toggle');
  td.addEventListener('click', (e) => {
    e.stopPropagation();
    textPopup(td, label, text);
  });
}

// ---- 把行为接到单元格上 (两个面板共用) ----
// src: 设备名/MAC/IP
function attachSrcCell(td, srcText, macHint) {
  if (!td) return;
  td.classList.add('alias-toggle');
  td.addEventListener('click', (e) => {
    e.stopPropagation();
    clientPopup(td, srcText, macHint || '');
  });
}

if (typeof document !== 'undefined' && document.addEventListener) {
  document.addEventListener('click', (e) => {
    if (!popupEl) return;
    if (popupHasSelection()) return;   // 选区还在 (可能是从弹窗里拖出来的)
    if (popupEl.contains(e.target)) return;
    closePopup();
  });
  document.addEventListener('keydown', (e) => {
    if (popupEl && e.key === 'Escape') closePopup();
  });
}
