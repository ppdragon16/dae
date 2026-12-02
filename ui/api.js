// SPDX-License-Identifier: AGPL-3.0-only

// ---- dae control API helpers (shared by all pages) ----
// 认证走 cookie 会话: 第一次调用时若还没有会话, 用输入的 token 调
// POST /api/auth/login 换一个 HttpOnly cookie; 之后浏览器对每个 /api 请求
// 自动附带, 脚本本身不再接触 token (HttpOnly 也读不到)。
let sessionPending = null;

// 多个调用方同时发现"没有会话"时只登录一次: 顶栏的状态探测和页面第一次 api()
// 会在加载时几乎同时触发, 否则会连着弹两个输入框。
async function ensureSession() {
  if (sessionPending) return sessionPending;
  sessionPending = (async () => {
    const probe = await fetch('/api/status');
    if (probe.ok) return; // 已有有效会话
    const token = prompt('请输入 API Token（api_token，将与服务端换取 HttpOnly 会话 cookie）:');
    if (!token) throw new Error('需要 API Token');
    const resp = await fetch('/api/auth/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ token })
    });
    if (!resp.ok) {
      let msg = `HTTP ${resp.status}`;
      try { const b = await resp.json(); if (b && b.message) msg = b.message; } catch (_) {}
      throw new Error('登录失败: ' + msg);
    }
  })();
  try {
    return await sessionPending;
  } finally {
    sessionPending = null;
  }
}

async function api(path, opts = {}) {
  await ensureSession();
  const resp = await fetch(path, opts);
  if (resp.status === 401) {
    // 会话失效（如服务端换了 api_token）: 清掉本地状态让下次重新登录。
    await fetch('/api/auth/logout', { method: 'POST' });
    throw new Error('会话已失效，刷新页面重新登录');
  }
  return resp;
}
async function apiText(path, opts = {}) {
  const resp = await api(path, opts);
  if (!resp.ok) {
    let msg = `HTTP ${resp.status}`;
    try {
      const body = await resp.json();
      if (body && body.message) msg = body.message;
    } catch (_) {}
    throw new Error(msg);
  }
  return resp.text();
}
async function apiJSON(path, opts = {}) {
  const resp = await api(path, opts);
  if (!resp.ok) {
    let msg = `HTTP ${resp.status}`;
    try {
      const body = await resp.json();
      if (body && body.message) msg = body.message;
    } catch (_) {}
    throw new Error(msg);
  }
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
      if (!resp.ok) throw new Error('HTTP ' + resp.status);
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

// ---- 客户端名字 (GET /api/clients) ----
// 面板拿源地址标设备名: 名字 -> MAC -> 原地址。整张表一次取回, 之后复用;
// 拿不到就退回地址, 面板功能不受影响。
let clientsTable = null;
let clientsLoading = null;
let clientsLoadedAt = 0;
// 名字表 5 分钟刷一次: 长期开着的面板也能看到新上线的设备
const CLIENTS_TTL_MS = 5 * 60 * 1000;

async function loadClients() {
  if (clientsTable && Date.now() - clientsLoadedAt < CLIENTS_TTL_MS) return clientsTable;
  if (!clientsLoading) {
    clientsLoading = apiJSON('/api/clients')
      .then(d => {
        clientsTable = (d && d.clients) || {};
        clientsLoadedAt = Date.now();
        macNameIndex = null;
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
function splitClientCell(cell) {
  const s = String(cell || '').trim();
  const m = /^\[([A-Za-z][A-Za-z0-9]*)\]\s+(.+)$/.exec(s);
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
function clientLabel(cell, macHint) {
  const info = describeClient(cell, macHint);
  const label = info.name || info.mac || '';
  if (!label) return '';
  const { tag } = splitClientCell(cell);
  return tag ? '[' + tag + '] ' + label : label;
}

// ---- 客户端详情 popup (日志页 / 连接页共用) ----
// 点一下 src 单元格: 固定定位, 不跟随滚动与表格重画; 点气泡本身 / ✕ / 空白处 /
// Esc 都关闭。列出的内容: 原始单元格文本 + IP / MAC / 名字。
let clientPopupEl = null;
let clientPopupAnchor = null;

function injectClientPopupStyle() {
  if (document.getElementById('client-popup-style')) return;
  const style = document.createElement('style');
  style.id = 'client-popup-style';
  style.textContent = `
#client-popup {
  position: fixed;
  z-index: 40;
  max-width: calc(100vw - 16px);
  padding: 8px 10px 9px;
  border-radius: 10px;
  border: 1px solid var(--divider-color, #ddd);
  background: var(--card-bg, #fff);
  color: var(--text-color, #111);
  box-shadow: 0 6px 18px rgba(0, 0, 0, .18);
  font-size: 12px;
  cursor: pointer;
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
`;
  document.head.appendChild(style);
}

function closeClientPopup() {
  if (clientPopupEl && clientPopupEl.parentNode) clientPopupEl.parentNode.removeChild(clientPopupEl);
  clientPopupEl = null;
  clientPopupAnchor = null;
}

// anchor: 被点的单元格; cellText: 单元格原文 (含 [TCP4] 标签和端口)
function clientPopup(anchor, cellText, macHint) {
  // 同一个单元格再点一下 = 关掉
  if (clientPopupEl && clientPopupAnchor === anchor) {
    closeClientPopup();
    return;
  }
  closeClientPopup();
  injectClientPopupStyle();

  const info = describeClient(cellText, macHint);
  const el = document.createElement('div');
  el.id = 'client-popup';
  el.addEventListener('click', (e) => { e.stopPropagation(); closeClientPopup(); });

  const closeBtn = document.createElement('button');
  closeBtn.className = 'cp-close';
  closeBtn.innerHTML = '&times;';
  closeBtn.addEventListener('click', (e) => { e.stopPropagation(); closeClientPopup(); });
  el.appendChild(closeBtn);

  const head = document.createElement('div');
  head.className = 'cp-head';
  head.textContent = cellText;
  el.appendChild(head);

  // _t: 本地别名 (check_keys.js 认识这个写法), 没有 i18n 时退回 key
  const _t = (k) => (typeof t === 'function' ? t(k) : k);
  const rows = [];
  if (info.addr) rows.push([_t('log.bubble.ip'), info.addr]);
  if (info.mac) rows.push([_t('log.bubble.mac'), info.mac]);
  if (info.name) rows.push([_t('log.bubble.name'), info.name]);
  if (!rows.length) rows.push([_t('log.bubble.ip'), _t('log.bubble.unknown')]);
  rows.forEach(([k, v]) => {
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
    el.appendChild(row);
  });

  document.body.appendChild(el);
  clientPopupEl = el;
  clientPopupAnchor = anchor;
  positionClientPopup(el, anchor);
}

// 视口坐标, 定位一次就够 (之后滚动/重画都不动它)
function positionClientPopup(el, anchor) {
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

if (typeof document !== 'undefined' && document.addEventListener) {
  document.addEventListener('click', (e) => {
    if (!clientPopupEl) return;
    if (clientPopupEl.contains(e.target)) return;
    closeClientPopup();
  });
  document.addEventListener('keydown', (e) => {
    if (clientPopupEl && e.key === 'Escape') closeClientPopup();
  });
}
