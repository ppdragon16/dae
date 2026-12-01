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
