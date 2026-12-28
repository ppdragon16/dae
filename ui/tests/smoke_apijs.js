// api.js 的会话探测缓存: 首次 api() 探测一次 /api/status, 之后不再每次探测;
// 401 时清回未知, 下一次再探; ensureSession(true) 强制再探.
// 只有探测 401 才弹 token; 429/403/5xx 是暂时性错误, 不弹. 401 也不主动登出删 cookie.
const path = require('path');
const UI = path.join(__dirname, '..');
const fs = require('fs');
const src = fs.readFileSync(UI + '/api.js', 'utf8');

let calls = [];
let statusSeq = []; // /api/status 的响应码序列 (空了默认 200)
let apiSeq = [];    // 普通 API 的响应码序列 (空了默认 200)
let prompts = 0;

const resp = (status) => ({
  ok: status >= 200 && status < 300,
  status,
  text: async () => 'x',
  json: async () => ({}),
});
const fetchStub = (url) => {
  calls.push(String(url));
  if (String(url) === '/api/status') {
    const st = statusSeq.length ? statusSeq.shift() : 200;
    return Promise.resolve({ ok: st === 200, status: st, json: async () => ({ ok: true }) });
  }
  if (String(url) === '/api/auth/login' || String(url) === '/api/auth/logout') {
    return Promise.resolve(resp(200));
  }
  const st = apiSeq.length ? apiSeq.shift() : 200;
  return Promise.resolve(resp(st));
};
const fn = new Function('window', 'document', 'fetch', 'prompt', 'AbortController', 'TextDecoder', 'console',
  src + `return { api, apiJSON, apiText, ensureSession };`);
let promptAnswer = 'tok';   // prompt() 的返回值 (null = 用户取消)
const mod = fn({}, {}, fetchStub, () => { prompts++; return promptAnswer; }, AbortController, TextDecoder, console);

let fail = 0;
const eq = (label, got, want) => {
  const ok = JSON.stringify(got) === JSON.stringify(want);
  if (!ok) fail++;
  console.log(`${ok ? 'ok  ' : 'FAIL'} ${label}: ${JSON.stringify(got)}${ok ? '' : ' want ' + JSON.stringify(want)}`);
};
const probes = () => calls.filter(u => u === '/api/status').length;

(async () => {
  await mod.apiJSON('/api/traffic');
  eq('首次请求探测一次 /api/status', probes(), 1);

  await mod.apiJSON('/api/traffic');
  await mod.apiJSON('/api/metrics');
  await mod.apiText('/api/traffic');
  eq('后续请求不再探测', probes(), 1);

  apiSeq = [401];
  let err = null;
  try { await mod.apiJSON('/api/traffic'); } catch (e) { err = e; }
  eq('401 抛会话失效', err && err.message.indexOf('会话已失效') === 0, true);
  eq('401 不再主动登出删 cookie', calls.filter(u => u === '/api/auth/logout').length, 0);
  await mod.apiJSON('/api/traffic');
  eq('401 后下一次重新探测 (成功)', probes(), 2);

  // 会话失效(API 401)后, 下一次调用会重新探测; 探测也 401 → 弹 token 登录并继续
  apiSeq = [401];
  try { await mod.apiJSON('/api/traffic'); } catch (e) {}
  statusSeq = [401];
  prompts = 0;
  await mod.apiJSON('/api/traffic');
  eq('探测 401 时弹一次 token', prompts, 1);
  eq('登录后继续请求', calls.filter(u => u === '/api/auth/login').length, 1);

  // 探测拿到 429/403/5xx (限流 / token 暂未配置 / 反代在服务重启期间回的 502):
  // 不能当成没登录去弹 token 框, 抛"API 暂时不可用", 服务恢复后自动继续
  {
    const beforeP = probes();
    statusSeq = [502];
    prompts = 0;
    let e = null;
    try { await mod.ensureSession(true); } catch (ex) { e = ex; }
    eq('探测 502 不弹 token 框', prompts, 0);
    eq('探测 502 抛 API 暂时不可用', e && e.message.indexOf('API 暂时不可用') === 0, true);
    eq('探测 502 会去探测 (没把会话当失效缓存住)', probes(), beforeP + 1);
    await mod.apiJSON('/api/traffic');
    eq('服务恢复后下一次调用自动继续 (不弹框)', prompts, 0);

    statusSeq = [429];
    prompts = 0;
    try { await mod.ensureSession(true); } catch (ex) {}
    eq('探测 429 (认证限流) 不弹 token 框', prompts, 0);

    statusSeq = [403];
    prompts = 0;
    try { await mod.ensureSession(true); } catch (ex) {}
    eq('探测 403 (token 未配置) 不弹 token 框', prompts, 0);
  }

  const before = probes();
  await mod.ensureSession(true);
  eq('ensureSession(true) 强制探测', probes(), before + 1);

  // 用户取消 token 框后, 本页不再自动弹 (刷新页面才算), 顶栏会显示"需要 Token"
  {
    apiSeq = [401];
    try { await mod.apiJSON('/api/traffic'); } catch (e) {}
    promptAnswer = null;
    statusSeq = [401];
    prompts = 0;
    try { await mod.apiJSON('/api/traffic'); } catch (e) {}
    eq('探测 401 且用户取消: 弹了一次', prompts, 1);
    prompts = 0;
    const p0 = probes();
    try { await mod.apiJSON('/api/traffic'); } catch (e) {}
    try { await mod.apiJSON('/api/traffic'); } catch (e) {}
    eq('取消后不再自动弹', prompts, 0);
    eq('取消后也不再反复探测 /api/status', probes() - p0, 0);
    promptAnswer = 'tok';
  }

  if (fail) { console.log('FAIL'); process.exit(1); }
  console.log('all ok');
})();
