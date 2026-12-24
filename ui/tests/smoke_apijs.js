// api.js 的会话探测缓存: 首次 api() 探测一次 /api/status, 之后不再每次探测;
// 401 时清回未知, 下一次再探; ensureSession(true) 强制再探。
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
const mod = fn({}, {}, fetchStub, () => { prompts++; return 'tok'; }, AbortController, TextDecoder, console);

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
  eq('401 后登出', calls.filter(u => u === '/api/auth/logout').length, 1);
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

  const before = probes();
  await mod.ensureSession(true);
  eq('ensureSession(true) 强制探测', probes(), before + 1);

  if (fail) { console.log('FAIL'); process.exit(1); }
  console.log('all ok');
})();
