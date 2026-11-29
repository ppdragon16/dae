// api.js 的 apiStream: 把 NDJSON 数据流按行回调 (含跨 chunk 的半行)
const path = require('path');
const UI = path.join(__dirname, '..');

const fs = require('fs');
const src = fs.readFileSync(UI + '/api.js', 'utf8');

let chunks = [];
let ctrl = null;
const win = {};
const document = {};
const fetchStub = (url, opts) => {
  ctrl = opts && opts.signal;
  return Promise.resolve({
    ok: true,
    body: {
      getReader() {
        return {
          read() {
            const v = chunks.shift();
            return Promise.resolve(v ? { value: new TextEncoder().encode(v), done: false } : { value: undefined, done: true });
          },
        };
      },
    },
  });
};
const fn = new Function('window','document','fetch','prompt','AbortController','TextDecoder','console',
  src + `
  return { apiStream, ensureSessionStub: true };
`);
const mod = fn(win, document, fetchStub, () => 'tok', AbortController, TextDecoder, console);
// ensureSession 会先 fetch('/api/status') —— 让它成功
fetchStub.toString(); // no-op

let fail = 0;
const eq = (label, got, want) => {
  const ok = JSON.stringify(got) === JSON.stringify(want);
  if (!ok) fail++;
  console.log(`${ok ? 'ok  ' : 'FAIL'} ${label}: ${JSON.stringify(got)}${ok ? '' : ' want ' + JSON.stringify(want)}`);
};

(async () => {
  // 让 ensureSession 的探针成功: 覆盖 fetch 让 /api/status 返回 ok
  const realFetch = global.fetch;
  const msgs = [];
  // 直接替换模块内部的 fetch（重新加载一次，注入桩）
  const fn2 = new Function('window','document','fetch','AbortController','TextDecoder','console', src + `
    return { apiStream };`);
  const fakeFetch = (url, opts) => {
    if (String(url) === '/api/status') return Promise.resolve({ ok: true });
    ctrl = opts && opts.signal;
    return Promise.resolve({
      ok: true,
      body: {
        getReader() {
          return {
            read() {
              const v = chunks.shift();
              return Promise.resolve(v === undefined ? { done: true } : { value: new TextEncoder().encode(v), done: false });
            },
          };
        },
      },
    });
  };
  const mod2 = fn2(win, document, fakeFetch, AbortController, TextDecoder, console);

  // 三个消息, 第二个被拆成两个 chunk (模拟网络分包)
  chunks = [
    '{"type":"started","size":10}\n{"type":"app',
    'end","lines":["a"]}\n{"type":"append","lines":["b","c"]}\n',
  ];
  const errs = [];
  mod2.apiStream('/api/log/raw?stream=1', {
    onMessage: m => msgs.push(m),
    onError: e => errs.push(e.message),
  });
  await new Promise(r => setTimeout(r, 50));
  eq('收到 3 条消息', msgs.length, 3);
  eq('第一条是 started', msgs[0], { type: 'started', size: 10 });
  eq('跨 chunk 的半行被拼好', msgs[1], { type: 'append', lines: ['a'] });
  eq('第三条完整', msgs[2], { type: 'append', lines: ['b', 'c'] });
  // 长连接被服务端结束时必须通知调用方 (页面据此重连), 所以这里算一次 error
  eq('流结束会通知重连', errs, ['stream ended']);

  // close() 之后不再回调 onError
  chunks = [];
  const errs2 = [];
  const h = mod2.apiStream('/api/log/raw?stream=1', { onMessage() {}, onError: e => errs2.push(e.message) });
  h.close();
  await new Promise(r => setTimeout(r, 50));
  eq('close 后不报错', errs2, []);

  console.log(fail ? 'FAIL' : 'ok   全部通过');
  process.exit(fail ? 1 : 0);
})();
