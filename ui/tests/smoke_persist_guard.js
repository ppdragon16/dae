// 写回配置的乐观检查: 加载时快照 vs 保存时快照
const path = require('path');
const UI = path.join(__dirname, '..');
const fs = require('fs');

let fail = 0;
const eq = (label, got, want) => {
  const ok = JSON.stringify(got) === JSON.stringify(want);
  if (!ok) fail++;
  console.log(`${ok ? 'ok  ' : 'FAIL'} ${label}: ${JSON.stringify(got)}${ok ? '' : ' want ' + JSON.stringify(want)}`);
};

// ---- configSnapshot / configUnchangedSince (api.js) ----
function loadApi(files) {
  const src = fs.readFileSync(UI + '/api.js', 'utf8');
  // 走真实的 api()/ensureSession 路径: 只桩最底层的 fetch
  const fetchStub = async url => {
    if (url === '/api/status') return { ok: true };
    if (url.startsWith('/api/config/files')) {
      return { ok: true, json: async () => ({ files: Object.keys(files).map(name => ({ name })) }) };
    }
    if (url.startsWith('/api/config/file?')) {
      const name = decodeURIComponent(url.split('name=')[1]);
      return { ok: true, text: async () => files[name] };
    }
    return { ok: false, status: 404, json: async () => ({}), text: async () => '' };
  };
  const fn = new Function('window','document','fetch','prompt','AbortController','TextDecoder','console',
    src + `return { configSnapshot, configUnchangedSince };`);
  return fn({}, {}, fetchStub, () => '', AbortController, TextDecoder, console);
}

(async () => {
  const files = { 'config.dae': 'global {}\n', 'config.d/group.dae': 'group { a { filter: x } }\n' };
  const api = loadApi(files);
  const base = await api.configSnapshot();
  eq('快照包含两个文件的顺序', base.split('\n---\n').map(b => b.split('\n')[0]), ['config.d/group.dae', 'config.dae']);

  let res = await api.configUnchangedSince(base);
  eq('未改动 -> 允许写回', res.same, true);

  // 改一个 fragment
  const files2 = { 'config.dae': 'global {}\n', 'config.d/group.dae': 'group { a { filter: y } }\n' };
  const api2 = loadApi(files2);
  res = await api2.configUnchangedSince(base);
  eq('配置被改过 -> 拒绝', res.same, false);

  // baseline 为 null (加载时没取到) -> 放行
  res = await api.configUnchangedSince(null);
  eq('没有基线时放行', res.same, true);

  // ---- 面板里的 persistAllowed: 冲突时不发 PUT ----
  const src = fs.readFileSync(UI + '/dae_redir.html', 'utf8');
  const inline = [...src.matchAll(/<script(?![^>]*\bsrc=)[^>]*>([\s\S]*?)<\/script>/g)].map(m => m[1])[0];
  const calls = [];
  const alerts = [];
  let changed = false;
  const apiJSON = async (url, opts) => {
    calls.push(url);
    if (url === '/api/redirects') return [{ outbound: 'a', redirect: 'b' }, { outbound: 'b' }];
    return { persisted: { file: 'config.d/group.dae' } };
  };
  const configSnapshot = async () => (changed ? 'v2' : 'v1');
  const configUnchangedSince = async baseline => ({ same: !changed, snapshot: changed ? 'v2' : 'v1' });
  const fn = new Function('window','document','t','I18N','apiJSON','apiText','configSnapshot','configUnchangedSince',
    'alert','setInterval','console',
    inline + `return { updateRedirect, setBaseline: v => { configBaseline = v; } };`);
  const mod = fn({}, { addEventListener() {}, getElementById: () => null }, k => k, { t: k => k,
    apply() {} }, apiJSON, async () => '', configSnapshot, configUnchangedSince,
    m => alerts.push(m), () => 0, console);

  mod.setBaseline('v1');
  const btn = { textContent: '', disabled: false };
  await mod.updateRedirect('a', 'b', true, btn);
  eq('一致时执行写回', calls.filter(u => u.startsWith('/api/redirects/a')).length, 1);
  eq('一致时无冲突提示', alerts.filter(a => a.startsWith('persist.')), []);

  calls.length = 0;
  changed = true;
  await mod.updateRedirect('a', 'c', true, btn);
  eq('配置变了就不发 PUT', calls.filter(u => u.startsWith('/api/redirects/a')).length, 0);
  eq('弹出冲突提示', alerts.filter(a => a.startsWith('persist.')), ['persist.stale']);

  // 不勾"写回配置"时不做检查, 直接改运行时
  calls.length = 0;
  alerts.length = 0;
  await mod.updateRedirect('a', 'b', false, btn);
  eq('不写回时不检查', calls.filter(u => u.startsWith('/api/redirects/a')).length, 1);
  eq('不写回时不提示', alerts.filter(a => a.startsWith('persist.')), []);

  console.log(fail ? 'FAIL' : 'ok   全部通过');
  process.exit(fail ? 1 : 0);
})();
