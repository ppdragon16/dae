// 单位统一性检查。
//
// 面板上凡是字节/速率, 都必须走 chart.js 的 CHART.fmtBytes / CHART.fmtRate,
// 也就是 1024 进制 (B / KiB / MiB / GiB / TiB)。页面上不允许再出现自己拼的
// "MB"、"KB"、"M" 之类的十进制记法 —— 以前总览的累计是 "1197.9M", 流量页却是
// "1.46 GiB", 同一个量在两个页面读起来像两回事。
const fs = require('fs');
const path = require('path');
const UI = path.join(__dirname, '..');

let fail = 0;
function ok(label, cond, detail) {
  if (!cond) fail++;
  console.log(`${cond ? 'ok  ' : 'FAIL'} ${label}${detail ? ': ' + detail : ''}`);
}
function eq(label, got, want) {
  const same = JSON.stringify(got) === JSON.stringify(want);
  if (!same) fail++;
  console.log(`${same ? 'ok  ' : 'FAIL'} ${label}: ${JSON.stringify(got)}${same ? '' : ' want ' + JSON.stringify(want)}`);
}

// ---- 1. 共享格式化器的输出 ----
const win = { document: { createElement: () => ({ style: {} }), head: { appendChild() {} }, getElementById: () => null } };
win.window = win;
new Function('window', 'document', fs.readFileSync(UI + '/chart.js', 'utf8'))(win, win.document);
const C = win.CHART;

const K = 1024, M = K * K, G = M * K, T = G * K;
eq('0 字节', C.fmtBytes(0), '0 B');
eq('不足 1 KiB', C.fmtBytes(900), '900 B');
eq('正好 1 KiB', C.fmtBytes(K), '1.00 KiB');
eq('1.5 KiB', C.fmtBytes(1.5 * K), '1.50 KiB');
eq('1 MiB', C.fmtBytes(M), '1.00 MiB');
eq('73 MiB (内存)', C.fmtBytes(73 * M), '73.0 MiB');
eq('1.46 GiB (流量)', C.fmtBytes(1.46 * G), '1.46 GiB');
eq('1 TiB', C.fmtBytes(T), '1.00 TiB');
eq('负值保留符号', C.fmtBytes(-2048), '-2.00 KiB');
eq('无效值', [C.fmtBytes(null), C.fmtBytes(undefined), C.fmtBytes(NaN)], ['—', '—', '—']);
eq('速率带 /s', [C.fmtRate(2048), C.fmtRate(1.5 * M)], ['2.00 KiB/s', '1.50 MiB/s']);
ok('只有二进制单位', [1, K, M, G, T, 5 * T].every(v => /(B|KiB|MiB|GiB|TiB|PiB)$/.test(C.fmtBytes(v))));

// 十进制记法的后缀不应再出现
for (const v of [1024, 1e6, 1e9, 1e12]) {
  const s = C.fmtBytes(v);
  ok(`“${s}” 是二进制单位`, !/\d\s?(KB|MB|GB|TB)$/.test(s), s);
}

// ---- 2. 页面不得自己拼单位 ----
const pages = fs.readdirSync(UI).filter(f => f.endsWith('.html'));
const DECIMAL = /(['"`])\s?(KB|MB|GB|TB)\1|\+\s*'(K|M|G|T)'/;
for (const f of pages) {
  const src = fs.readFileSync(path.join(UI, f), 'utf8');
  // 只看脚本部分, 样式里的 width/height 之类不算
  let script = [...src.matchAll(/<script(?![^>]*\bsrc=)[^>]*>([\s\S]*?)<\/script>/g)].map(m => m[1]).join('\n');
  // 注释里提到 "MB" 不算违规 (它们正是在解释不要这么写)
  script = script.replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|[^:])\/\/.*$/gm, '$1');
  const hit = script.match(DECIMAL);
  ok(`${f}: 没有自造的十进制单位`, !hit, hit ? hit[0] : '');
  if (/CHART\.fmt(Bytes|Rate)/.test(script)) {
    ok(`${f}: 用到 CHART.fmtBytes/Rate 时加载了 chart.js`, /src="chart\.js"/.test(src));
  }
}

// ---- 3. 已知的字节显示点都指向共享实现 ----
const expect = {
  'index.html': ['CHART.fmtBytes(lastTraffic.upTotal)', 'CHART.fmtBytes(m.rssKb'],
  'dae_traffic.html': ['CHART.fmtBytes', 'CHART.fmtRate'],
  'dae_buffer.html': ['CHART.fmtBytes'],
  'dae_conf.html': ['CHART.fmtBytes'],
  'dae_conn.html': ['CHART.fmtBytes'],
};
for (const [f, needles] of Object.entries(expect)) {
  const src = fs.readFileSync(path.join(UI, f), 'utf8');
  for (const n of needles) ok(`${f}: ${n}`, src.includes(n));
}

console.log(fail ? 'FAIL' : 'ok   单位统一');
process.exit(fail ? 1 : 0);
