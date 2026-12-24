// 历史轮询检查: 每个用历史的页面都走 chart.js 的 HIST.historyClient
// (首次/切范围/缺口全量, 其余只取 2m 增量 + schema hash 复用), 访问频率统一 15s。
// 行为由 smoke_range 等行为测试覆盖, 这里只固定源码层面的约束。
const fs = require('fs');
const path = require('path');
const UI = path.join(__dirname, '..');

const PAGES = ['index.html', 'dae_dns.html', 'dae_dialer.html', 'dae_traffic.html', 'dae_conn.html'];
let problems = 0;
const bad = (msg) => { problems++; console.log('  FAIL ' + msg); };

for (const page of PAGES) {
  const src = fs.readFileSync(path.join(UI, page), 'utf8');
  if (!/HIST\.historyClient\(\s*apiText\s*,/.test(src)) {
    bad(`${page}: 没有用 HIST.historyClient 取历史 (增量 + schema hash 复用)`);
  }
  if (/apiText\(\s*['"]\/api\/metrics\/history\?window=/.test(src)) {
    bad(`${page}: 还在直接请求 /api/metrics/history (应走 historyClient)`);
  }
  // 历史刷新定时器必须 15s; 其它 60s 定时器 (DNS 排行等) 不受此限
  const re = /setInterval\(\s*\(\)\s*=>\s*\{([\s\S]*?)\}\s*,\s*(\d+|HISTORY_POLL_MS)\s*\)/g;
  let m, n = 0;
  while ((m = re.exec(src))) {
    if (!/refreshHistory\(\)|refreshTrend\(\)|pollHistory\(\)/.test(m[1])) continue;
    n++;
    if (m[2] !== '15000' && m[2] !== 'HISTORY_POLL_MS') bad(`${page}: 历史轮询间隔是 ${m[2]}, 应为 15000`);
  }
  if (!n) bad(`${page}: 没找到历史刷新定时器 (refreshHistory / refreshTrend / pollHistory 的 15s setInterval)`);
  if (/HISTORY_POLL_MS/.test(src) && !/const HISTORY_POLL_MS = 15000;/.test(src)) {
    bad(`${page}: HISTORY_POLL_MS 应为 15000`);
  }
}

// DNS 面板不再单独轮询 /api/metrics: 顶部三个当前值取自历史最新采样
{
  const dns = fs.readFileSync(path.join(UI, 'dae_dns.html'), 'utf8');
  if (/api\/metrics\?names=/.test(dns)) bad('dae_dns.html: 仍在轮询 /api/metrics (当前值应从历史最新采样取)');
  if (!/renderLiveFromBlocks\(/.test(dns)) bad('dae_dns.html: 缺少从历史采样取当前值的 renderLiveFromBlocks');
}

// Dialer 面板的 /api/metrics (时延 current/moving) 独立 15s 轮询, 不跟着 5s 的列表刷新
{
  const dialer = fs.readFileSync(path.join(UI, 'dae_dialer.html'), 'utf8');
  const metricFetches = dialer.match(/api\/metrics\?names=/g) || [];
  if (metricFetches.length !== 1) bad(`dae_dialer.html: /api/metrics 请求 ${metricFetches.length} 处, 应只有 loadLatencies 一处`);
  if (!/loadLatencies\(\)[\s\S]{0,200}api\/metrics\?names=/.test(dialer)) bad('dae_dialer.html: /api/metrics 请求不在 loadLatencies 里');
  if (!/setInterval\(\(\) => \{ if \(!document\.hidden\) loadLatencies\(\); \}, 15000\)/.test(dialer)) {
    bad('dae_dialer.html: loadLatencies 应每 15s 轮询一次');
  }
  if (!/format=columns/.test(dialer)) bad('dae_dialer.html: 时延请求没有走 format=columns 的列格式');
  if (!/schema-reuse/.test(dialer)) bad('dae_dialer.html: 没有处理 #schema-reuse (列名复用)');
  // load() (5s 的列表刷新) 里不应再带 metrics
  const loadBody = /async function load\(\) \{[\s\S]*?\n    \}/.exec(dialer);
  if (loadBody && /api\/metrics/.test(loadBody[0])) bad('dae_dialer.html: load() 里仍有 /api/metrics (应为 15s 的 loadLatencies)');
}

const chart = fs.readFileSync(path.join(UI, 'chart.js'), 'utf8');
for (const needle of ['function historyClient(', 'HISTORY_INCR_WINDOW', '#schema-reuse', '#schema-hash']) {
  if (!chart.includes(needle)) bad(`chart.js: 缺少 ${needle}`);
}

if (problems) {
  console.log(`历史轮询检查: ${problems} 个问题`);
  process.exit(1);
}
console.log(`历史轮询检查: ${PAGES.length} 个页面都走 historyClient, 频率 15s`);
