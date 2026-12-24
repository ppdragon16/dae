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

const chart = fs.readFileSync(path.join(UI, 'chart.js'), 'utf8');
for (const needle of ['function historyClient(', 'HISTORY_INCR_WINDOW', '#schema-reuse', '#schema-hash']) {
  if (!chart.includes(needle)) bad(`chart.js: 缺少 ${needle}`);
}

if (problems) {
  console.log(`历史轮询检查: ${problems} 个问题`);
  process.exit(1);
}
console.log(`历史轮询检查: ${PAGES.length} 个页面都走 historyClient, 频率 15s`);
