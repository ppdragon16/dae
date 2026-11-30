// 窄屏检查: 每个页面都要有 620px 的窄屏规则, 且已知会挤爆的结构被覆盖。
// 这不是像素级验证 (没有浏览器), 而是防止新页面/新表格漏掉窄屏处理。
const fs = require('fs');
const path = require('path');
const UI = path.join(__dirname, '..');

const pages = fs.readdirSync(UI).filter(f => f.endsWith('.html'));
let fail = 0;
const bad = (msg) => { fail++; console.log('  FAIL ' + msg); };

// 每页必需的窄屏规则
const required = {
  'index.html':        [/\.act-card \.act/, /\.pie-body svg/],
  'dae_conn.html':     [/\.scroll table\s*\{[^}]*min-width/, /\.toolbar\s*\{[^}]*flex-wrap/],
  'dae_log.html':      [/\.table-wrap table\s*\{[^}]*min-width/, /\.toolbar \.right\s*\{[^}]*flex-wrap/],
  'dae_log_raw.html':  [/input\[type="text"\]/],
  'dae_dialer.html':   [/\.scroll table\s*\{[^}]*min-width/, /\.group-head\s*\{[^}]*flex-wrap/],
  'dae_buffer.html':   [/table\s*\{[^}]*min-width/, /\.card\s*\{[^}]*overflow-x/],
  'dae_redir.html':    [/\.row\s*\{[^}]*flex-wrap/],
  'dae_static.html':   [/\.entry-head\s*\{[^}]*flex-wrap/],
  'dae_conf.html':     [/\.editor-controls\s*\{[^}]*flex-wrap/],
  'dae_traffic.html':  [/\.split\s*\{[^}]*grid-template-columns:\s*1fr/],
  'dae_dns.html':      [/\.split\s*\{[^}]*grid-template-columns:\s*1fr/, /\.pie-legend\s*\{[^}]*flex:\s*1 1 100%/],
};

for (const page of pages) {
  const src = fs.readFileSync(path.join(UI, page), 'utf8');
  const style = (src.match(/<style>([\s\S]*?)<\/style>/) || [])[1] || '';

  if (!/name="viewport"/.test(src)) bad(`${page}: 缺 viewport meta`);
  const media = style.match(/@media \(max-width: 620px\)\s*\{([\s\S]*)$/);
  if (!media) { bad(`${page}: 缺 @media (max-width: 620px) 块`); continue; }

  // 提取媒体查询块 (花括号配平)
  let depth = 0, block = '';
  for (const ch of media[1]) {
    if (ch === '{') depth++;
    if (ch === '}') { if (depth === 0) break; depth--; }
    block += ch;
  }
  if (depth !== 0) bad(`${page}: 媒体查询花括号不配平`);
  if (block.trim().length < 20) bad(`${page}: 窄屏块是空的`);

  for (const re of required[page] || []) {
    if (!re.test(block)) bad(`${page}: 窄屏块缺少 ${re}`);
  }
}

if (!String(fail) === 0) {}
console.log(fail ? `窄屏检查: ${fail} 个问题` : `窄屏检查: ${pages.length} 个页面都有窄屏规则`);
process.exit(fail ? 1 : 0);
