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
  'index.html':        [/\.pie-body svg/, /\.pie-legend\s*\{[^}]*flex:\s*1 1 auto/],
  'dae_conn.html':     [/\.scroll table\s*\{[^}]*min-width/, /\.toolbar\s*\{[^}]*flex-wrap/],
  // 表格/工具栏: 表格列宽自适应, 工具栏行满宽; raw 模式把两行摊平重排 (find 仍在第一行)
  'dae_log.html':      [/\.table-wrap table\s*\{[^}]*min-width/, /\.toolbar-row\s*\{[^}]*width:\s*100%/, /\.toolbar\.mode-raw/],
  'dae_dialer.html':   [/\.scroll table\s*\{[^}]*min-width/, /\.group-head\s*\{[^}]*flex-wrap/],
  // 缓冲池表的列宽按内容自适应: 窄屏不再给 table 设 min-width (否则缩到阈值时列会
  // 突然被拉宽), 横向滚动交给 .table-wrap
  'dae_buffer.html':   [/\.table-wrap \{[^}]*overflow-x: auto/],
  'dae_conf.html':     [/\.conf-layout\s*\{[^}]*grid-template-columns/, /\.kbd-hint\s*\{[^}]*display:\s*none/],
  'dae_traffic.html':  [/\.split\s*\{[^}]*grid-template-columns:\s*1fr/, /\.pie-body svg[^}]*width:\s*104px/, /\.pie-legend\s*\{[^}]*flex:\s*1 1 auto/],
  'dae_dns.html':      [/\.split\s*\{[^}]*grid-template-columns:\s*1fr/, /\.pie-body svg[^}]*width:\s*104px/, /\.pie-legend\s*\{[^}]*flex:\s*1 1 auto/,
                        // 静态 DNS 摘要行在窄屏折行: 名称一行, 字段/值换到下一行
                        /\.entry-summary\s*\{[^}]*flex-wrap:\s*wrap/],
};

for (const page of pages) {
  const src = fs.readFileSync(path.join(UI, page), 'utf8');
  const style = (src.match(/<style>([\s\S]*?)<\/style>/) || [])[1] || '';

  if (!/name="viewport"/.test(src)) bad(`${page}: 缺 viewport meta`);
  // Chrome Android 默认只缩可视视口: 键盘弹起时 fixed 顶栏会被顶出去。
  // resizes-content 让布局视口一起缩, 顶栏保持可见, vh 计算也与实际一致。
  if (!/name="viewport"[^>]*interactive-widget=resizes-content/.test(src)) {
    bad(`${page}: viewport 缺 interactive-widget=resizes-content`);
  }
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

  // 页面可能有多级断点 (例如 config 页 860px 折叠成下拉 + 620px 精简标题),
  // 规则出现在哪个窄屏块里都算数
  const narrowBlocks = [...style.matchAll(/@media \(max-width: \d+px\)\s*\{/g)].map(m => {
    // 从该 @media 的左花括号起配平, 取出整块
    let i = m.index + m[0].length, depth = 1, out = '';
    while (i < style.length && depth > 0) {
      const ch = style[i++];
      if (ch === '{') depth++;
      else if (ch === '}') { depth--; if (depth === 0) break; }
      out += ch;
    }
    return out;
  }).join('\n');

  for (const re of required[page] || []) {
    if (!re.test(block) && !re.test(narrowBlocks)) bad(`${page}: 窄屏块缺少 ${re}`);
  }

  // 时间范围控件在窄屏也要贴右: 窄屏块里若改写了 .range-bar 的对齐, 必须是 flex-end
  // (桌面规则本来就是靠右, 窄屏改成 flex-start 会让控件跑到左边)
  const rangeRules = narrowBlocks.match(/\.range-bar\s*\{[^}]*\}/g) || [];
  for (const rule of rangeRules) {
    if (/justify-content:/.test(rule) && !/justify-content:\s*flex-end/.test(rule)) {
      bad(`${page}: 窄屏的 .range-bar 改成了不靠右 (${rule.trim()})`);
    }
  }
}

if (!String(fail) === 0) {}
console.log(fail ? `窄屏检查: ${fail} 个问题` : `窄屏检查: ${pages.length} 个页面都有窄屏规则`);
process.exit(fail ? 1 : 0);
