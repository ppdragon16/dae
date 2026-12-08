// 每页的 <title> 形如 <title data-i18n="title.x">dae</title>:
//   - 静态兜底统一是 "dae" (JS 起来之前、禁用 JS 时都一致);
//   - data-i18n 的 key 负责把 "页面名 · dae" 交给 i18n 替换 (applyI18n 跑在 nav.js 之前);
//   - title.* 的文案必须与导航标签同源, 避免 tab 和侧栏说法不一致。
const fs = require('fs');
const path = require('path');
const UI = path.join(__dirname, '..');

const PAGES = {
  'index.html': ['title.overview', 'nav.overview'],
  'dae_conf.html': ['title.conf', 'tile.conf.name'],
  'dae_log.html': ['title.log', 'tile.log.name'],
  'dae_log_raw.html': ['title.logRaw', 'tile.logRaw.name'],
  'dae_conn.html': ['title.conn', 'tile.conn.name'],
  'dae_traffic.html': ['title.traffic', 'tile.traffic.name'],
  'dae_dns.html': ['title.dns', 'tile.dns.name'],
  'dae_dialer.html': ['title.dialer', 'tile.dialer.name'],
  'dae_buffer.html': ['title.buffer', 'tile.buffer.name'],
  'dae_redir.html': ['title.redir', 'tile.redir.name'],
  'dae_static.html': ['title.static', 'tile.static.name'],
};

let problems = 0;
const fail = (msg) => { console.log('  FAIL ' + msg); problems++; };

const i18nSrc = fs.readFileSync(path.join(UI, 'i18n.js'), 'utf8');
const dict = (name) => {
  const start = i18nSrc.indexOf('var ' + name + ' = {');
  const end = i18nSrc.indexOf('\n  };', start);
  return eval('(' + i18nSrc.slice(start + ('var ' + name + ' = ').length, end + 4) + ')');
};
const zh = dict('ZH'), en = dict('EN');

const pages = fs.readdirSync(UI).filter((f) => f.endsWith('.html')).sort();
for (const f of pages) {
  const src = fs.readFileSync(path.join(UI, f), 'utf8');
  const m = src.match(/<title([^>]*)>([^<]*)<\/title>/);
  if (!m) { fail(`${f}: 没有 <title>`); continue; }
  if (m[2].trim() !== 'dae') fail(`${f}: 静态 title 应为 "dae", 实际 ${JSON.stringify(m[2].trim())}`);
  const key = /data-i18n="([^"]+)"/.exec(m[1]);
  if (!key) { fail(`${f}: <title> 没有 data-i18n`); continue; }
  const pair = PAGES[f];
  if (!pair) { fail(`${f}: 未登记的页面`); continue; }
  if (key[1] !== pair[0]) fail(`${f}: data-i18n 应为 ${pair[0]}, 实际 ${key[1]}`);
  if (zh[pair[0]] !== zh[pair[1]] + ' · dae' || en[pair[0]] !== en[pair[1]] + ' · dae') {
    fail(`${f}: title.* 与导航标签不同源 (${zh[pair[0]]} / ${en[pair[0]]})`);
  }
}

if (problems) {
  console.log(`标题检查: ${problems} 个问题`);
  process.exit(1);
}
console.log(`标题检查: ${pages.length} 个页面, 静态兜底 "dae", 由 title.* 按语言替换`);
