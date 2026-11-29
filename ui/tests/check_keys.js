const fs = require('fs');
const { zh, en } = require('./check_i18n.js');
const pages = ['index.html','dae_conf.html','dae_log.html','dae_log_raw.html','dae_conn.html',
               'dae_traffic.html','dae_dialer.html','dae_buffer.html','dae_pri.html','dae_redir.html','dae_static.html',
               'theme.js', 'nav.js', 'chart.js', 'api.js'];
let problems = 0;
const used = new Set();
for (const p of pages) {
  const s = fs.readFileSync(p, 'utf8');
  for (const m of s.matchAll(/data-i18n(?:-placeholder|-title)?="([^"]+)"/g)) used.add(m[1]);
  for (const m of s.matchAll(/\bt\(\s*['"]([^'"]+)['"]/g)) used.add(m[1]);
  // index 的磁贴把 key 存在数据里 (nameKey/descKey), 单独抽
  for (const m of s.matchAll(/(?:nameKey|descKey):\s*'([^']+)'/g)) used.add(m[1]);
  // index 的饼图用 t('range.' + window) 拼 key
  if (/t\('range\.' \+/.test(s)) { ['range.10m','range.1h','range.6h'].forEach(k => used.add(k)); }
  // theme.js 用 t('theme.' + mode) 拼 key
  if (/t\('theme\.' \+/.test(s)) { ['theme.auto','theme.light','theme.dark'].forEach(k => used.add(k)); }
  // nav.js 把 key 存在数据里 (nameKey)
  for (const m of s.matchAll(/nameKey:\s*'([^']+)'/g)) used.add(m[1]);
  if (!p.endsWith('.js')) {
    if (!/src="i18n\.js"/.test(s)) { console.log(`${p}: MISSING i18n.js`); problems++; }
    if (!/I18N\.apply\(document\)/.test(s)) { console.log(`${p}: MISSING I18N.apply()`); problems++; }
    if (!/html:not\(\.i18n-ready\) body/.test(s)) { console.log(`${p}: MISSING anti-FOUC css`); problems++; }
    if (!/src="theme\.js"/.test(s)) { console.log(`${p}: MISSING theme.js`); problems++; }
  }
}
used.delete('theme.');   // t('theme.' + m) 的拼接前缀
used.delete('range.');   // t('range.' + w) 的拼接前缀
const missing = [...used].filter(k => !(k in zh) || !(k in en)).sort();
if (missing.length) { console.log('页面用到但词典缺失:', missing); problems += missing.length; }
const unused = Object.keys(zh).filter(k => !used.has(k)).sort();
if (unused.length) { console.log('词典里未被使用:', unused); problems += unused.length; }
console.log(`\n页面引用 key: ${used.size} | 词典: ${Object.keys(zh).length} | 问题: ${problems}`);
process.exit(problems ? 1 : 0);
