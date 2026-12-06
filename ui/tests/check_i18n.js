const fs = require('fs');
const src = fs.readFileSync(process.argv[2] || 'i18n.js', 'utf8');
const grab = name => {
  const start = src.indexOf('var ' + name + ' = {');
  if (start < 0) throw new Error('no ' + name);
  const end = src.indexOf('\n  };', start);
  const body = src.slice(start + ('var ' + name + ' = ').length, end + 4);
  return eval('(' + body + ')');
};
const zh = grab('ZH'), en = grab('EN');
// A duplicated key in the object literal silently keeps the last definition, so
// two meanings collapse into one (this bit the group-fallback label: it picked
// up the routing-fallback text). Detect duplicates from the source text.
const duplicated = name => {
  const start = src.indexOf('var ' + name + ' = {');
  const end = src.indexOf('\n  };', start);
  const body = src.slice(start, end);
  const seen = new Map();
  for (const m of body.matchAll(/^\s*'([^']+)':/gm)) seen.set(m[1], (seen.get(m[1]) || 0) + 1);
  return [...seen].filter(([, n]) => n > 1).map(([k]) => k);
};
const dupZh = duplicated('ZH'), dupEn = duplicated('EN');
console.log('重复 key:', dupZh.length || dupEn.length ? { zh: dupZh, en: dupEn } : 'none');
if (dupZh.length || dupEn.length) process.exitCode = 1;
const zk = Object.keys(zh).sort(), ek = Object.keys(en).sort();
console.log('zh keys:', zk.length, '| en keys:', ek.length);
const onlyZh = zk.filter(k => !(k in en));
const onlyEn = ek.filter(k => !(k in zh));
console.log('只有中文:', onlyZh.length ? onlyZh : 'none');
console.log('只有英文:', onlyEn.length ? onlyEn : 'none');
const ph = s => (s.match(/\{\w+\}/g) || []).sort().join(',');
const bad = zk.filter(k => k in en && ph(zh[k]) !== ph(en[k]));
console.log('占位符不一致:', bad.length ? bad.map(k => `${k} | zh=${zh[k]} | en=${en[k]}`) : 'none');
module.exports = { zh, en };
