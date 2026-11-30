// 资源检查: 每个页面都带同一个 title icon, 且文件真的存在、是可解析的 SVG。
// (浏览器标签页的图标只在引用正确时才会显示, 静态检查能挡住路径写错/漏页。)
const fs = require('fs');
const path = require('path');
const UI = path.join(__dirname, '..');

let fail = 0;
const bad = (msg) => { fail++; console.log('  FAIL ' + msg); };

const pages = fs.readdirSync(UI).filter(f => f.endsWith('.html'));
const icon = path.join(UI, 'favicon.svg');

if (!fs.existsSync(icon)) {
  bad('缺少 favicon.svg');
} else {
  const svg = fs.readFileSync(icon, 'utf8');
  if (!/^<svg\b/.test(svg.trim())) bad('favicon.svg 不是 <svg> 开头');
  if (!/viewBox="0 0 \d+ \d+"/.test(svg)) bad('favicon.svg 缺 viewBox');
  if (/<script/i.test(svg)) bad('favicon.svg 不该含脚本');
}

for (const page of pages) {
  const src = fs.readFileSync(path.join(UI, page), 'utf8');
  const tags = [...src.matchAll(/<link[^>]*rel="icon"[^>]*>/g)].map(m => m[0]);
  if (tags.length !== 1) { bad(`${page}: icon link 数量 = ${tags.length}`); continue; }
  const tag = tags[0];
  if (!/href="favicon\.svg"/.test(tag)) bad(`${page}: icon 未指向 favicon.svg -> ${tag}`);
  if (!/type="image\/svg\+xml"/.test(tag)) bad(`${page}: icon 缺 type=image/svg+xml -> ${tag}`);
}

console.log(fail ? `资源检查: ${fail} 个问题` : `资源检查: ${pages.length} 个页面共用 favicon.svg`);
process.exit(fail ? 1 : 0);
