// PWA 安装条件: manifest (name/start_url/display/图标) + 每个页面都引用它 +
// 带 fetch 处理的 service worker + nav.js 在安全上下文注册它。
const fs = require('fs');
const path = require('path');
const UI = path.join(__dirname, '..');

let problems = 0;
const bad = (msg) => { console.log('  FAIL ' + msg); problems++; };
const read = (f) => fs.readFileSync(path.join(UI, f), 'utf8');

// 1) manifest 内容
const manifestPath = path.join(UI, 'manifest.webmanifest');
if (!fs.existsSync(manifestPath)) {
  bad('缺少 manifest.webmanifest');
} else {
  let m = null;
  try { m = JSON.parse(fs.readFileSync(manifestPath, 'utf8')); } catch (e) { bad('manifest 不是合法 JSON: ' + e.message); }
  if (m) {
    if (!m.name && !m.short_name) bad('manifest 缺少 name/short_name');
    if (!m.start_url) bad('manifest 缺少 start_url');
    if (!['standalone', 'minimal-ui', 'fullscreen'].includes(m.display)) bad('manifest display 不是 standalone 系列: ' + m.display);
    if (!Array.isArray(m.icons) || m.icons.length === 0) bad('manifest 没有 icons');
    else {
      const any = m.icons.some((i) => i.sizes === 'any' || /192x192|512x512/.test(i.sizes || ''));
      if (!any) bad('manifest icons 里没有 192/512 或 any 尺寸');
      const missing = m.icons.filter((i) => !fs.existsSync(path.join(UI, i.src))).map((i) => i.src);
      if (missing.length) bad('manifest 引用了不存在的图标: ' + missing.join(', '));
    }
    if (m.prefer_related_applications === true) bad('manifest 声明了 prefer_related_applications, 浏览器就不会提示安装');
  }
}

// 2) 每个页面都链接 manifest
for (const f of fs.readdirSync(UI).filter((f) => f.endsWith('.html'))) {
  if (!/<link rel="manifest" href="manifest\.webmanifest">/.test(read(f))) bad(`${f}: 没有引用 manifest`);
}

// 3) service worker: 有 fetch 处理, 且不缓存 /api
const sw = read('sw.js');
if (!/addEventListener\('fetch'/.test(sw)) bad('sw.js 没有 fetch 处理器 (Chrome 的安装条件会因此不满足)');
if (!/startsWith\('\/api\/'\)/.test(sw)) bad('sw.js 没有排除 /api');
if (!/skipWaiting\(\)/.test(sw)) bad('sw.js 没有 skipWaiting: 新版本要等所有标签页关闭才生效');

// 4) nav.js 负责注册, 且只在安全上下文注册
const nav = read('nav.js');
if (!/serviceWorker\.register\('sw\.js'\)/.test(nav)) bad('nav.js 没有注册 sw.js');
if (!/protocol === 'https:'/.test(nav)) bad('nav.js 没有检查安全上下文 (http 下注册会失败)');

if (problems) {
  console.log(`PWA 检查: ${problems} 个问题`);
  process.exit(1);
}
console.log('PWA 检查: manifest / service worker / 页面引用都齐全');
