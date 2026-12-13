// 自刷新面板: 切回页面时要立即刷新 (后台标签页的定时器会被浏览器节流,
// Chrome 对长时间隐藏的页面能压到一分钟一次, 用户会以为面板卡住了)。
//
// 两种写法都算数:
//   - api.js 的 onPageVisible(() => { ...刷新... })
//   - 页面自己的 document.addEventListener('visibilitychange', ...) 里刷新
const fs = require('fs');
const path = require('path');
const UI = path.join(__dirname, '..');

const PAGES = [
  'index.html',        // 轮询 live / 出口 / 趋势 / 饼图 / DNS 缓存
  'dae_conn.html',     // 1s 列表 + 60s 趋势
  'dae_traffic.html',  // 1s 流量 + 60s 历史
  'dae_dialer.html',   // 5s 列表 + 60s 时延趋势
  'dae_dns.html',      // 轮询 + 历史 + top
  'dae_log.html',      // 跟随流 (隐藏时停, 回来重连)
  'dae_log_raw.html',  // 同上
];

// 真正的取数动作 (syncFollow 只是开关流, 不算)
const REFRESH = /(load\w*|poll\w*|refresh\w*|fetchData|resyncTail)\s*\(/;
let problems = 0;
const bad = (msg) => { console.log('  FAIL ' + msg); problems++; };

for (const page of PAGES) {
  const src = fs.readFileSync(path.join(UI, page), 'utf8');

  const helper = /onPageVisible\(\s*\(\)\s*=>\s*\{([^}]*)\}/.exec(src);
  const at = src.indexOf('visibilitychange');
  const inline = at >= 0 ? src.slice(at, at + 500) : '';
  const helperOk = helper && REFRESH.test(helper[1]);
  const inlineOk = inline && REFRESH.test(inline.replace(/visibilitychange/g, ''));

  if (!helperOk && !inlineOk) {
    bad(`${page}: 切回页面时没有立即刷新 (onPageVisible 或 visibilitychange 回调里应有 load/poll/refresh)`);
  }
  if (/onPageVisible\(/.test(src) && !/src="api\.js"/.test(src)) {
    bad(`${page}: 用了 onPageVisible 但没加载 api.js`);
  }
}

// 窄屏工具栏行数: log / raw log 都压到两行 (meta 与 find 一行, 控件一行)
for (const page of ['dae_log.html', 'dae_log_raw.html']) {
  const src = fs.readFileSync(path.join(UI, page), 'utf8');
  const narrow = /media \(max-width: 620px\)[\s\S]*?\.toolbar-row-actions\s*\{[^}]*grid-column:\s*1 \/ -1|media \(max-width: 620px\)[\s\S]*?\.toolbar\s*\{[^}]*flex-direction:\s*column/.test(src);
  if (!narrow) bad(`${page}: 窄屏工具栏不是 grid 两行`);
}

// 连接列表: 长列表自己滚, 高度按视口算 (与日志面板同款), 否则页面会多一条滚动条
{
  const src = fs.readFileSync(path.join(UI, 'dae_conn.html'), 'utf8');
  const ok = /\.scroll \{[^}]*max-height: calc\(var\(--shell-h/.test(src) &&
    /function fitScroll\(/.test(src) && /resize', fitScroll/.test(src);
  if (!ok) {
    problems++;
    console.log('  FAIL dae_conn.html: 列表没有按视口自适应高度 (CSS calc + fitScroll + resize)');
  }
}

if (problems) {
  console.log(`可见性刷新检查: ${problems} 个问题`);
  process.exit(1);
}
console.log(`可见性刷新检查: ${PAGES.length} 个自刷新页面都会在切回时立即刷新`);
