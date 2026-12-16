// raw 视图: 大日志分块渲染 (峰值内存) + 大文件确认 (原 dae_log_raw 页面并入 Log 页)
const { bootLogPage } = require('./log_harness');

let fail = 0;
const eq = (label, got, want) => {
  const ok = JSON.stringify(got) === JSON.stringify(want);
  if (!ok) fail++;
  console.log(`${ok ? 'ok  ' : 'FAIL'} ${label}: ${JSON.stringify(got)}${ok ? '' : ' want ' + JSON.stringify(want)}`);
};

(async () => {
  const page = bootLogPage({ rawText: 'a\nb\n' });
  page.fire();
  const dbg = page.dbg();
  const logView = dbg.logView();

  // 小日志: 一次画完, 不需要下一帧, 也没有进度提示
  dbg.setRaw(['a', 'b', 'c']);
  dbg.loading().classList.remove('hidden');
  dbg.render(() => dbg.loading().classList.add('hidden'));
  eq('小日志一次画完', (logView._html.match(/class="line"/g) || []).length, 3);
  eq('小日志不排队', page.frames.length, 0);
  eq('小日志画完就收起加载提示', dbg.loading().classList.contains('hidden'), true);

  // 大日志: 首块 4000 行, 其余逐帧; 画完之前加载提示一直挂着并显示进度
  const big = [];
  for (let i = 0; i < 10000; i++) big.push('line ' + i);
  dbg.setRaw(big);
  dbg.loading().classList.remove('hidden');
  dbg.render(() => dbg.loading().classList.add('hidden'));
  eq('首块 4000 行', (logView._html.match(/class="line"/g) || []).length, 4000);
  eq('首块后还在加载', dbg.loading().classList.contains('hidden'), false);
  eq('进度文案 (4000/10000)', /正在渲染 4000 \/ 10000 行/.test(dbg.loadingText().textContent), true);
  eq('排了一帧', page.frames.length, 1);
  page.frames.shift()();
  eq('第二块再 4000 行', (logView._html.match(/class="line"/g) || []).length, 8000);
  eq('第二块后仍在加载且进度前进', [dbg.loading().classList.contains('hidden'), /正在渲染 8000 \/ 10000 行/.test(dbg.loadingText().textContent)], [false, true]);
  eq('又排了一帧', page.frames.length, 1);
  page.frames.shift()();
  eq('最后一块补齐', (logView._html.match(/class="line"/g) || []).length, 10000);
  eq('不再排队', page.frames.length, 0);

  // 二次渲染会打断上一轮 (防抖输入时不能两个循环同时追加)
  dbg.render();
  const gen1 = page.frames.length;
  dbg.render();          // 新一轮: 清空并重画首块
  eq('新一轮重置内容', (logView._html.match(/class="line"/g) || []).length, 4000);
  const leftovers = page.frames.slice(0, gen1);
  leftovers.forEach(fn => fn());
  eq('旧帧不再追加', (logView._html.match(/class="line"/g) || []).length, 4000);

  // ---- 下载前按大小确认 (手机流量) ----
  // 1) 小日志: 不打扰, 直接加载
  {
    const p = bootLogPage({ rawText: 'a\nb\n', statBytes: 100 * 1024 });
    p.fire();
    const d = p.dbg();
    d.setMode('raw');
    await new Promise(r => setTimeout(r, 20));
    eq('小日志直接加载 (先 stat 再取)', p.urls.some(u => u.includes('/api/log/raw?lines=')), true);
    eq('没有提示', d.errorSection().classList.contains('hidden'), true);
  }

  // 2) 大日志 + 用户取消: 不下载, 显示跳过提示
  {
    const p = bootLogPage({ rawText: 'a\nb\n', statBytes: 5 * 1024 * 1024, confirmAnswer: false });
    p.fire();
    const d = p.dbg();
    d.setMode('raw');
    await new Promise(r => setTimeout(r, 20));
    eq('取消后不下载正文', p.urls.some(u => u.includes('lines=200000')), false);
    eq('确认框问过一次', p.confirms.length, 1);
    eq('显示跳过提示', [d.errorSection().classList.contains('hidden'), /已跳过加载/.test(d.errorSection().textContent)], [false, true]);
    eq('加载提示收起', d.loading().classList.contains('hidden'), true);
  }

  // 3) 确认后下载; 同一个大小不再问第二遍
  {
    const p = bootLogPage({ rawText: 'a\nb\n', statBytes: 5 * 1024 * 1024 });
    p.fire();
    const d = p.dbg();
    d.setMode('raw');
    await new Promise(r => setTimeout(r, 20));
    eq('确认后下载', p.urls.some(u => u.includes('lines=200000')), true);
    eq('问过一次', p.confirms.length, 1);
    eq('提示被清掉', d.errorSection().classList.contains('hidden'), true);
    await d.loadRaw();      // 再加载一次: 同一个大小不再问
    eq('已确认过就不再问', p.confirms.length, 1);
  }

  console.log(fail ? 'FAIL' : 'ok   全部通过');
  process.exit(fail ? 1 : 0);
})();
