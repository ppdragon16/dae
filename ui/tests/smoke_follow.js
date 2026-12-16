// Log 页 raw 视图的"自动跟随": 尾部合并、追加、条件暂停 (原 smoke_follow 的页面已并入)
const { bootLogPage } = require('./log_harness');

let fail = 0;
const eq = (label, got, want) => {
  const ok = JSON.stringify(got) === JSON.stringify(want);
  if (!ok) fail++;
  console.log(`${ok ? 'ok  ' : 'FAIL'} ${label}: ${JSON.stringify(got)}${ok ? '' : ' want ' + JSON.stringify(want)}`);
};

(async () => {
  // 跟随偏好两个开关共用一个 key: 上次关掉, 脚本执行时两个都恢复为关
  const off = bootLogPage({ store: { 'dae.follow': '0' } });
  eq('记住关闭状态', [off.byId['followToggle'].checked, off.byId['rawFollowToggle'].checked], [false, false]);
  off.fire();
  const on = bootLogPage({ store: { 'dae.follow': '1' } });
  eq('记住打开状态', on.byId['rawFollowToggle'].checked, true);

  const page = bootLogPage({ rawText: 'a\nb\n' });
  page.fire();
  const dbg = page.dbg();
  const logView = dbg.logView();
  const rawMeta = page.byId['raw-meta'];

  eq('mergeTail: 前缀重叠', dbg.mergeTail(['a', 'b', 'c'], ['c', 'd']), ['a', 'b', 'c', 'd']);
  eq('mergeTail: 完全重叠', dbg.mergeTail(['a', 'b'], ['a', 'b']), ['a', 'b']);
  eq('mergeTail: 无重叠(轮转)', dbg.mergeTail(['x', 'y'], ['a', 'b']), null);
  eq('mergeTail: 空增量', dbg.mergeTail(['a'], ['a']), ['a']);

  // appendLines: 服务端推送的增量直接追加
  dbg.setRaw(['l1', 'l2']);
  dbg.appendLines(['l3', 'l4']);
  eq('追加后行数', dbg.rawLines(), ['l1', 'l2', 'l3', 'l4']);
  eq('只把新行写进 DOM', (logView._html.match(/class="line"/g) || []).length, 2);
  eq('追加后只显示行数', /^\d+ 行$/.test(rawMeta.textContent), true);

  // 过滤/高亮开着时, 跟随仍然有效: 新行按同一规则过滤后追加
  {
    const page = bootLogPage({ rawText: 'x\n' });
    page.fire();
    const d = page.dbg();
    d.setMode('raw');
    d.setRaw(['l1 a', 'l2 b']);
    const find = d.findInput();
    const filter = d.filterToggle();
    find.value = 'l1';
    filter.checked = true;
    eq('过滤开着也允许跟随', d.rawFollowAllowed(), true);
    d.appendLines(['l1 c', 'l9 z']);
    eq('原始行全部记录', d.rawLines(), ['l1 a', 'l2 b', 'l1 c', 'l9 z']);
    const html = d.logView()._html || '';
    eq('只追加匹配行', (html.match(/l9 z/g) || []).length, 0);
    eq('匹配行有高亮', /<mark>l1<\/mark> c/.test(html), true);
  }

  // 追加时是否跟随滚动: 只有原本在底部才滚
  logView.scrollTop = 600; logView.clientHeight = 400; logView.scrollHeight = 1000;
  dbg.appendLines(['n1']);
  eq('原来在底部 -> 滚到底', logView.scrollTop, logView.scrollHeight);
  logView.scrollTop = 100; logView.clientHeight = 400; logView.scrollHeight = 1200;
  dbg.appendLines(['n2']);
  eq('不在底部 -> 不抢滚动', logView.scrollTop, 100);

  // 表格模式下 raw 跟随不允许 (两个视图的流互斥)
  {
    const p2 = bootLogPage({ rawText: 'x\n' });
    p2.fire();
    const d2 = p2.dbg();
    eq('表格模式 raw 跟随不允许', d2.rawFollowAllowed(), false);
    d2.setMode('raw');
    eq('raw 模式 raw 跟随允许', d2.rawFollowAllowed(), true);
  }

  console.log(fail ? 'FAIL' : 'ok   全部通过');
  process.exit(fail ? 1 : 0);
})();
