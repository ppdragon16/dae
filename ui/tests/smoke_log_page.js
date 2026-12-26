// dae_log: 真实启动一遍页面脚本 (DOMContentLoaded 里全部逻辑), 走首屏取数 + 渲染。
// 这是为了抓住"删代码时顺手删掉了某个 const/函数"这类只有运行时才暴露的错误。
const path = require('path');
const fs = require('fs');
const UI = path.join(__dirname, '..');

function el(tag) {
  const n = {
    tagName: tag, children: [], attrs: {}, style: {}, textContent: '', className: '', id: '', value: '',
    checked: false, disabled: false, dataset: {}, _html: '',
    classList: { _s: new Set(), add(c) { this._s.add(c); }, remove(c) { this._s.delete(c); },
                 toggle(c, on) { on === undefined ? (this._s.has(c) ? this._s.delete(c) : this._s.add(c)) : (on ? this._s.add(c) : this._s.delete(c)); },
                 contains(c) { return this._s.has(c); } },
    setAttribute(k, v) { this.attrs[k] = v; }, getAttribute(k) { return this.attrs[k]; },
    appendChild(c) { c._parent = n; c.parentNode = n; n.children.push(c); return c; },
    removeChild(c) { c.parentNode = null; n.children = n.children.filter(x => x !== c); },
    remove() { if (n.parentNode) n.parentNode.removeChild(n); },
    querySelector() { return el('span'); },
    querySelectorAll(sel) {
      if (sel === 'mark') return Array.from((n._html || '').matchAll(/<mark[^>]*>/g)).map(() => el('mark'));
      return [];
    },
    addEventListener(ev, fn) { (n._ev = n._ev || {})[ev] = fn; },
    getBoundingClientRect() { return { top: 0, left: 0, right: 0, bottom: 0, width: 0, height: 0 }; },
    insertAdjacentHTML(pos, html) { if (pos === 'beforeend') n._html = (n._html || '') + html; },
    scrollIntoView() {},
  };
  Object.defineProperty(n, 'innerHTML', {
    get() { return n._html; },
    set(v) { n._html = v; if (v === '') { n.children = []; } },
  });
  return n;
}

const RAW_TEXT = [
  'time="Dec 02 13:02:25" level=info msg="[TCP4] 192.168.16.180:31043 <-> example.com:443" dialer=d',
  'time="Dec 02 13:02:24" level=info msg="[DNS] 192.168.16.180:5353 <-> 1.1.1.1:53" dialer=d',
  'time="Dec 02 13:02:23" level=info msg="Group re-selects dialer" dialer=d',
].join('\n');

const LINES = [
  'time="Dec 02 13:02:25" level=info msg="[TCP4] 192.168.16.180:31043 <-> example.com:443" network=tcp4 mac="c0:1c:6a:79:06:11" outbound=mix policy=p dialer=d',
  'time="Dec 02 13:02:24" level=info msg="[DNS] 192.168.16.180:5353 <-> 1.1.1.1:53" network=udp4 mac="c0:1c:6a:79:06:11" outbound=mix policy=p dialer=d',
  'time="Dec 02 13:02:23" level=info msg="[TCP4] 192.168.16.180:31040 <-> 8.8.8.8:443" network=tcp4 mac="c0:1c:6a:79:06:11" outbound=mix policy=p dialer=d',
  'time="Dec 02 13:02:22" level=info msg="Group re-selects dialer" dialer=d group=g',
];

// bootPage({ blocked }) 启动一次页面: blocked 非 0 时模拟服务端拒绝
// (log_level 高于 info 时 /api/log/events 返回 409), 用来验证面板把原因显示出来。
function bootPage(opts) {
  const options = opts || {};
  const byId = {};
  const doc = {
    hidden: false,
    documentElement: { style: {}, setAttribute() {}, classList: { add() {}, remove() {} } },
    body: el('body'), head: el('head'),
    getElementById: id => (byId[id] = byId[id] || el('div')),
    createElement: el, createElementNS: (_, t) => el(t), createTextNode: t => ({ textContent: t }),
    addEventListener(ev, fn) { (doc._ev = doc._ev || {})[ev] = fn; },
    querySelector: () => null, querySelectorAll: () => [], scrollTo() {},
  };
  byId['body'] = el('div');
  byId['page-size'] = el('select');
  byId['page-size'].value = '100';
  // markup 里跟随默认是开的 (桩的 checked 默认 false)
  byId['followToggle'] = el('input');
  byId['followToggle'].checked = true;
  byId['rawFollowToggle'] = el('input');
  byId['rawFollowToggle'].checked = true;

  const store = options.store || {};
  const win = {
    document: doc, localStorage: {
      getItem: (k) => (k in store ? store[k] : null),
      setItem: (k, v) => { store[k] = String(v); },
    },
    location: { pathname: '/ui/dae_log.html', search: '', href: '', hash: options.hash || '' },
    navigator: { languages: ['zh-CN'] }, matchMedia: () => ({ matches: false, addEventListener() {} }),
    history: { replaceState(_s2, _t, url) { win.location.hash = String(url || ''); } }, URLSearchParams, URL,
    addEventListener() {}, removeEventListener() {}, setTimeout, clearTimeout, setInterval: () => 0,
    performance: { now: () => 0 }, pageXOffset: 0, pageYOffset: 0, innerWidth: 1200, innerHeight: 800,
  };
  win.window = win;

  const urls = [];
  const fetchStub = async (url) => {
    const u = String(url);
    if (u.includes('/api/status')) return { ok: true, status: 200, json: async () => ({ ok: true }) };
    if (u.includes('/api/clients')) {
      return { ok: true, status: 200, json: async () => ({ clients: {
        '192.168.16.180': { name: 'Pixel-9-Pro-XL', mac: 'c0:1c:6a:79:06:11', source: 'lease' },
      } }) };
    }
    if (u.includes('/api/log/raw')) {
      if (u.includes('stat=1')) return { ok: true, status: 200, json: async () => ({ bytes: 10 }) };
      if (u.includes('stream=1')) {
        return { ok: true, status: 200, body: { getReader: () => ({ read: () => new Promise(() => {}) }) } };
      }
      urls.push(u);
      return { ok: true, status: 200, text: async () => (options.rawText || RAW_TEXT) + '\n' };
    }
    if (options.blocked) {
      return {
        ok: false, status: 409,
        json: async () => ({ error: 'log_level_too_high', message: 'global.log_level is "warn": /api/log/events needs info, debug or trace' }),
        text: async () => '',
      };
    }
    if (u.includes('stream=1')) {
      return {
        ok: true, status: 200,
        body: { getReader: () => ({ read: () => new Promise(() => {}) }) },
      };
    }
    urls.push(u);
    const matches = (options.lines || LINES).filter(l => l.includes('<->'));
    return { ok: true, status: 200, text: async () => matches.join('\n') + '\n', headers: { get: () => String(matches.length) } };
  };
  const api = async (url) => fetchStub(url);
  const streams = [];
  const apiStream = (url, handlers) => {
    streams.push({ url: String(url), handlers: handlers || {} });
    return { close() {} };
  };

  // 浏览器里这些脚本共用一个全局作用域: 在测试里也拼成同一个函数体, 页面代码
  // 才能看到 api.js 里的 clientLabel/attachSrcCell 等 (否则会像真实环境一样报错)。
  const shared = ['theme.js', 'i18n.js', 'api.js']
    .map(f => fs.readFileSync(UI + '/' + f, 'utf8')).join('\n;\n');
  // i18n.js / theme.js 是 IIFE, 把东西挂在 window 上; 浏览器里 window 就是全局,
  // 测试里要显式把它们接成本地名字, 页面代码才能像真实环境那样直接用。
  const prelude = `
const I18N = window.I18N;
const t = window.t ? window.t : (k) => k;
const CHART = window.CHART || {};
const RANGE = window.RANGE;
const THEME = window.THEME;
const NAV = window.NAV;
`;
  const src = fs.readFileSync(UI + '/dae_log.html', 'utf8');
  let inline = [...src.matchAll(/<script(?![^>]*\bsrc=)[^>]*>([\s\S]*?)<\/script>/g)].map(m => m[1])[0];
  // 调试钩子: 注在页面闭包内部 (启动代码之后), 让测试能看到 follow 的内部状态
  inline = inline.replace("      setMode(initialParams.mode === 'raw' ? 'raw' : savedMode);\n    });",
    "      setMode(initialParams.mode === 'raw' ? 'raw' : savedMode);\n" +
    '      window.__dbg = { followAllowed, startFollow, stopFollow, syncFollow, appendRows, currentPage: () => currentPage, allData: () => allData, followChecked: () => followToggle.checked, hasStream: () => !!followStream, parseLogLine, explainRequestFromRow, explainSubtitleFromRow, filteredData: () => filteredData, setMode, logMode: () => logMode, loadRaw, render, rawFollowAllowed, rawLines: () => rawLines, matchEls: () => matchEls, compileFind, highlightLine };\n' +
    '    });');


  const fn = new Function('window','document','api','apiJSON','apiStream','fetch','localStorage','navigator',
    'history','location','URL','URLSearchParams','matchMedia','setTimeout','clearTimeout','setInterval','console','EXPLAIN',
    shared + '\n;\n' + prelude + inline);
  win.__explainOpens = [];
  const explainStub = {
    open(opts) { win.__explainOpens.push(opts); },
    fail(sub, msg) { win.__explainOpens.push({ sub: sub, msg: msg }); },
    close() {},
  };
  fn(win, doc, api, async () => ({}), apiStream, fetchStub, win.localStorage, win.navigator,
    win.history, win.location, URL, URLSearchParams, win.matchMedia,
    (f) => setTimeout(f, 0), clearTimeout, () => 0, console, explainStub);
  return { win, doc, byId, urls, streams, fire: () => doc._ev.DOMContentLoaded && doc._ev.DOMContentLoaded() };
}

let fail = 0;
const eq = (label, got, want) => {
  const ok = JSON.stringify(got) === JSON.stringify(want);
  if (!ok) fail++;
  console.log(`${ok ? 'ok  ' : 'FAIL'} ${label}: ${JSON.stringify(got)}${ok ? '' : ' want ' + JSON.stringify(want)}`);
};
const flush = () => new Promise(r => setTimeout(r, 30));

(async () => {
  // ---- 正常首屏 ----
  const page = bootPage();
  page.fire();
  await flush();
  const { doc, byId, urls } = page;

  eq('首屏取数用了 per_page=500', /per_page=500/.test(urls[0] || ''), true);
  const rows = byId['table-body'].children;
  if (rows.length !== 3) console.log('DEBUG error=', byId['error-section'].textContent, '| hidden=', byId['error-section'].classList.contains('hidden'));
  eq('渲染出 3 行连接', rows.length, 3);
  const text = rows.map(tr => tr.children.map(td => td.textContent || '').join(' ')).join('\n');
  eq('dst 是域名', /example\.com:443/.test(text), true);
  eq('没有诊断行', /re-selects/.test(text), false);

  // dst: 只有"非 DNS 行的 IP"才可点反查 (表格是新的在上, 按 dst 文本定位更稳)
  const dstCellOf = (needle) => {
    const tr = rows.find(r => (r.children[2].textContent || '').includes(needle));
    return tr ? tr.children[2] : null;
  };
  // dst 现在统一走 dstPopup (域名:端口 + IP:端口), 所有非 DNS 行都可点
  const clickable = (needle) => !!(dstCellOf(needle) && dstCellOf(needle).classList.contains('text-toggle'));
  eq('域名 dst 可点', clickable('example.com'), true);
  eq('DNS 行 dst 不反查', !!(dstCellOf('1.1.1.1') && dstCellOf('1.1.1.1').classList.contains('text-toggle')), false);
  eq('普通 IP 可点', clickable('8.8.8.8'), true);

  // popup: 点 src -> 打开; 跟随刷新 (重画表格) -> 不关; 再点同一格 -> 关
  const srcCell = rows[0].children[1];
  srcCell._ev.click({ stopPropagation() {} });
  eq('点 src 打开了 popup', !!(doc.body.children || []).find(c => c.id === 'client-popup'), true);
  byId['search-input']._ev.input();   // 重画表格 (模拟 follow)
  await flush();
  eq('重画后 popup 还在', !!(doc.body.children || []).find(c => c.id === 'client-popup'), true);
  const currentSrcCell = byId['table-body'].children[0].children[1];
  currentSrcCell._ev.click({ stopPropagation() {} });
  eq('新单元格再点仍只有一个 popup', (doc.body.children || []).filter(c => c.id === 'client-popup').length, 1);

  eq('没有错误提示', byId['error-section'].classList.contains('hidden'), true);

  // ---- 长域名: 两列都中间省略; 省略过的 dst 点开看全文 ----
  {
    const longHost = 'b2607f8b048001000006895d8ac110feba61f000000f4d0ffff3300.proxy.googlers.com';
    const longDst = longHost + ':443';
    const page4 = bootPage({ lines: [
      'time="Dec 02 13:02:40" level=info msg="[TCP4] 192.168.16.180:1 <-> ' + longDst +
        '" network=tcp4 sniffed=' + longHost + ' ip="1.2.3.4:443" mac="c0:1c:6a:79:06:11" outbound=mix policy=p dialer=d',
    ] });
    page4.fire();
    await flush();
    const textOf = (el) => (el.textContent || '') + (el.children || []).map(textOf).join('');
    const popup = () => (page4.doc.body.children || []).find(c => c.id === 'client-popup');

    const tds = page4.byId['table-body'].children[0].children;
    eq('dst 中间省略', tds[2].textContent.indexOf('…') > 0, true);
    eq('dst 保留注册域+端口', /googlers\.com:443$/.test(tds[2].textContent), true);
    eq('dst 不撑宽', tds[2].textContent.length <= 40, true);
    eq('省略后不短于 38', tds[2].textContent.length >= 38, true);
    eq('dst 可点', tds[2].classList.contains('text-toggle'), true);
    tds[2]._ev.click({ stopPropagation() {} });
    eq('点 dst 弹出全文', popup() ? textOf(popup()).indexOf(longDst) >= 0 : false, true);
    eq('弹窗带列名 dst', popup() ? textOf(popup()).indexOf('dst') >= 0 : false, true);
    tds[2]._ev.click({ stopPropagation() {} });
    eq('再点一次关掉', (page4.doc.body.children || []).filter(c => c.id === 'client-popup').length, 0);

    // 非 DNS 行的 qname/network 列: 点开显示这条连接的 "域名 + IP"
    const qn = tds[3];
    eq('非 DNS 的协议列可点', qn.classList.contains('text-toggle'), true);
    qn._ev.click({ stopPropagation() {} });
    eq('弹窗显示域名:端口', popup() ? textOf(popup()).indexOf(longHost + ':443') >= 0 : false, true);
    eq('弹窗显示 IP:端口', popup() ? textOf(popup()).indexOf('1.2.3.4:443') >= 0 : false, true);
    qn._ev.click({ stopPropagation() {} });
  }

  // ---- DNS 行的 qname 被省略: 点开看全文 ----
  {
    const longQn = 'e.0.0.0.7.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.1.b.2.2.7.8.8.0.4.2.ip6.arpa';
    const page6 = bootPage({ lines: [
      'time="Dec 02 13:02:41" level=info msg="[DNS] 192.168.16.180:2 <-> 1.1.1.1:53" network=udp4 qname="' + longQn +
        '" mac="c0:1c:6a:79:06:11" outbound=mix policy=p dialer=d',
    ] });
    page6.fire();
    await flush();
    const textOf = (el) => (el.textContent || '') + (el.children || []).map(textOf).join('');
    const qn = page6.byId['table-body'].children[0].children[3];
    eq('qname 中间省略', qn.textContent.indexOf('…') > 0, true);
    eq('qname 保留 ip6.arpa', /ip6\.arpa$/.test(qn.textContent), true);
    eq('DNS 行的 qname 可点', qn.classList.contains('text-toggle'), true);
    qn._ev.click({ stopPropagation() {} });
    const pop = (page6.doc.body.children || []).find(c => c.id === 'client-popup');
    eq('点 qname 弹出全文', pop ? textOf(pop).indexOf(longQn) >= 0 : false, true);
  }

  // ---- 被省略的 dst: 域名不能反查 -> 点开看全文; IP -> 仍然是反查 ----
  {
    const longDomain = 'clientcredentialcleanup-prod-7f3c9a.googlevideo.example.googleapis.com:443';
    const longIp = '[fdfe:0:0:0:0:0:10ff:fe25:7177]:53';
    // 表格按时间倒序, 所以域名那行放后面 -> 显示在第一行
    const page5 = bootPage({ lines: [
      'time="Dec 02 13:02:59" level=info msg="[UDP6] 192.168.16.180:2 <-> ' + longIp + '" network=udp6 mac="c0:1c:6a:79:06:11" outbound=mix policy=p dialer=d',
      'time="Dec 02 13:03:00" level=info msg="[TCP6] 192.168.16.180:1 <-> ' + longDomain + '" network=tcp6 sniffed=' + longDomain.replace(/:443$/, '') + ' mac="c0:1c:6a:79:06:11" outbound=mix policy=p dialer=d',
    ] });
    page5.fire();
    await flush();
    const rows = page5.byId['table-body'].children;
    const textOf = (el) => (el.textContent || '') + (el.children || []).map(textOf).join('');
    const domainDst = rows[0].children[2];
    eq('域名 dst 被省略', domainDst.textContent.indexOf('…') > 0, true);
    eq('域名 dst 可点', domainDst.classList.contains('text-toggle'), true);
    domainDst._ev.click({ stopPropagation() {} });
    let pop = (page5.doc.body.children || []).filter(c => c.id === 'client-popup').pop();
    eq('域名 dst 点击弹域名:端口', pop ? textOf(pop).indexOf(longDomain) >= 0 : false, true);
    domainDst._ev.click({ stopPropagation() {} });

    const ipDst = rows[1].children[2];
    eq('IP dst 可点', ipDst.classList.contains('text-toggle'), true);
    ipDst._ev.click({ stopPropagation() {} });
    pop = (page5.doc.body.children || []).filter(c => c.id === 'client-popup').pop();
    eq('IP dst 点击弹 IP:端口', pop ? textOf(pop).indexOf(longIp) >= 0 : false, true);
    ipDst._ev.click({ stopPropagation() {} });
  }

  // ---- 搜索词 + 跟随: 打字不该让 follow 停掉; 追加的行按同一谓词过滤 ----
  {
    const dbg = page.win.__dbg;
    eq('首屏后跟随已启动', dbg.hasStream(), true);
    eq('跟随条件含搜索时为真', dbg.followAllowed(), true);

    const find = byId['search-input'];
    find.value = 'example';
    find._ev.input();
    await flush();
    eq('搜索生效 (只剩 1 行)', byId['table-body'].children.length, 1);
    eq('输入搜索词后仍允许跟随', dbg.followAllowed(), true);

    const before = byId['table-body'].children.length;
    dbg.appendRows([
      'time="Dec 02 13:02:30" level=info msg="[TCP4] 192.168.16.180:1 <-> example.net:443" network=tcp4 mac="c0:1c:6a:79:06:11" outbound=mix policy=p dialer=d',
      'time="Dec 02 13:02:31" level=info msg="[TCP4] 192.168.16.180:2 <-> other.org:443" network=tcp4 mac="c0:1c:6a:79:06:11" outbound=mix policy=p dialer=d',
    ]);
    await flush();
    eq('追加只显示匹配行', byId['table-body'].children.length, before + 1);
    eq('全量数据仍保留两行', dbg.allData().length, 5);

    find.value = '';
    find._ev.input();
    await flush();
  }

  // ---- 带 hash 刷新: 搜索词从 URL 恢复, 首屏就要按它过滤 ----
  {
    const page2 = bootPage({ hash: '#q=example' });
    page2.fire();
    await flush();
    const find2 = page2.byId['search-input'];
    eq('hash 恢复了搜索词', find2.value, 'example');
    const body2 = page2.byId['table-body'];
    eq('恢复的搜索词有结果', body2.children.length, 1);
  }
  {
    // 按"设备名"搜索: 首屏过滤跑在 /api/clients 之前, 名字表到达后必须重新过滤
    const page3 = bootPage({ hash: '#q=pixel' });
    page3.fire();
    await new Promise(r => setTimeout(r, 60));
    eq('按设备名搜索有结果', page3.byId['table-body'].children.length, 3);
  }

  // ---- log_level 高于 info: 服务端拒绝, 面板把原因显示出来 ----
  const blocked = bootPage({ blocked: true });
  blocked.fire();
  await flush();
  eq('被拒绝时显示服务端原因', /log_level is "warn"/.test(blocked.byId['error-section'].textContent), true);
  eq('被拒绝时不渲染表格', blocked.byId['table-body'].children.length, 0);

  // ---- 点 dialer 单元格 = 解释这一行的路由 ----
  {
    const TCP_DOMAIN = 'time="Dec 02 13:02:26" level=info msg="[TCP4] 192.168.16.180:31043 <-> example.com:443" network=tcp4 sniffed=example.com ip="93.184.216.34:443" mac="c0:1c:6a:79:06:11" outbound=mix policy=p dialer=d';
    const TCP_DIRECT = 'time="Dec 02 13:02:27" level=info msg="[TCP4] 192.168.16.180:31040 <-> 8.8.8.8:443" network=tcp4 mac="c0:1c:6a:79:06:11" outbound=direct policy=p dialer=d';
    const DNS_LINE = 'time="Dec 02 13:02:28" level=info msg="[DNS] 192.168.16.180:5353 <-> 1.1.1.1:53 (192.168.16.254:53)" network=udp4 mac="c0:1c:6a:79:06:11" outbound=us policy=p dialer=d qname=addons-pa.clients6.google.com. qtype=28';
    // 静态应答行: 下一跳是 static://<entry>, 不是服务器地址
    const DNS_STATIC_LINE = 'time="Dec 02 13:02:31" level=info msg="[DNS] 192.168.16.180:5353 <-> static://nas (192.168.16.254:53)" network=tcp4 mac="c0:1c:6a:79:06:11" outbound=direct policy=p dialer=direct qname=x.nas.lan. qtype=1';
    // 兜底行: 箭头是 <-(fallback)->, 老 daemon 只给 fallbackDialer
    const TCP_FALLBACK = 'time="Dec 02 13:02:32" level=info msg="[TCP4] 192.168.16.180:5566 <-(fallback)-> example.com:443" network=tcp4 sniffed=example.com ip="1.2.3.4:443" mac="c0:1c:6a:79:06:11" outbound=fbmix policy=p dialer=fbmix_dialer originalOutbound=us originalPolicy=p fallbackDialer=fbmix_dialer';
    const TCP_FALLBACK_OLD = 'time="Dec 02 13:02:33" level=info msg="[TCP6] [2001:db8::1]:5567 <-(fallback)-> legacy.example.com:443" network=tcp6 ip="[2001:db8::2]:443" mac="c0:1c:6a:79:06:12" originalOutbound=us originalPolicy=p fallbackDialer=legacy_fb';
    // DoT 行: 前缀是 [DNS(TCP)], 不能把它当成地址的一部分
    const DNS_TCP_LINE = 'time="Dec 02 13:02:30" level=info msg="[DNS(TCP)] 192.168.16.14:58129 <-> 223.5.5.5:53 (192.168.16.254:53)" network=tcp4 mac="e0:d4:64:c4:1d:64" outbound=direct policy=p dialer=d qname=dsh6.ppdn.us. qtype=65';
    // 同一客户端端口的升级行: 带着被丢弃的应答
    const DNS_UPGRADE = 'time="Dec 02 13:02:28" level=info msg="[DNS] 192.168.16.180:5353 <-> race://race_dns:0 (upgrade from udp://223.5.5.5:53)" qname=addons-pa.clients6.google.com. qtype=28 depth=1 rcode=NOERROR ips="142.250.1.1,142.250.1.2" ttl=60';
    const TCP_NO_IP = 'time="Dec 02 13:02:29" level=info msg="[TCP4] 192.168.16.180:31044 <-> no-ip.example:443" network=tcp4 mac="c0:1c:6a:79:06:11" outbound=mix policy=p dialer=d';

    const page = bootPage({ lines: [TCP_DOMAIN, TCP_DIRECT, DNS_LINE, TCP_NO_IP, DNS_UPGRADE, DNS_TCP_LINE, TCP_FALLBACK, TCP_FALLBACK_OLD] });
    page.fire();
    await flush();
    const dbg = page.win.__dbg;

    const built = dbg.explainRequestFromRow(dbg.parseLogLine(TCP_DOMAIN));
    eq('域名行: 用 ip= 作为目的地址', built.request && built.request.flow, {
      protocol: 'tcp', destination: { ip: '93.184.216.34', port: 443 }, domain: 'example.com',
    });
    eq('域名行: 客户端地址/MAC', built.request && built.request.context,
      { source_ip: '192.168.16.180', source_port: 31043, mac: 'c0:1c:6a:79:06:11' });

    const directBuilt = dbg.explainRequestFromRow(dbg.parseLogLine(TCP_DIRECT));
    eq('直连行: 目的地址取自目标列', directBuilt.request && directBuilt.request.flow.destination,
      { ip: '8.8.8.8', port: 443 });
    eq('直连行: 没有域名证据时不带 domain', 'domain' in (directBuilt.request || {}).flow, false);

    const dnsBuilt = dbg.explainRequestFromRow(dbg.parseLogLine(DNS_LINE));
    eq('DNS 行: kind 是 dns-lookup', dnsBuilt.request && dnsBuilt.request.kind, 'dns-lookup');
    eq('DNS 行: qname/qtype', dnsBuilt.request && dnsBuilt.request.dns.qname + '/' + dnsBuilt.request.dns.qtype,
      'addons-pa.clients6.google.com/28');
    eq('DNS 行: 带上观测到的服务器', dnsBuilt.request && dnsBuilt.request.dns.observed_server, '1.1.1.1:53');
    eq('DNS 行: 从升级行取到应答', dnsBuilt.request && dnsBuilt.request.dns.answers,
      ['142.250.1.1', '142.250.1.2']);
    eq('DNS 行: 应答码', dnsBuilt.request && dnsBuilt.request.dns.rcode, 'NOERROR');
    eq('DNS 行: 客户端身份也带上', dnsBuilt.request && dnsBuilt.request.context.mac, 'c0:1c:6a:79:06:11');
    eq('DNS 行副标题提到 DNS', /DNS/.test(dbg.explainSubtitleFromRow(dbg.parseLogLine(DNS_LINE))), true);

    const tcpBuilt = dbg.explainRequestFromRow(dbg.parseLogLine(DNS_TCP_LINE));
    eq('[DNS(TCP)] 行的 source_ip 不含前缀', tcpBuilt.request && tcpBuilt.request.context.source_ip, '192.168.16.14');
    eq('[DNS(TCP)] 行的 source_port', tcpBuilt.request && tcpBuilt.request.context.source_port, 58129);
    eq('[DNS(TCP)] 行的 observed_server', tcpBuilt.request && tcpBuilt.request.dns.observed_server, '223.5.5.5:53');
    eq('[DNS(TCP)] 行带上传输协议', tcpBuilt.request && tcpBuilt.request.dns.protocol, 'tcp');
    eq('DNS 行默认协议', dnsBuilt.request && dnsBuilt.request.dns.protocol, 'udp');

    const staticBuilt = dbg.explainRequestFromRow(dbg.parseLogLine(DNS_STATIC_LINE));
    eq('静态应答行: 不把 static:// 当服务器', 'observed_server' in (staticBuilt.request || {}).dns, false);
    eq('静态应答行: qname 正常', staticBuilt.request && staticBuilt.request.dns.qname, 'x.nas.lan');

    const fbRow = dbg.parseLogLine(TCP_FALLBACK);
    eq('兜底行: 解析出 src/dst', !!fbRow && fbRow[1].endsWith('192.168.16.180:5566') && fbRow[2], 'example.com:443');
    eq('兜底行: dialer 列取实际服务的 dialer', fbRow && fbRow[4], 'fbmix_dialer');
    eq('兜底行: 记录原组', fbRow && fbRow.extra.fallbackOf, 'us');
    const fbOld = dbg.parseLogLine(TCP_FALLBACK_OLD);
    eq('老格式兜底行: 用 fallbackDialer 作 dialer', fbOld && fbOld[4], 'legacy_fb');
    eq('老格式兜底行: 原组', fbOld && fbOld.extra.fallbackOf, 'us');
    eq('兜底行副标题提到原组', dbg.explainSubtitleFromRow(fbRow).indexOf('兜底自 us') >= 0, true);

    const noIpBuilt = dbg.explainRequestFromRow(dbg.parseLogLine(TCP_NO_IP));
    eq('缺目标 IP 的行: 不构造请求', !!noIpBuilt.request, false);
    eq('缺目标 IP 的行: 给出原因', /no-ip\.example/.test(noIpBuilt.error), true);

    // 表格是最新在前, 且没有 dialer 的行 (升级行) 被丢掉:
    // [0]=DNS_TCP, [1]=TCP_NO_IP, [2]=DNS, [3]=TCP_DIRECT, [4]=TCP_DOMAIN
    const rows = page.byId['table-body'].children;
    const dialer = (i) => rows[i].children[4];
    eq('dialer 单元格带 explain-mark', dialer(2).classList.contains('explain-mark'), true);

    page.win.__explainOpens.length = 0;
    dialer(2)._ev.click({ stopPropagation() {} });
    eq('点 DNS 行的 dialer -> EXPLAIN.open 一次', page.win.__explainOpens.length, 1);
    eq('交给弹窗的是 dns-lookup', page.win.__explainOpens[0].request.kind, 'dns-lookup');

    dialer(3)._ev.click({ stopPropagation() {} });
    eq('点直连行 -> traffic 请求', page.win.__explainOpens[1].request.kind, undefined);
    eq('直连行的目的地址', page.win.__explainOpens[1].request.flow.destination, { ip: '8.8.8.8', port: 443 });

    dialer(1)._ev.click({ stopPropagation() {} });
    eq('缺 IP 的行 -> EXPLAIN.fail', typeof page.win.__explainOpens[2].msg, 'string');
  }

  // ---- raw 视图 (原 Raw log 面板并入): 模式切换 + find/filter + 跟随的启用条件 ----
  {
    const page = bootPage({ rawText: RAW_TEXT });
    page.fire();
    await flush();
    const dbg = page.win.__dbg;
    const b = page.byId;
    // 默认在表格模式: raw 控件/视图都藏着, 且没去拉 raw 全文
    eq('默认表格模式', dbg.logMode(), 'table');
    eq('raw 控件隐藏', b['rawControls'].classList.contains('hidden'), true);
    eq('raw 卡片隐藏', b['rawCard'].classList.contains('hidden'), true);
    eq('表格卡片可见', b['tableCard'].classList.contains('hidden'), false);
    eq('切去 raw 前不拉全文', page.urls.some(u => u.includes('/api/log/raw?lines=')), false);

    // 切到 raw: 懒加载全文 + 渲染行 + meta
    dbg.setMode('raw');
    await flush();
    await flush();
    eq('切到 raw 后 logMode', dbg.logMode(), 'raw');
    eq('raw 控件显示', b['rawControls'].classList.contains('hidden'), false);
    eq('表格控件隐藏', b['tableControls'].classList.contains('hidden'), true);
    eq('表格卡片隐藏', b['tableCard'].classList.contains('hidden'), true);
    eq('raw 卡片显示', b['rawCard'].classList.contains('hidden'), false);
    eq('切到 raw 才拉全文', page.urls.some(u => u.includes('/api/log/raw?lines=')), true);
    eq('raw 行数 meta', b['raw-meta'].textContent.includes('3'), true);
    eq('表格 meta 隐藏', b['log-meta'].classList.contains('hidden'), true);
    eq('三行都画出来了', (b['logView']._html.match(/class="line"/g) || []).length, 3);
    eq('hash 记下 mode=raw', page.win.location.hash.includes('mode=raw'), true);

    // find: 高亮 mark + matchEls; filter 只留匹配行
    b['findInput'].value = 'DNS';
    dbg.render();
    eq('find 高亮 mark', b['logView']._html.includes('<mark>DNS</mark>'), true);
    eq('find 状态显示', /1\/1/.test(b['findInfo'].textContent), true);
    b['filterToggle'].checked = true;
    dbg.render();
    eq('filter 只留匹配行', (b['logView']._html.match(/class="line"/g) || []).length, 1);
    b['filterToggle'].checked = false;
    b['findInput'].value = '';
    dbg.render();
    eq('清空 find 恢复全部行', (b['logView']._html.match(/class="line"/g) || []).length, 3);

    // 跟随开关: 只有 raw 模式才允许 raw 跟随; 表格跟随在 raw 模式停掉
    eq('raw 模式: 表格跟随不允许', dbg.followAllowed(), false);
    eq('raw 模式: raw 跟随允许', dbg.rawFollowAllowed(), true);

    // 切回表格: 表格跟随恢复, raw 跟随不允许; hash 去掉 mode
    dbg.setMode('table');
    await flush();
    eq('切回表格 logMode', dbg.logMode(), 'table');
    eq('表格卡片恢复', b['tableCard'].classList.contains('hidden'), false);
    eq('raw 卡片隐藏', b['rawCard'].classList.contains('hidden'), true);
    eq('表格跟随恢复允许', dbg.followAllowed(), true);
    eq('raw 跟随不允许', dbg.rawFollowAllowed(), false);
    eq('hash 去掉 mode', page.win.location.hash.includes('mode='), false);
  }

  // ---- 模式记忆: 上次选 raw, 下次进来 (无 hash) 直接是 raw; hash 的 mode=raw 优先 ----
  {
    const store = { 'dae.logMode': 'raw' };
    const page = bootPage({ rawText: RAW_TEXT, store });
    page.fire();
    await flush();
    await flush();
    eq('恢复上次的 raw 模式', page.win.__dbg.logMode(), 'raw');
    eq('raw 卡片显示', page.byId['rawCard'].classList.contains('hidden'), false);
    eq('raw 全文已加载', page.urls.some(u => u.includes('/api/log/raw?lines=')), true);
    eq('raw 首屏不拉 /api/log/events', page.urls.some(u => u.includes('/api/log/events')), false);
    eq('切回表格后记住 table', (() => { page.win.__dbg.setMode('table'); return store['dae.logMode']; })(), 'table');

    const page2 = bootPage({ rawText: RAW_TEXT, store: {} , hash: '#mode=raw' });
    page2.fire();
    await flush();
    eq('hash 的 mode=raw 优先于记忆', page2.win.__dbg.logMode(), 'raw');
  }

  // ---- 整页高度: 页面不滚, 表格/raw 各自内部滚 ----
  {
    const fs2 = require('fs');
    const src = fs2.readFileSync(path.join(UI, 'dae_log.html'), 'utf8');
    eq('页面不滚 (log-page 的 shell 裁剪)', /body\.log-page \.page-shell\s*\{[^}]*overflow:\s*hidden/.test(src) &&
       /body\.log-page #main\s*\{[^}]*display:\s*flex/.test(src), true);
    eq('#main 撑满高度', /body\.log-page #main\s*\{[^}]*height:\s*100%/.test(src), true);
    eq('两个视图各自 flex 撑满', /#tableCard, #rawCard\s*\{[^}]*flex:\s*1 1 auto/.test(src) &&
       /#tableCard, #rawCard\s*\{[^}]*min-height:\s*0/.test(src), true);
    eq('表格滚动区交给 flex', /\.table-wrap\s*\{[^}]*max-height:\s*none/.test(src), true);
    eq('raw 滚动区交给 flex', /#logView\s*\{[^}]*max-height:\s*none/.test(src) &&
       /#logView\s*\{[^}]*flex:\s*1 1 auto/.test(src), true);
    eq('body 带 log-page 类', /<body class="log-page">/.test(src), true);
    // 模式切换在工具栏第一行最左 (meta 在它右边)
    // 窄屏 raw: 工具栏摊平, find 排到第一行靠右 (order 3, flex 1)
    eq('窄屏 raw: 行摊平', /\.toolbar\.mode-raw \.toolbar-row\s*\{[^}]*display:\s*contents/.test(src), true);
    eq('窄屏 raw: find 在第一行 (order 3)',
       /\.toolbar\.mode-raw #findInput\s*\{[^}]*order:\s*3/.test(src) &&
       /\.toolbar\.mode-raw #findInput\s*\{[^}]*flex:\s*1 1 140px/.test(src), true);
    eq('切模式时给工具栏加 mode-raw 类',
       /toolbarCard\.classList\.toggle\('mode-raw', isRaw\)/.test(src) &&
       /id="logToolbar"/.test(src), true);
    // 工具栏固定成列方向的两行; 搜索框/find 撑满各自的控件行 (不再有固定 220px / 26rem 上限)
    eq('工具栏是列方向的行', /\.toolbar\s*\{[^}]*flex-direction:\s*column/.test(src), true);
    eq('搜索框占满控件行', /\.toolbar #search-input\s*\{[^}]*flex:\s*1 1 240px/.test(src) &&
       /\.toolbar #search-input\s*\{[^}]*width:\s*auto/.test(src), true);
    eq('raw 控件行可折行, 不固定成 flex:1', /\.toolbar-row-raw\s*\{[^}]*flex-wrap:\s*wrap/.test(src) &&
       /\.toolbar-row-raw\s*\{[^}]*flex:\s*0 0 auto/.test(src), true);
    eq('find 框撑满控件行 (去掉 26rem 上限)', /#findInput\s*\{[^}]*flex:\s*1 1 200px/.test(src) &&
       !/max-width:\s*26rem/.test(src), true);
    eq('模式切换在最左',
       /<div class="toolbar-row toolbar-row-main">\s*<span class="seg toolbar-mode" id="logMode">[\s\S]*?<\/span>\s*<div class="meta toolbar-meta" id="log-meta">/.test(src), true);
  }

  console.log(fail ? 'FAIL' : 'ok   全部通过');
  process.exit(fail ? 1 : 0);
})();
