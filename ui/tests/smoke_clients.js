// api.js 的客户端名字: /api/clients 表 + 地址规范化 + name -> MAC -> 地址
const path = require('path');
const fs = require('fs');
const UI = path.join(__dirname, '..');

let fail = 0;
const eq = (label, got, want) => {
  const ok = JSON.stringify(got) === JSON.stringify(want);
  if (!ok) fail++;
  console.log(`${ok ? 'ok  ' : 'FAIL'} ${label}: ${JSON.stringify(got)}${ok ? '' : ' want ' + JSON.stringify(want)}`);
};

const TABLE = {
  '192.168.16.180': { name: 'Pixel-9-Pro-XL', mac: 'c0:1c:6a:79:06:11', source: 'lease' },
  '2408:8207::4f1a': { name: 'Pixel-9-Pro-XL', mac: 'c0:1c:6a:79:06:11', source: 'lease' },
  '192.168.16.157': { mac: '84:88:32:a8:67:fa' },
  '10.0.0.3': { name: 'wg0-client', source: 'custom' },
};

let fetched = 0;
const fetchImpl = async (url) => {
  if (String(url).includes('/api/clients')) fetched++;   // 只数这张表
  return { ok: true, json: async () => ({ clients: TABLE }) };
};

const win = {
  location: { pathname: '/ui/dae_log.html', search: '', href: '' },
  localStorage: { getItem: () => null, setItem() {} },
  document: {},
};
win.window = win;
const doc = { addEventListener() {}, getElementById: () => null, createElement: () => ({}), body: {} };

const src = fs.readFileSync(UI + '/api.js', 'utf8');
const fn = new Function('window','document','fetch','localStorage','location','console','setTimeout','clearTimeout',
  src + 'return { loadClients, clientLabel, clientAddrKey, splitClientCell, describeClient, nameByMac, lookupIPOf };');
const mod = fn(win, doc, fetchImpl, win.localStorage, win.location, console, () => 0, () => {});

(async () => {
  eq('未加载时退回空', mod.clientLabel('[2408:8207::4f1a]:443'), '');

  // 地址规范化: 面板行里的 [addr]:port / v4:port / zone 都要能对上表的 key
  eq('v6 带端口', mod.clientAddrKey('[2408:8207::4f1a]:443'), '2408:8207::4f1a');
  eq('裸 v6', mod.clientAddrKey('2408:8207::4f1a'), '2408:8207::4f1a');
  eq('v4 带端口', mod.clientAddrKey('192.168.16.180:5000'), '192.168.16.180');
  eq('链路本地 zone', mod.clientAddrKey('[fe80::1%eth0]:53'), 'fe80::1');
  eq('大小写', mod.clientAddrKey('[2408:8207::4F1A]:1'), '2408:8207::4f1a');
  eq('IPv4-mapped 还原成 IPv4', mod.clientAddrKey('[::ffff:192.168.16.99]:56065'), '192.168.16.99');
  eq('空值', mod.clientAddrKey(''), '');

  const before = fetched;
  await mod.loadClients();
  await mod.loadClients();
  eq('客户端表只取一次', fetched - before, 1);

  eq('名字优先', mod.clientLabel('[2408:8207::4f1a]:443'), 'Pixel-9-Pro-XL');
  eq('没有名字退回 MAC', mod.clientLabel('192.168.16.157:5000'), '84:88:32:a8:67:fa');
  eq('自定义文件的名字', mod.clientLabel('10.0.0.3:51820'), 'wg0-client');
  eq('查不到返回空 (调用方显示地址)', mod.clientLabel('[2408:dead::1]:443'), '');

  // 日志页的单元格带协议标签, 标签要保留, 只把地址换成名字
  eq('带标签: 名字', mod.clientLabel('[TCP4] 192.168.16.180:31043'), '[TCP4] Pixel-9-Pro-XL');
  eq('带标签: 只有 MAC', mod.clientLabel('[UDP4] 192.168.16.157:53'), '[UDP4] 84:88:32:a8:67:fa');
  eq('带标签: IPv6', mod.clientLabel('[DNS] [2408:8207::4f1a]:64242'), '[DNS] Pixel-9-Pro-XL');
  eq('带标签: DNS(TCP) IPv4', mod.clientLabel('[DNS(TCP)] 192.168.16.180:58129'), '[DNS(TCP)] Pixel-9-Pro-XL');
  eq('带标签: DNS(TCP) IPv6', mod.clientLabel('[DNS(TCP)] [2408:8207::4f1a]:64242'), '[DNS(TCP)] Pixel-9-Pro-XL');
  eq('带标签: 查不到就原样', mod.clientLabel('[DNS] 1.2.3.4:53'), '');
  eq('IPv6 的方括号不是标签', mod.splitClientCell('[2408::1]:443').tag, '');

  // describeClient: popup 要用的地址/MAC/名字
  {
    const d1 = mod.describeClient('[DNS] 192.168.16.180:31043');
    eq('popup: 有名字的客户端', [d1.addr, d1.mac, d1.name], ['192.168.16.180', 'c0:1c:6a:79:06:11', 'Pixel-9-Pro-XL']);
    const d2 = mod.describeClient('[UDP4] 192.168.16.157:53');
    eq('popup: 只有 MAC', [d2.addr, d2.mac, d2.name], ['192.168.16.157', '84:88:32:a8:67:fa', '']);
    const d3 = mod.describeClient('[DNS] 9.9.9.9:53');
    eq('popup: 查不到', [d3.addr, d3.mac, d3.name], ['9.9.9.9', '', '']);
    const dTcp4 = mod.describeClient('[DNS(TCP)] 192.168.16.180:58129');
    eq('popup: DNS(TCP) IPv4 地址不误解析', [dTcp4.addr, dTcp4.mac, dTcp4.name], ['192.168.16.180', 'c0:1c:6a:79:06:11', 'Pixel-9-Pro-XL']);
    const dTcp6 = mod.describeClient('[DNS(TCP)] [2408:8207::4f1a]:64242');
    eq('popup: DNS(TCP) IPv6 地址不误解析', [dTcp6.addr, dTcp6.mac, dTcp6.name], ['2408:8207::4f1a', 'c0:1c:6a:79:06:11', 'Pixel-9-Pro-XL']);

    // 地址不在表里, 但日志行自带 MAC: 用行里的 MAC 查名字
    const d4 = mod.describeClient('[TCP6] [2408:dead::1]:443', 'c0:1c:6a:79:06:11');
    eq('行内 MAC 兜底: 名字', [d4.addr, d4.mac, d4.name], ['2408:dead::1', 'c0:1c:6a:79:06:11', 'Pixel-9-Pro-XL']);
    eq('行内 MAC: 显示名', mod.clientLabel('[TCP6] [2408:dead::1]:443', 'c0:1c:6a:79:06:11'), '[TCP6] Pixel-9-Pro-XL');
    // 行里的 MAC 没有名字 -> 显示 MAC
    eq('行内 MAC 无名字: 显示 MAC', mod.clientLabel('[TCP6] [2408:dead::2]:443', '74:F9:CA:92:18:5B'), '[TCP6] 74:f9:ca:92:18:5b');
    // 行里没有 MAC -> 退回地址
    eq('没有 MAC: 退回空', mod.clientLabel('[TCP6] [2408:dead::3]:443', ''), '');
  }

  // lookupIPOf: 只有 IP 才反查, 域名/无端口的不算
  if (mod.lookupIPOf) {
    eq('lookupIPOf: IPv4', mod.lookupIPOf('1.1.1.1:53'), '1.1.1.1');
    eq('lookupIPOf: IPv6', mod.lookupIPOf('[2408:8207::1]:443'), '2408:8207::1');
    eq('lookupIPOf: 域名不反查', mod.lookupIPOf('fcm.googleapis.com:443'), '');
    eq('lookupIPOf: 带标签的 IP', mod.lookupIPOf('[TCP4] 8.8.8.8:53'), '8.8.8.8');
  }

  // 两个面板都把名字接到 src 列, 并且手机上没有 hover 时点一下能切回完整地址
  const logSrc = fs.readFileSync(UI + '/dae_log.html', 'utf8');
  const connSrc = fs.readFileSync(UI + '/dae_conn.html', 'utf8');
  eq('log 页 src 用 clientLabel', /clientLabel\(cell, row\[5\]\)/.test(logSrc), true);
  eq('log 页 src 用共享 helper', /attachSrcCell\(td, cell, row\[5\]\)/.test(logSrc), true);
  // dst 与连接面板统一走 dstPopup (域名:端口 + IP:端口), 不再各自调 attachDstCell
  eq('log 页 dst 用共享 popup', /dstPopup\(td, \{/.test(logSrc), true);
  eq('conn 页 src 用共享 helper', /clientPopup\(srcCell, srcCell\._conn\.src/.test(connSrc), true);
  // 目标列统一走 dstPopup(域名:端口 + IP:端口), 只有 IP 时附带反查
  eq('conn 页 dst 用共享 popup', /dstPopup\(dstCell/.test(connSrc), true);
  eq('conn 页 dst 带上域名/IP/端口', /_dstDomain/.test(connSrc) && /_dstIp/.test(connSrc) && /_dstPort/.test(connSrc), true);
  const apiSrc = fs.readFileSync(UI + '/api.js', 'utf8');
  eq('弹窗实现在 api.js', /function showPopup\(/.test(apiSrc) && /function closePopup\(/.test(apiSrc), true);
  eq('src 的绑定共享', /function attachSrcCell\(/.test(apiSrc), true);
  // dst 统一走 dstPopup (域名:端口 + IP:端口, 只有 IP 时附带反查)
  eq('dst 弹窗共享', /function dstPopup\(/.test(apiSrc) && /function lookupIPOf\(/.test(apiSrc), true);
  eq('popup 点自己关闭', /el\.addEventListener\('click'[\s\S]{0,140}closePopup\(\)/.test(apiSrc), true);
  eq('popup 列出 IP 和 MAC', /log\.bubble\.ip/.test(apiSrc) && /log\.bubble\.mac/.test(apiSrc), true);
  eq('popup 固定定位', /position: fixed/.test(apiSrc), true);
  eq('popup 有选区保护', /function popupHasSelection\(/.test(apiSrc), true);
  eq('popup 点击先看选区', /if \(popupHasSelection\(\)\) return;/.test(apiSrc), true);
  eq('外部点击也看选区', (apiSrc.match(/popupHasSelection\(\)\) return;/g) || []).length, 2);
  eq('popup 文字可选', /-webkit-user-select: text/.test(apiSrc) && /user-select: text/.test(apiSrc), true);
  eq('再次点同一格关闭 popup', /popupAnchor === anchor/.test(apiSrc), true);
  // popup 是独立 fixed 元素, 重画不影响它 (不需要 reattach)
  eq('log 页不再自己管理 popup 锚点', !/reattachClientBubble|showClientBubble/.test(logSrc), true);
  eq('src 记下地址', /td\.dataset\.clientKey = describeClient\(cell, row\[5\]\)\.addr/.test(logSrc), true);
  // 地址没解析出来时也要能点开 popup (手机没有 hover)
  eq('未解析的 src 也能点', !/if \(label\) \{\s*\/\/ 手机上没有 hover/.test(logSrc), true);
  eq('log 搜索包含设备名/MAC', /function rowMatches\(row, term\)/.test(logSrc) && /describeClient\(row\[1\], row\[5\]\)/.test(logSrc), true);
  // 三个入口 (首屏/搜索/跟随追加) 共用 applySearchFilter → rowMatches
  // 定义 1 处 + 四个入口 (首屏/搜索/跟随追加/名字表到达) 共用
  eq('过滤统一到 applySearchFilter', (logSrc.match(/applySearchFilter\(\)/g) || []).length, 5);
  eq('谓词只在 applySearchFilter 里调用',
     (logSrc.match(/rowMatches\(row, term\)/g) || []).length -
     (logSrc.match(/function rowMatches\(row, term\)/g) || []).length, 1);
  eq('日志行自带 MAC 参与解析', /mac="\(\[\^"\]\+\)"/.test(logSrc) && /clientLabel\(cell, row\[5\]\)/.test(logSrc), true);
  eq('conn 页 src 用 clientLabel (带行内 MAC)', /clientLabel\(c\.src, c\.mac\)/.test(connSrc), true);

  console.log(fail ? 'FAIL' : 'ok   全部通过');
  process.exit(fail ? 1 : 0);
})();
