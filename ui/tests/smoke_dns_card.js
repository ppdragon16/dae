// DNS 缓存卡片: 与饼图共用窗口、当前值、坐标轴、数据不足时的表现
const path = require('path');
const UI = path.join(__dirname, '..');

const fs = require('fs');
function el(tag) {
  const n = {
    tagName: tag, children: [], attrs: {}, style: {}, textContent: '', _html: '', _width: 300, _height: 150,
    setAttribute(k, v) { this.attrs[k] = v; }, getAttribute(k) { return this.attrs[k]; },
    appendChild(c) { this.children.push(c); return c; },
    removeChild(c) { this.children = this.children.filter(x => x !== c); },
    get clientWidth() { return this._width; }, get clientHeight() { return this._height; },
    get parentElement() { return { clientWidth: this._width }; },
    set innerHTML(v) { if (v === '') { this.children = []; this._html = ''; } this._html = v; },
    get innerHTML() { return this._html; },
    querySelector() { return el('span'); },
    addEventListener() {}, classList: { add() {}, toggle() {}, remove() {} },
  };
  Object.defineProperty(n, 'firstChild', { get() { return this.children[0] || null; } });
  return n;
}
const src = fs.readFileSync(UI + '/index.html', 'utf8');
const inline = [...src.matchAll(/<script(?![^>]*\bsrc=)[^>]*>([\s\S]*?)<\/script>/g)].map(m => m[1])[0];
const gid = {};
let fetchText = '';
const document = {
  hidden: false,
  getElementById: id => (gid[id] = gid[id] || el('div')),
  createElement: el, createElementNS: (_, tag) => el(tag),
  addEventListener() {}, body: el('body'), querySelectorAll: () => [],
};
const noop = () => {};
const localStorage = { getItem: () => null, setItem() {} };
const fn = new Function('document','window','t','I18N','apiText','api','setInterval','clearInterval','console','setTimeout','clearTimeout','localStorage', inline + `
  return { pollDnsCache, drawChart, aggregateHistory, parseHistoryBlocks, syncRange, setApiText: (s) => { apiTextImpl = s; } };`);
// apiText 由外部闭包提供, 用可变引用
const apiText = async () => fetchText;
const mod = fn(document, { document, addEventListener() {}, location: {} }, k => k,
  { apply() {}, withLang: x => x }, apiText, async () => ({}), () => 0, noop, console, noop, noop, localStorage);

let fail = 0;
const eq = (label, got, want) => {
  const ok = JSON.stringify(got) === JSON.stringify(want);
  if (!ok) fail++;
  console.log(`${ok ? 'ok  ' : 'FAIL'} ${label}: ${JSON.stringify(got)}${ok ? '' : ' want ' + JSON.stringify(want)}`);
};

(async () => {
  fetchText = '#dae-metrics-history v1\n#schema 1\ndae_dns_cache_size\n#samples\n1000 100\n1030 180\n1060 260\n';
  await mod.pollDnsCache();
  eq('当前值 = 最后一个采样', gid['dnsNow'].textContent, '260');
  const svg = gid['spark-dns'];
  eq('折线 + 面积', svg.children.filter(c => c.tagName === 'path').length, 2);
  eq('网格 3 条', svg.children.filter(c => c.tagName === 'line').length, 3);
  const labels = svg.children.filter(c => c.tagName === 'text');
  eq('纵轴从 0 开始', labels[0].textContent, '0');
  eq('时间轴 3 个刻度', labels.length, 6);
  eq('viewBox 用卡片高度', svg.attrs.viewBox, '0 0 300 150');

  // 只有一个点: 不画线, 但当前值有
  fetchText = '#schema 1\ndae_dns_cache_size\n#samples\n1000 42\n';
  await mod.pollDnsCache();
  eq('单点无折线', gid['spark-dns'].children.length, 0);
  eq('单点仍显示当前值', gid['dnsNow'].textContent, '42');

  // 空数据
  fetchText = '';
  await mod.pollDnsCache();
  eq('无数据显示占位', gid['dnsNow'].textContent, '—');

  // 窗口标签
  mod.syncRange();
  eq('范围文字已填', /最近|last/.test(gid['dnsRange'].textContent) || gid['dnsRange'].textContent.length > 0, true);

  console.log(fail ? 'FAIL' : 'ok   全部通过');
  process.exit(fail ? 1 : 0);
})();
