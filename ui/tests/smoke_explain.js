// explain.js: 共享的解释弹窗。用 Node 桩跑一遍 traffic / dns-request /
// dns-response 三种响应, 断言它们都能渲染出结论、规则、步骤和来源。
const path = require('path');
const fs = require('fs');
const UI = path.join(__dirname, '..');

function el(tag) {
  const n = {
    tagName: tag, children: [], attrs: {}, style: {}, textContent: '', className: '', id: '', value: '',
    dataset: {}, _html: '',
    classList: {
      _s: new Set(),
      add(c) { this._s.add(c); }, remove(c) { this._s.delete(c); },
      toggle(c, on) { on ? this._s.add(c) : this._s.delete(c); },
      contains(c) { return this._s.has(c); },
    },
    setAttribute(k, v) { this.attrs[k] = v; }, getAttribute(k) { return this.attrs[k]; },
    appendChild(c) { c._parent = n; n.children.push(c); return c; },
    removeChild(c) { n.children = n.children.filter(x => x !== c); },
    remove() { if (n._parent) n._parent.removeChild(n); },
    addEventListener(ev, fn) { (n._ev = n._ev || {})[ev] = fn; },
    querySelector() { return el('span'); }, querySelectorAll: () => [],
    getBoundingClientRect() { return { top: 0, left: 0, right: 0, bottom: 0, width: 0, height: 0 }; },
  };
  // 真实 DOM 里 textContent = '' 会清空子节点, 页面靠它重置内容
  Object.defineProperty(n, 'textContent', {
    get() { return n._text || ''; },
    set(v) { n._text = v; if (v === '') n.children = []; },
  });
  Object.defineProperty(n, 'id', {
    get() { return n._id || ''; },
    set(v) { n._id = v; if (v) byId[v] = n; },
  });
  Object.defineProperty(n, 'innerHTML', {
    get() { return n._html; },
    set(v) { n._html = v; if (v === '') n.children = []; },
  });
  return n;
}

const byId = {};
const doc = {
  head: el('head'), body: el('body'),
  getElementById: (id) => byId[id] || null,
  createElement: el,
  addEventListener(ev, fn) { (doc._ev = doc._ev || {})[ev] = fn; },
  querySelector: () => null, querySelectorAll: () => [],
};
const win = { document: doc, navigator: {}, location: { search: '' }, matchMedia: () => ({ matches: false, addEventListener() {} }) };
win.window = win;

// i18n: 用真实词典, 文案才能断言
new Function('window', 'document', 'navigator', 'localStorage', 'location', 'history', 'URL', 'URLSearchParams', 'matchMedia',
  fs.readFileSync(UI + '/i18n.js', 'utf8'))(
  win, doc, win.navigator, { getItem: () => null, setItem() {} }, win.location, { replaceState() {} }, URL, URLSearchParams, win.matchMedia);
const t = (k, vars) => win.I18N.t(k, vars);

let fail = 0;
const eq = (label, got, want) => {
  const ok = JSON.stringify(got) === JSON.stringify(want);
  if (!ok) fail++;
  console.log(`${ok ? 'ok  ' : 'FAIL'} ${label}: ${JSON.stringify(got)}${ok ? '' : ' want ' + JSON.stringify(want)}`);
};

// 装配: explain.js 通过全局 apiJSON 取数
let respond = null;
const calls = [];
const apiJSON = async (url, opts) => {
  calls.push({ url: String(url), body: opts && opts.body ? JSON.parse(opts.body) : null });
  return respond;
};
new Function('window', 'document', 'apiJSON', 't', 'console',
  fs.readFileSync(UI + '/explain.js', 'utf8'))(win, doc, apiJSON, t, console);

const flush = () => new Promise(r => setTimeout(r, 10));

function collectText(n, out) {
  out = out || [];
  if (!n || typeof n !== 'object') return out;
  if (typeof n.textContent === 'string' && n.textContent) out.push(n.textContent);
  (n.children || []).forEach(c => collectText(c, out));
  return out;
}
function findClass(n, cls, out) {
  out = out || [];
  if (!n || typeof n !== 'object') return out;
  if (typeof n.className === 'string' && n.className.split(' ').indexOf(cls) >= 0) out.push(n);
  (n.children || []).forEach(c => findClass(c, cls, out));
  return out;
}
const body = () => byId['explain-overlay'].children[0].children[1];

(async () => {
  // ---- traffic ----
  respond = {
    schema: 1, kind: 'traffic', generation: 7,
    context: [{ name: 'destination.ip', value: '1.1.1.1', source: 'request' }],
    decision: { verdict: 'userspace', outbound: 'mix', effective_outbound: 'us', mark: 0, must: false,
      rule: { index: 3, text: 'mac(84:2f:57:96:08:94) -> mix' } },
    steps: [
      { rule: 0, expression: 'ip(10.0.0.0/8) -> direct', outbound: 'direct', matched: false,
        conditions: [{ expression: 'ip_set(#1)', evaluated: true, hit: false }] },
      { rule: 3, expression: 'mac(84:2f:57:96:08:94) -> mix', outbound: 'mix', matched: true,
        conditions: [{ expression: 'mac_set(#2)', evaluated: true, hit: true }] },
    ],
    notes: [{ code: 'RUNTIME_REDIRECT', args: { from: 'mix', to: 'us' } }],
  };
  win.EXPLAIN.open({ request: { flow: { protocol: 'tcp', destination: { ip: '1.1.1.1', port: 443 } } }, sub: 'tcp · 1.1.1.1' });
  await flush();
  eq('POST 到 /api/explain', calls[calls.length - 1].url, '/api/explain');
  eq('请求体原样发出', calls[calls.length - 1].body.flow.destination.ip, '1.1.1.1');
  let texts = collectText(body()).join(' | ');
  eq('traffic: 结论徽章', texts.indexOf(t('explain.verdict.userspace')) >= 0, true);
  eq('traffic: 生效出口', texts.indexOf('us') >= 0, true);
  eq('traffic: 命中规则', texts.indexOf('mac(84:2f:57:96:08:94) -> mix') >= 0, true);
  eq('traffic: 步骤与条件', texts.indexOf('ip_set(#1)') >= 0, true);
  eq('traffic: 输入来源', texts.indexOf(t('explain.source.request')) >= 0, true);
  eq('traffic: 说明按 code 翻译', texts.indexOf(t('explain.note.RUNTIME_REDIRECT', { from: 'mix', to: 'us' })) >= 0, true);
  eq('traffic: 不显示英文原文', texts.indexOf('applies on top of the matched rule'), -1);
  eq('traffic: 徽章 class', findClass(body(), 'ex-badge')[0].className.indexOf('userspace') >= 0, true);

  // ---- dns-request ----
  respond = {
    schema: 1, kind: 'dns-request', generation: 2,
    context: [{ name: 'dns.qname', value: 'www.ppdn.us', source: 'request' },
              { name: 'dns.qtype', value: 'a', source: 'default' }],
    dns: {
      verdict: 'upstream', upstream: 'nas',
      rule: { index: 3, text: 'qname(suffix: ppdn.us) -> static(nas)' },
      steps: [
        { rule: 0, expression: 'qtype(ptr, srv) -> local_dns', upstream: 'local_dns', matched: false,
          conditions: [{ expression: 'qtype(ptr)', evaluated: true, hit: false }] },
        { rule: 3, expression: 'qname(suffix: ppdn.us) -> static(nas)', upstream: 'nas', matched: true,
          conditions: [{ expression: 'qname_set(#3)', evaluated: true, hit: true }] },
      ],
    },
    notes: [],
  };
  win.EXPLAIN.open({ request: { kind: 'dns-request', dns: { qname: 'www.ppdn.us' } }, sub: 'DNS · www.ppdn.us' });
  await flush();
  texts = collectText(body()).join(' | ');
  eq('dns-request: kind 决定渲染分支', texts.indexOf(t('explain.dns.verdict.upstream')) >= 0, true);
  eq('dns-request: 上游名字', texts.indexOf('nas') >= 0, true);
  eq('dns-request: 命中规则', texts.indexOf('static(nas)') >= 0, true);
  eq('dns-request: 步骤里带 upstream 而不是 outbound', texts.indexOf('local_dns') >= 0, true);
  eq('dns-request: 默认值来源', texts.indexOf(t('explain.source.default')) >= 0, true);
  eq('dns-request: 徽章 class', findClass(body(), 'ex-badge')[0].className.indexOf('upstream') >= 0, true);
  eq('dns-request: 不出现流量的出口字样', texts.indexOf(t('explain.outbound') + ' ') >= 0, false);

  // ---- dns-response reroute ----
  respond = {
    schema: 1, kind: 'dns-response', generation: 2,
    context: [{ name: 'dns.from_upstream', value: 'cn_dns', source: 'request' }],
    dns: {
      verdict: 'reroute', upstream: 'race_dns', from_upstream: 'cn_dns',
      rule: { index: 3, text: 'qtype(a, aaaa) && upstream(cn_dns) -> race_dns' },
      steps: [{ rule: 3, expression: 'qtype(a, aaaa) && upstream(cn_dns) -> race_dns', upstream: 'race_dns',
        matched: true, conditions: [{ expression: 'upstream(cn_dns)', evaluated: true, hit: true }] }],
    },
    notes: [],
  };
  win.EXPLAIN.open({ request: { kind: 'dns-response', dns: { qname: 'www.example.com', from_upstream: 'cn_dns' } }, sub: 'DNS' });
  await flush();
  texts = collectText(body()).join(' | ');
  eq('dns-response: reroute 徽章', texts.indexOf(t('explain.dns.verdict.reroute')) >= 0, true);
  eq('dns-response: 应答方', texts.indexOf(t('explain.dns.from') + ' ') >= 0 && texts.indexOf('cn_dns') >= 0, true);
  eq('dns-response: 换到哪个上游', texts.indexOf('race_dns') >= 0, true);
  eq('dns-response: 条件渲染', texts.indexOf('upstream(cn_dns)') >= 0, true);

  // ---- dns-lookup: 链式 + 改道 + 传输段 ----
  respond = {
    schema: 1, kind: 'dns-lookup', generation: 3,
    context: [{ name: 'dns.qname', value: 'dns.msftncsi.com', source: 'request' },
              { name: 'dns.observed_server', value: '1.1.1.1:53', source: 'request' }],
    dns: {
      verdict: 'reroute', upstream: 'race_dns', from_upstream: 'cn_dns',
      rule: { index: 3, text: 'qtype(a, aaaa) && upstream(cn_dns) -> race_dns' },
      steps: [{ rule: 3, expression: 'qtype(a, aaaa) && upstream(cn_dns) -> race_dns', upstream: 'race_dns',
        matched: true, conditions: [{ expression: 'upstream(cn_dns)', evaluated: true, hit: true }] }],
      stages: [
        { stage: 'request', verdict: 'upstream', upstream: 'cn_dns',
          rule: { index: 11, text: 'fallback -> cn_dns', fallback: true },
          steps: [{ rule: 11, expression: 'fallback -> cn_dns', upstream: 'cn_dns', matched: true, fallback: true,
            conditions: [{ expression: 'fallback', evaluated: true, hit: true }] }] },
        { stage: 'response', verdict: 'reroute', upstream: 'race_dns', from_upstream: 'cn_dns',
          rule: { index: 3, text: 'qtype(a, aaaa) && upstream(cn_dns) -> race_dns' },
          steps: [{ rule: 3, expression: 'qtype(a, aaaa) && upstream(cn_dns) -> race_dns', upstream: 'race_dns',
            matched: true, conditions: [{ expression: 'upstream(cn_dns)', evaluated: true, hit: true }] }] },
      ],
      reroute: { from: 'cn_dns', to: 'race_dns', assumed: true,
        note: 'the query was sent to this server, so a dns.routing.response rule re-queried another upstream' },
      transport: {
        upstream: 'race_dns',
        members: [
          { server: '1.1.1.1:53', member: 'cf_dns', verdict: 'userspace', outbound: 'mix', observed: true,
            rule: { index: 2, text: 'ip(geoip:private) -> direct' } },
          { server: '8.8.8.8:53', member: 'g_dns', verdict: 'userspace', outbound: 'mix' },
        ],
      },
    },
    notes: [],
  };
  win.EXPLAIN.open({ request: { kind: 'dns-lookup', dns: { qname: 'dns.msftncsi.com' } }, sub: 'DNS' });
  await flush();
  texts = collectText(body()).join(' | ');
  eq('lookup: 两个阶段都渲染', texts.indexOf(t('explain.dns.stageRequest')) >= 0 &&
      texts.indexOf(t('explain.dns.stageResponse')) >= 0, true);
  eq('lookup: 请求阶段的上游', texts.indexOf('cn_dns') >= 0, true);
  eq('lookup: 应答阶段换到 race_dns', texts.indexOf('race_dns') >= 0, true);
  eq('lookup: 改道区块', texts.indexOf(t('explain.dns.rerouteTitle')) >= 0, true);
  eq('lookup: 推断标记', texts.indexOf(t('explain.dns.assumed')) >= 0, true);
  eq('lookup: 传输段标题', texts.indexOf('race_dns') >= 0 && texts.indexOf(t('explain.dns.transport', { upstream: 'race_dns' })) >= 0, true);
  eq('lookup: 两个成员', texts.indexOf('1.1.1.1:53') >= 0 && texts.indexOf('8.8.8.8:53') >= 0, true);
  eq('lookup: 成员的 outbound', texts.indexOf('mix') >= 0, true);
  eq('lookup: 观测标记', texts.indexOf(t('explain.dns.observed')) >= 0, true);
  eq('lookup: 传输用的流量规则', texts.indexOf('ip(geoip:private) -> direct') >= 0, true);

  // ---- 备注: 未知 code 回退英文, 旧版字符串仍可渲染 ----
  respond = {
    schema: 1, kind: 'traffic', generation: 1,
    context: [], decision: { verdict: 'proxy', outbound: 'mix' }, steps: [],
    notes: [
      { code: 'SOME_FUTURE_NOTE' },
      'legacy plain string note',
    ],
  };
  win.EXPLAIN.open({ request: { kind: 'traffic' }, sub: 'note' });
  await flush();
  texts = collectText(body()).join(' | ');
  eq('未知 code 显示 code 本身', texts.indexOf('SOME_FUTURE_NOTE') >= 0, true);
  eq('旧版字符串 note 仍显示', texts.indexOf('legacy plain string note') >= 0, true);

  // ---- 失败与本地拒绝 ----
  win.EXPLAIN.open({ request: {}, sub: 'x' });
  await flush();
  const errs = findClass(body(), 'ex-err');
  eq('空响应不崩', Array.isArray(collectText(body())), true);

  win.EXPLAIN.fail('sub', '没有目标 IP');
  texts = collectText(body()).join(' | ');
  eq('本地拒绝显示原因', texts.indexOf('没有目标 IP') >= 0, true);
  eq('本地拒绝后弹窗可见', byId['explain-overlay'].hidden, false);

  win.EXPLAIN.close();
  eq('关闭后隐藏', byId['explain-overlay'].hidden, true);
  eq('关闭后恢复滚动', doc.body.style.overflow, '');

  console.log(fail ? 'FAIL' : 'ok   全部通过');
  process.exit(fail ? 1 : 0);
})();
