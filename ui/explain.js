// SPDX-License-Identifier: AGPL-3.0-only

// 路由解释弹窗 (共享给连接面板与日志面板)。
//
// 用法:
//   EXPLAIN.open({ request: <POST /api/explain 的 body>, sub: '副标题' })
//
// 面板只负责构造请求 (它知道这一行有哪些字段) 和给一句副标题; 结论、规则、
// 匹配过程、输入来源都由服务端算出来, 这里只负责显示。
(function (global) {
  'use strict';

  // _t: 本地别名 (check_keys.js 认识这个写法), 没有 i18n 时退回 key
  function _t(k, vars) { return typeof t === 'function' ? t(k, vars) : k; }

  // ---- 样式: 只注入一次; 颜色全部走页面的 token ----
  function injectStyle() {
    if (document.getElementById('explain-style')) return;
    const style = document.createElement('style');
    style.id = 'explain-style';
    style.textContent = `
.explain-mark { cursor: pointer; }
.explain-mark:hover { color: var(--primary-color); }
/* 圆圈里一个问号: 用 CSS 画而不是 emoji, 各平台字体/配色才不会跑偏 */
.explain-mark::after {
  content: '?';
  display: inline-block;
  box-sizing: border-box;
  width: 13px;
  height: 13px;
  margin-left: 5px;
  border: 1px solid currentColor;
  border-radius: 50%;
  font-size: 9px;
  font-weight: 600;
  line-height: 11px;
  text-align: center;
  vertical-align: 1px;
  opacity: 0.55;
}
.explain-mark:hover::after { opacity: 0.9; }
.ex-overlay {
  position: fixed; inset: 0; z-index: 60; display: flex; align-items: flex-start;
  justify-content: center; padding: 24px 12px; overflow-y: auto;
  background: var(--overlay-bg);
}
.ex-overlay[hidden] { display: none; }
.ex-panel {
  display: flex; flex-direction: column; width: min(760px, 100%);
  max-height: calc(100vh - 48px); overflow: hidden;
  background: var(--card-bg); color: var(--text-color);
  border-radius: var(--border-radius); box-shadow: var(--shadow-pop);
}
.ex-head {
  display: flex; align-items: flex-start; gap: 10px;
  padding: 14px 16px 10px; border-bottom: 1px solid var(--divider-color);
}
.ex-title { font-size: 15px; font-weight: 600; }
.ex-sub { margin-top: 2px; font-size: 12px; color: var(--grey); word-break: break-all; }
.ex-close {
  flex: none; margin-left: auto; width: 28px; height: 28px; padding: 0;
  font-size: 18px; line-height: 1; color: var(--grey);
  background: transparent; border: 0; border-radius: 8px; cursor: pointer;
}
.ex-close:hover { background: var(--row-hover); }
.ex-body { padding: 12px 16px 14px; overflow-y: auto; }
.ex-sec + .ex-sec { margin-top: 14px; }
.ex-label { margin-bottom: 6px; font-size: 12px; font-weight: 600; color: var(--grey); }
.ex-verdict-row { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; font-size: 13px; }
.ex-badge { padding: 2px 9px; border-radius: 999px; font-size: 12px; font-weight: 600; }
.ex-badge.kernel_direct, .ex-badge.accept { color: var(--ok-fg); background: var(--ok-bg); }
.ex-badge.userspace, .ex-badge.upstream, .ex-badge.asis { color: var(--info-fg); background: var(--info-bg); }
.ex-badge.drop, .ex-badge.reject { color: var(--err-fg); background: var(--err-bg); }
.ex-badge.reroute { color: var(--warn-fg); background: var(--warn-bg); }
.ex-arrow { color: var(--grey); }
.ex-chip {
  padding: 1px 7px; border-radius: 999px; font-size: 11px;
  color: var(--chip-fg); background: var(--chip-bg);
}
.ex-rule {
  padding: 8px 10px; border-radius: 8px; font-family: var(--font-mono); font-size: 12px;
  background: var(--editor-bg); white-space: pre-wrap; word-break: break-all;
}
.ex-rule-idx { margin-left: 6px; color: var(--grey); }
.ex-steps { display: flex; flex-direction: column; gap: 1px; }
.ex-step { border-radius: 8px; }
.ex-step > summary {
  display: flex; align-items: baseline; gap: 8px; padding: 4px 6px;
  border-radius: 8px; cursor: pointer; list-style: none;
}
.ex-step > summary::-webkit-details-marker { display: none; }
.ex-step > summary:hover { background: var(--row-hover); }
.ex-step .st { flex: none; width: 1em; }
.ex-step.hit .st { color: var(--green); }
.ex-step.miss .st { color: var(--grey); }
.ex-expr { font-family: var(--font-mono); font-size: 12px; word-break: break-all; }
.ex-out { flex: none; margin-left: auto; font-size: 12px; color: var(--grey); }
.ex-conds { padding: 2px 0 6px 26px; }
.ex-cond { font-family: var(--font-mono); font-size: 11.5px; color: var(--grey); word-break: break-all; }
.ex-cond .hit { color: var(--green); }
.ex-cond .miss { color: var(--red); }
.ex-kv {
  display: flex; gap: 8px; padding: 3px 0; font-size: 12px;
  border-top: 1px solid var(--divider-color);
}
.ex-kv:first-of-type { border-top: 0; }
.ex-kv .k { flex: none; min-width: 8.5em; color: var(--grey); }
.ex-kv .v { font-family: var(--font-mono); word-break: break-all; }
.ex-src { flex: none; padding: 0 6px; border-radius: 999px; font-size: 11px; color: var(--chip-fg); background: var(--chip-bg); }
.ex-notes { margin: 0; padding-left: 18px; font-size: 12px; color: var(--muted); }
.ex-notes li { margin: 2px 0; }
.ex-loading { padding: 10px 0; font-size: 13px; color: var(--muted); }
.ex-err {
  padding: 10px 12px; border-radius: 8px; font-size: 12.5px;
  color: var(--err-fg); background: var(--err-bg); word-break: break-all;
}
.ex-foot {
  display: flex; justify-content: flex-end; gap: 8px;
  padding: 10px 16px; border-top: 1px solid var(--divider-color);
}
@media (max-width: 620px) {
  /* 手机上占满全屏, 把空间留给步骤列表 */
  .ex-overlay { padding: 0; }
  .ex-panel { width: 100%; height: 100%; max-height: 100vh; border-radius: 0; }
  .ex-kv { flex-wrap: wrap; }
  .ex-kv .k { min-width: 0; }
}`;
    document.head.appendChild(style);
  }

  // ---- 文案 ----
  function trafficVerdictText(v) {
    switch (v) {
      case 'kernel_direct': return _t('explain.verdict.kernel_direct');
      case 'drop': return _t('explain.verdict.drop');
      default: return _t('explain.verdict.userspace');
    }
  }
  function dnsVerdictText(v) {
    switch (v) {
      case 'reject': return _t('explain.dns.verdict.reject');
      case 'asis': return _t('explain.dns.verdict.asis');
      case 'accept': return _t('explain.dns.verdict.accept');
      case 'reroute': return _t('explain.dns.verdict.reroute');
      default: return _t('explain.dns.verdict.upstream');
    }
  }
  function sourceText(src) {
    switch (src) {
      case 'request': return _t('explain.source.request');
      case 'default': return _t('explain.source.default');
      default: return _t('explain.source.unknown');
    }
  }

  // ---- 骨架与状态 ----
  let el = null;        // 常驻骨架, 反复打开只换内容
  let seq = 0;          // 只认最后一次请求的结果 (连点时丢弃旧响应)
  let ctrl = null;
  let data = null;      // 供"复制 JSON"

  function exEl(tag, cls, text) {
    const n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text != null) n.textContent = text;
    return n;
  }
  function section(label) {
    const sec = exEl('div', 'ex-sec');
    sec.appendChild(exEl('div', 'ex-label', label));
    return sec;
  }

  function ensure() {
    if (el) return el;
    injectStyle();
    const over = exEl('div', 'ex-overlay');
    over.id = 'explain-overlay';
    over.hidden = true;
    over.addEventListener('click', (e) => { if (e.target === over) close(); });

    const panel = exEl('div', 'ex-panel');
    panel.setAttribute('role', 'dialog');
    panel.setAttribute('aria-modal', 'true');

    const head = exEl('div', 'ex-head');
    const headText = exEl('div');
    const title = exEl('div', 'ex-title', _t('explain.title'));
    const sub = exEl('div', 'ex-sub');
    headText.appendChild(title);
    headText.appendChild(sub);
    const closeX = exEl('button', 'ex-close', '×');
    closeX.type = 'button';
    closeX.title = _t('common.close');
    closeX.addEventListener('click', close);
    head.appendChild(headText);
    head.appendChild(closeX);

    const body = exEl('div', 'ex-body');
    const foot = exEl('div', 'ex-foot');
    const copyBtn = exEl('button', null, _t('explain.copy'));
    copyBtn.type = 'button';
    copyBtn.addEventListener('click', () => copyJSON(copyBtn));
    const closeBtn = exEl('button', null, _t('common.close'));
    closeBtn.type = 'button';
    closeBtn.addEventListener('click', close);
    foot.appendChild(copyBtn);
    foot.appendChild(closeBtn);

    panel.appendChild(head);
    panel.appendChild(body);
    panel.appendChild(foot);
    over.appendChild(panel);
    document.body.appendChild(over);
    el = { over: over, sub: sub, body: body };
    return el;
  }

  // open({ request, sub }) — request 是 POST /api/explain 的 body。
  function open(opts) {
    const els = ensure();
    const mySeq = ++seq;
    if (ctrl) ctrl.abort();
    ctrl = typeof AbortController === 'function' ? new AbortController() : null;
    data = null;
    els.over.hidden = false;
    document.body.style.overflow = 'hidden';
    els.sub.textContent = opts.sub || '';
    els.body.textContent = '';
    els.body.appendChild(exEl('div', 'ex-loading', _t('explain.loading')));

    const req = {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(opts.request),
    };
    if (ctrl) req.signal = ctrl.signal;
    apiJSON('/api/explain', req).then((res) => {
      if (mySeq !== seq) return;
      data = res;
      render(res);
    }).catch((err) => {
      if (mySeq !== seq) return;
      els.body.textContent = '';
      els.body.appendChild(exEl('div', 'ex-err', _t('explain.failed', { msg: err.message })));
    });
  }

  // fail(msg) — 本地就知道无法解释时 (缺目标 IP 之类), 不打扰服务端。
  function fail(sub, msg) {
    const els = ensure();
    seq++;
    if (ctrl) { ctrl.abort(); ctrl = null; }
    data = null;
    els.over.hidden = false;
    document.body.style.overflow = 'hidden';
    els.sub.textContent = sub || '';
    els.body.textContent = '';
    els.body.appendChild(exEl('div', 'ex-err', msg));
  }

  function close() {
    if (!el) return;
    seq++;
    if (ctrl) { ctrl.abort(); ctrl = null; }
    el.over.hidden = true;
    document.body.style.overflow = '';
  }

  // ---- 渲染 ----
  function render(res) {
    const els = ensure();
    els.body.textContent = '';
    if (res.kind === 'dns-request' || res.kind === 'dns-response' || res.kind === 'dns-lookup') renderDNS(res);
    else renderTraffic(res);
  }

  function decisionSection(label, nodes) {
    const sec = section(label);
    const row = exEl('div', 'ex-verdict-row');
    nodes.forEach((n) => row.appendChild(n));
    sec.appendChild(row);
    return sec;
  }

  function ruleSection(rule) {
    const sec = section(_t('explain.rule'));
    const box = exEl('div', 'ex-rule');
    if (!rule) {
      box.textContent = _t('explain.unknownValue');
    } else if (rule.fallback) {
      box.appendChild(exEl('div', null, _t('explain.fallback')));
      box.appendChild(exEl('div', null, rule.text || ''));
    } else {
      box.appendChild(exEl('div', null, rule.text || ''));
      box.appendChild(exEl('span', 'ex-rule-idx', '#' + rule.index));
    }
    sec.appendChild(box);
    return sec;
  }

  function stepsSection(steps, targetField) {
    if (!steps || !steps.length) return null;
    const sec = section(_t('explain.steps', { n: steps.length }));
    const list = exEl('div', 'ex-steps');
    steps.forEach((st) => {
      const item = document.createElement('details');
      item.className = 'ex-step ' + (st.matched ? 'hit' : 'miss');
      if (st.matched) item.setAttribute('open', '');
      const sum = document.createElement('summary');
      sum.appendChild(exEl('span', 'st', st.matched ? '✓' : '✗'));
      sum.appendChild(exEl('span', 'ex-expr', st.expression || ''));
      sum.appendChild(exEl('span', 'ex-out', st[targetField] || ''));
      item.appendChild(sum);
      const conds = st.conditions || [];
      if (conds.length) {
        const box = exEl('div', 'ex-conds');
        conds.forEach((cd) => {
          const line = exEl('div', 'ex-cond');
          const state = cd.evaluated ? (cd.hit ? 'hit' : 'miss') : '';
          line.appendChild(exEl('span', state, cd.evaluated ? (cd.hit ? '✓ ' : '✗ ') : '· '));
          line.appendChild(exEl('span', null, cd.expression || ''));
          if (cd.negated) line.appendChild(exEl('span', null, ' (' + _t('explain.condNegated') + ')'));
          if (!cd.evaluated) line.appendChild(exEl('span', null, ' (' + _t('explain.condSkipped') + ')'));
          box.appendChild(line);
        });
        item.appendChild(box);
      }
      list.appendChild(item);
    });
    sec.appendChild(list);
    return sec;
  }

  function inputsSection(fields) {
    if (!fields || !fields.length) return null;
    const sec = section(_t('explain.inputs'));
    fields.forEach((f) => {
      const kv = exEl('div', 'ex-kv');
      kv.appendChild(exEl('span', 'k', f.name));
      kv.appendChild(exEl('span', 'v', f.value || _t('explain.unknownValue')));
      kv.appendChild(exEl('span', 'ex-src ' + (f.source || ''), sourceText(f.source)));
      sec.appendChild(kv);
    });
    return sec;
  }

  // 服务端备注的 code: 文案在 i18n 的 explain.note.<code>. 服务端只给符号,
  // 不给句子. 这里显式列出已知 code, 好让 check_keys.js 的 key 审计看得见
  // (动态拼 key 它扫不到).
  const NOTE_CODES = [
    'NO_DOMAIN_EVIDENCE', 'RUNTIME_REDIRECT', 'QTYPE_DEFAULTED', 'REQUEST_STAGE_ONLY',
    'QUERY_REJECTED', 'QUERY_ASIS', 'NO_RESPONSE_RULES', 'ANSWER_ACCEPTED',
    'ANSWER_DROPPED', 'ANSWER_REQUERIED', 'OBSERVED_NOT_COMPARED',
    'OBSERVED_SERVER_UNKNOWN', 'OBSERVED_SERVER_AMBIGUOUS', 'RESPONSE_ROUTING_NOT_EVAL',
    'REROUTE_INFERRED', 'VIA_BINDING', 'STATIC_ANSWER', 'UPSTREAM_UNRESOLVED',
    'TRAFFIC_ROUTING_UNAVAILABLE',
  ];

  // 不认识的 code 就显示 code 本身 (比空白更有用, 也便于发现漏翻译).
  function noteText(n) {
    if (!n) return '';
    if (typeof n === 'string') return n; // 更早的服务端直接把句子放在 notes 里
    const key = 'explain.note.' + n.code;
    const text = _t(key, n.args || {});
    return text === key ? n.code : text;
  }

  function notesSection(notes) {
    if (!notes || !notes.length) return null;
    const sec = section(_t('explain.notes'));
    const ul = exEl('ul', 'ex-notes');
    notes.forEach((n) => {
      const text = noteText(n);
      if (text) ul.appendChild(exEl('li', null, text));
    });
    sec.appendChild(ul);
    return sec;
  }

  function renderTraffic(res) {
    const els = ensure();
    const d = res.decision || {};
    const nodes = [exEl('span', 'ex-badge ' + (d.verdict || 'userspace'), trafficVerdictText(d.verdict))];
    const chain = exEl('span');
    chain.appendChild(exEl('span', null, _t('explain.outbound') + ' '));
    chain.appendChild(exEl('strong', null, d.outbound || '—'));
    nodes.push(chain);
    if (d.effective_outbound && d.effective_outbound !== d.outbound) {
      nodes.push(exEl('span', 'ex-arrow', '→'));
      nodes.push(exEl('span', null, _t('explain.effective') + ' ' + d.effective_outbound));
    }
    if (d.must) nodes.push(exEl('span', 'ex-chip', _t('explain.must')));
    if (d.mark) nodes.push(exEl('span', 'ex-chip', _t('explain.mark') + ' ' + d.mark));
    els.body.appendChild(decisionSection(_t('explain.decision'), nodes));
    els.body.appendChild(ruleSection(d.rule));
    const steps = stepsSection(res.steps, 'outbound');
    if (steps) els.body.appendChild(steps);
    const inputs = inputsSection(res.context);
    if (inputs) els.body.appendChild(inputs);
    const notes = notesSection(res.notes);
    if (notes) els.body.appendChild(notes);
  }

  function renderDNS(res) {
    const els = ensure();
    const d = res.dns || {};

    // 链式解释 (dns-lookup) 有 stages: 逐段列出 request / response
    if (d.stages && d.stages.length) {
      renderDNSStages(d);
    } else {
      els.body.appendChild(decisionSection(_t('explain.decision'), dnsDecisionNodes(d, true)));
      els.body.appendChild(ruleSection(d.rule));
      const steps = stepsSection(d.steps, 'upstream');
      if (steps) els.body.appendChild(steps);
    }

    // 改道: 观测到的服务器说明查询被 response 规则改到了另一个 upstream
    if (d.reroute) {
      const sec = section(_t('explain.dns.rerouteTitle'));
      const row = exEl('div', 'ex-verdict-row');
      row.appendChild(exEl('strong', null, d.reroute.from || '?'));
      row.appendChild(exEl('span', 'ex-arrow', '→'));
      row.appendChild(exEl('strong', null, d.reroute.to || '?'));
      if (d.reroute.assumed) row.appendChild(exEl('span', 'ex-chip', _t('explain.dns.assumed')));
      sec.appendChild(row);
      if (d.reroute.rule) {
        sec.appendChild(exEl('div', 'ex-rule', d.reroute.rule.text || ''));
      }
      if (d.reroute.note) sec.appendChild(exEl('div', 'ex-note', noteText(d.reroute.note)));
      els.body.appendChild(sec);
    }

    // 传输段: upstream 是怎么被拨出去的 (via 绑定, 或者流量路由)
    if (d.transport && d.transport.members && d.transport.members.length) {
      const sec = section(_t('explain.dns.transport', { upstream: d.transport.upstream || '' }));
      d.transport.members.forEach((m) => {
        const kv = exEl('div', 'ex-kv');
        const label = m.member ? m.server + ' (' + m.member + ')' : m.server;
        const name = exEl('span', 'v', label);
        if (m.observed) name.appendChild(exEl('span', 'ex-chip', _t('explain.dns.observed')));
        kv.appendChild(name);
        const value = exEl('span', 'k');
        value.textContent = m.outbound
          ? m.outbound + (m.effective_outbound ? ' → ' + m.effective_outbound : '')
          : m.verdict;
        kv.appendChild(value);
        sec.appendChild(kv);
        if (m.rule) sec.appendChild(exEl('div', 'ex-cond', '→ ' + (m.rule.text || '') + (m.rule.fallback ? '' : '  #' + m.rule.index)));
        if (m.note) sec.appendChild(exEl('div', 'ex-note', noteText(m.note)));
      });
      els.body.appendChild(sec);
    }

    const inputs = inputsSection(res.context);
    if (inputs) els.body.appendChild(inputs);
    const notes = notesSection(res.notes);
    if (notes) els.body.appendChild(notes);
  }

  function dnsDecisionNodes(d, withFrom) {
    const nodes = [exEl('span', 'ex-badge ' + (d.verdict || 'upstream'), dnsVerdictText(d.verdict))];
    if (withFrom && d.from_upstream) {
      nodes.push(exEl('span', null, _t('explain.dns.from') + ' '));
      nodes.push(exEl('strong', null, d.from_upstream));
    }
    if (d.verdict === 'reroute' && d.upstream) {
      nodes.push(exEl('span', 'ex-arrow', '→'));
      nodes.push(exEl('span', null, _t('explain.dns.reroute') + ' '));
      nodes.push(exEl('strong', null, d.upstream));
    } else if (d.upstream && d.upstream !== d.verdict) {
      nodes.push(exEl('span', null, _t('explain.dns.upstream') + ' '));
      nodes.push(exEl('strong', null, d.upstream));
    }
    return nodes;
  }

  // 每段一个标题 + 决策行 + 命中规则 + 步骤
  function renderDNSStages(d) {
    const els = ensure();
    d.stages.forEach((stage, i) => {
      const title = stage.stage === 'response'
        ? _t('explain.dns.stageResponse')
        : _t('explain.dns.stageRequest');
      const sec = section(i === 0 ? _t('explain.decision') + ' · ' + title : title);
      const row = exEl('div', 'ex-verdict-row');
      dnsDecisionNodes(stage, false).forEach((n) => row.appendChild(n));
      if (stage.from_upstream) {
        row.appendChild(exEl('span', null, _t('explain.dns.from') + ' '));
        row.appendChild(exEl('strong', null, stage.from_upstream));
      }
      sec.appendChild(row);
      if (stage.rule) {
        const box = exEl('div', 'ex-rule');
        if (stage.rule.fallback) {
          box.appendChild(exEl('div', null, _t('explain.fallback')));
          box.appendChild(exEl('div', null, stage.rule.text || ''));
        } else {
          box.appendChild(exEl('div', null, stage.rule.text || ''));
          box.appendChild(exEl('span', 'ex-rule-idx', '#' + stage.rule.index));
        }
        sec.appendChild(box);
      }
      els.body.appendChild(sec);
      const steps = stepsSection(stage.steps, 'upstream');
      if (steps) els.body.appendChild(steps);
    });
  }

  // ---- 复制 JSON ----
  function copyJSON(btn) {
    if (!data) return;
    const text = JSON.stringify(data, null, 2);
    const done = () => {
      btn.textContent = _t('explain.copied');
      setTimeout(() => { btn.textContent = _t('explain.copy'); }, 1200);
    };
    const fallback = () => {
      const ta = document.createElement('textarea');
      ta.value = text;
      ta.style.position = 'fixed';
      ta.style.opacity = '0';
      document.body.appendChild(ta);
      ta.select();
      let ok = false;
      try { ok = document.execCommand('copy'); } catch (_) {}
      document.body.removeChild(ta);
      btn.textContent = ok ? _t('explain.copied') : _t('explain.copyFailed');
      setTimeout(() => { btn.textContent = _t('explain.copy'); }, 1200);
    };
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(done, fallback);
    } else {
      fallback();
    }
  }

  // Esc 关闭; 弹窗是快照, 不随页面刷新变化
  document.addEventListener('keydown', (e) => { if (e.key === 'Escape') close(); });

  // 标记样式要在首屏就存在: 问号是单元格的静态装饰, 不能等到第一次点击
  // (弹窗骨架按需创建) 才注入, 否则刷新后表格里的问号会不见。
  injectStyle();
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', injectStyle);
  }

  global.EXPLAIN = { open: open, fail: fail, close: close };
})(typeof window !== 'undefined' ? window : globalThis);
