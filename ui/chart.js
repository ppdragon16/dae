// SPDX-License-Identifier: AGPL-3.0-only

// 图表与 metrics history 的共用工具。
//
// 只做三件事: 解析 /api/metrics/history 的列式文本、把序列画成带坐标轴的 SVG
// 折线或环形图、维护页面级的时间范围控件 (10m / 1h / 6h)。页面自己决定取哪些
// 指标、怎么组合。
//
// 注意: index.html 目前仍带着自己的一份等价实现 (先于本文件写成并已有测试),
// 后续可以整体迁移到这里; 新页面一律只用本文件, 避免出现第三份拷贝。
(function (global) {
  'use strict';

  const SVG_NS = 'http://www.w3.org/2000/svg';
  const DEFAULT_LINE_HEIGHT = 120;

  function svgEl(name, attrs) {
    const el = document.createElementNS(SVG_NS, name);
    for (const k in attrs) el.setAttribute(k, attrs[k]);
    return el;
  }

  function hhmm(unixSec) {
    const d = new Date(unixSec * 1000);
    return String(d.getHours()).padStart(2, '0') + ':' + String(d.getMinutes()).padStart(2, '0');
  }

  // ---------- 格式化 ----------

  // 默认十进制 (TB/GB/MB, 与面板截图一致); binary:true 用 KiB/MiB/GiB,
  // 与 dae 日志和 dae_traffic 页原有的写法一致。
  // 字节一律按 1024 进制: 内存、流量、缓冲池、配置大小共用这一套单位
  // (B / KiB / MiB / GiB ...), 不再混用十进制记法的 "MB"。
  const BYTE_UNITS = ['B', 'KiB', 'MiB', 'GiB', 'TiB', 'PiB'];

  function fmtBytes(n) {
    if (n === undefined || n === null || !Number.isFinite(n)) return '—';
    let v = Math.abs(n);
    let i = 0;
    while (v >= 1024 && i < BYTE_UNITS.length - 1) { v /= 1024; i++; }
    const digits = i === 0 ? 0 : (v < 10 ? 2 : (v < 100 ? 1 : 0));
    return (n < 0 ? '-' : '') + v.toFixed(digits) + ' ' + BYTE_UNITS[i];
  }

  function fmtRate(n) { return fmtBytes(n) + '/s'; }
  function fmtPct(p) { return (p >= 10 ? p.toFixed(0) : p.toFixed(1)) + '%'; }
  function fmtCount(v) { return String(Math.round(v)); }

  // ---------- metrics history ----------

  // 文本 -> [{schema:[标识], rows:[[ts, ...值]]}]
  function blocks(text) {
    const out = [];
    let block = null;
    let need = 0;
    for (const line of text.split('\n')) {
      if (!line) continue;
      if (line.startsWith('#schema ')) {
        need = parseInt(line.slice(8), 10) || 0;
        block = { schema: [], rows: [] };
        out.push(block);
        continue;
      }
      if (line === '#samples') continue;
      if (!block) continue;
      if (block.schema.length < need) { block.schema.push(line); continue; }
      const f = line.split(' ');
      const ts = parseInt(f[0], 10);
      if (!Number.isFinite(ts)) continue;
      const row = [ts];
      for (let i = 1; i < f.length; i++) row.push(parseInt(f[i], 10));
      block.rows.push(row);
    }
    return out;
  }

  function nameOf(id) {
    const i = id.indexOf('{');
    return i < 0 ? id : id.slice(0, i);
  }

  function labelOf(id, key) {
    const needle = key + '="';
    const brace = id.indexOf('{');
    let pos = brace >= 0 ? brace + 1 : 0;
    while (pos < id.length) {
      const idx = id.indexOf(needle, pos);
      if (idx < 0) return '';
      if (idx === 0 || id.charCodeAt(idx - 1) === 123 /* '{' */ || id.charCodeAt(idx - 1) === 44 /* ',' */) {
        const valStart = idx + needle.length;
        const end = id.indexOf('"', valStart);
        return end < 0 ? '' : id.slice(valStart, end);
      }
      pos = idx + 1;
    }
    return '';
  }

  // 分组键: outbound|subtag (没有 subtag 时只用 outbound)
  function groupKey(id) {
    return groupKeyBy('subtag')(id);
  }

  // "outbound|<labelKey>" 形式的分组键; labelKey 省略时等同 groupKey (subtag)。
  // 饼图可以在 outbound|subtag 和 outbound|network 之间切换, 共用这一份。
  function groupKeyBy(labelKey) {
    return (id) => {
      const ob = labelOf(id, 'outbound');
      const v = labelOf(id, labelKey);
      if (!ob) return v || id;
      return v ? ob + '|' + v : ob;
    };
  }

  function matches(id, match) {
    if (!match) return true;
    for (const k in match) if (labelOf(id, k) !== match[k]) return false;
    return true;
  }

  // 按 series ID 收集满足 name (及可选 match) 的时间点数组: Map<id, [{t,v}]>。
  // 先在每个 block 的 schema 上筛出匹配列索引, 再遍历行, 避免对每行重复解析 schema。
  function collectPerId(bl, name, match) {
    const perId = new Map();
    for (const b of bl) {
      const cols = [];
      for (let i = 0; i < b.schema.length; i++) {
        const id = b.schema[i];
        if (nameOf(id) === name && matches(id, match)) cols.push({ col: i + 1, id });
      }
      if (!cols.length) continue;
      for (const row of b.rows) {
        const ts = row[0];
        for (let k = 0; k < cols.length; k++) {
          const v = row[cols[k].col];
          if (!Number.isFinite(v)) continue;
          const id = cols[k].id;
          let arr = perId.get(id);
          if (!arr) perId.set(id, arr = []);
          arr.push({ t: ts, v });
        }
      }
    }
    return perId;
  }

  // 一个指标的序列 [{t,v}]。opts.sum 把该指标的全部标签组合相加;
  // opts.match 只取指定标签值的 series (如 {dialer: 'xxx'})。
  function series(bl, name, opts) {
    const sum = !!(opts && opts.sum);
    const match = opts && opts.match;
    const byTs = new Map();
    for (const b of bl) {
      const cols = [];
      for (let i = 0; i < b.schema.length; i++) {
        const id = b.schema[i];
        if (nameOf(id) === name && matches(id, match)) cols.push(i + 1);
      }
      if (!cols.length) continue;
      for (const row of b.rows) {
        let acc = 0;
        let hit = false;
        for (let k = 0; k < cols.length; k++) {
          const v = row[cols[k]];
          if (!Number.isFinite(v)) continue;
          hit = true;
          if (sum) acc += v; else byTs.set(row[0], v);
        }
        if (sum && hit) byTs.set(row[0], acc);
      }
    }
    return [...byTs.entries()].map(([t, v]) => ({ t, v })).sort((a, b) => a.t - b.t);
  }

  // 累计值 -> 速率 (相邻点差分 / 实际间隔)
  function rate(points) {
    const out = [];
    for (let i = 1; i < points.length; i++) {
      const a = points[i - 1], b = points[i];
      const dt = b.t - a.t;
      if (dt <= 0) continue;
      out.push({ t: b.t, v: Math.max(0, (b.v - a.v) / dt) });
    }
    return out;
  }

  // 窗口内增量: 只累加正向增量, 所以 dae 重启导致计数器归零也不会出负数
  function delta(points) {
    let d = 0;
    for (let i = 1; i < points.length; i++) {
      const step = points[i].v - points[i - 1].v;
      if (step > 0) d += step;
    }
    return d;
  }

  // 按某个标签值 (或自定义 key 函数) 聚合的序列: Map<key, [{t,v}]>。
  // 同一 key 下的多个 series (不同 subtag/dialer/network) 在每个时间点相加。
  // labelKey 传函数时可组合多个标签, 如 id => groupKey(id) 得到 outbound|subtag。
  function groupedSeries(bl, name, labelKey) {
    const keyOf = typeof labelKey === 'function'
      ? labelKey
      : (id) => labelOf(id, labelKey) || id;
    const perKeyTs = new Map();
    for (const b of bl) {
      const cols = [];
      for (let i = 0; i < b.schema.length; i++) {
        const id = b.schema[i];
        if (nameOf(id) === name) cols.push({ col: i + 1, key: keyOf(id) });
      }
      if (!cols.length) continue;
      for (const row of b.rows) {
        const ts = row[0];
        for (let k = 0; k < cols.length; k++) {
          const v = row[cols[k].col];
          if (!Number.isFinite(v)) continue;
          const key = cols[k].key;
          let m = perKeyTs.get(key);
          if (!m) perKeyTs.set(key, m = new Map());
          m.set(ts, (m.get(ts) || 0) + v);
        }
      }
    }
    const out = new Map();
    for (const [k, m] of perKeyTs) {
      out.set(k, [...m.entries()].map(([t, v]) => ({ t, v })).sort((a, b) => a.t - b.t));
    }
    return out;
  }

  // 先按 series 计算速率，再按标签汇总。不能先把累计值按 outbound 求和再 rate：
  // retired dialer 的 series 被删除时，累计和会下降，rate 把负值钳成 0，会丢掉
  // 那个采样点的真实流量。每个 series 的 rate 独立保留后求和即可避免这一跳变。
  function groupedRates(bl, name, labelKey) {
    const keyOf = typeof labelKey === 'function'
      ? labelKey
      : (id) => labelOf(id, labelKey) || id;
    const perId = collectPerId(bl, name);
    const out = new Map();
    for (const [id, arr] of perId) {
      arr.sort((a, b) => a.t - b.t);
      const key = keyOf(id);
      let m = out.get(key);
      if (!m) out.set(key, m = new Map());
      for (const p of rate(arr)) m.set(p.t, (m.get(p.t) || 0) + p.v);
    }
    const outSeries = new Map();
    for (const [k, m] of out) {
      outSeries.set(k, [...m.entries()].map(([t, v]) => ({ t, v })).sort((a, b) => a.t - b.t));
    }
    return outSeries;
  }

  // 某条 series 在后面的采样里消失 = 该指标不再输出它 (连接数或流量归零、出口被
  // 移除)。给它补 0 点, 否则线停在消失那一刻, 而图例/右上角的"当前值"还挂着最后
  // 一次看到的值 (连接数归零后仍显示 43)。
  // times 是该指标的完整时间轴 (通常是同一指标 sum 序列的 ts)。
  function fillTail(points, times) {
    if (!points.length || !times.length) return points;
    const lastT = points[points.length - 1].t;
    const out = points.slice();
    for (const t of times) if (t > lastT) out.push({ t, v: 0 });
    return out;
  }

  // 每个 series 的窗口增量, 按分组键 (outbound|subtag) 汇总
  function groupDeltas(bl, name, keyFn) {
    const perId = collectPerId(bl, name);
    const out = new Map();
    for (const [id, arr] of perId) {
      arr.sort((a, b) => a.t - b.t);
      const d = delta(arr);
      if (!d) continue;
      const key = keyFn ? keyFn(id) : groupKey(id);
      out.set(key, (out.get(key) || 0) + d);
    }
    return out;
  }

  // 每个指定标签值的窗口增量, 如 perLabelDeltas(bl, 'dae_traffic_bytes', 'dialer')。
  // match 可选, 只统计标签值匹配的 series (如 {result:'error'})。
  function perLabelDeltas(bl, name, labelKey, match) {
    const perId = collectPerId(bl, name, match);
    const out = new Map();
    for (const [id, arr] of perId) {
      arr.sort((a, b) => a.t - b.t);
      const d = delta(arr);
      if (!d) continue;
      const label = labelOf(id, labelKey) || id;
      const prev = out.get(label);
      out.set(label, {
        bytes: (prev ? prev.bytes : 0) + d,
        group: prev ? prev.group : groupKey(id),
      });
    }
    return out;
  }

  // ---------- 绘图 ----------

  // ---- 折线图的悬停读数 ----
  //
  // 鼠标移到图上: 画一条竖线吸到最近的时间点, 并在提示框里列出该时刻每条线的
  // 值 (触屏上点一下也能出)。所有节点都是第一次悬停时才创建, 所以不画图的时候
  // 不会多出 <line>/<circle>, 也不会影响现有的 path 计数。

  var TIP_STYLE_ID = 'chart-tip-style';

  function injectTipStyle(doc) {
    if (!doc || !doc.head || doc.getElementById(TIP_STYLE_ID)) return;
    var css = ''
      + '.chart-tip {'
      + '  position: fixed; z-index: 400; pointer-events: none; display: none;'
      + '  padding: 6px 8px; border-radius: 8px;'
      + '  background: var(--elevated-bg); border: 1px solid var(--divider-color);'
      + '  box-shadow: 0 6px 20px rgba(0, 0, 0, .18);'
      + '  font-size: 11.5px; color: var(--text-color); white-space: nowrap;'
      + '}'
      + '.chart-tip .t { color: var(--grey); margin-bottom: 3px; font-variant-numeric: tabular-nums; }'
      + '.chart-tip .r { display: flex; align-items: center; gap: 5px; line-height: 1.5; }'
      + '.chart-tip .sw { width: 8px; height: 8px; border-radius: 50%; flex: none; }'
      + '.chart-tip .nm { color: var(--grey); max-width: 140px; overflow: hidden; text-overflow: ellipsis; }'
      + '.chart-tip .vv { margin-left: auto; font-weight: 600; font-variant-numeric: tabular-nums; }'
      // 手机上: 长按不要触发放大镜/选择 (touch-callout + user-select), 也不要
      // 高亮闪一下; touch-action: pan-y 让竖向滑动仍然滚页面, 横向滑动由我们做
      // 游标拖动 (touch-action: none 会把页面滚动也吃掉)。
      + 'svg[data-chart] {'
      + '  -webkit-touch-callout: none; -webkit-user-select: none; user-select: none;'
      + '  -webkit-tap-highlight-color: transparent; touch-action: pan-y;'
      + '}';
    var style = doc.createElement('style');
    style.id = TIP_STYLE_ID;
    style.textContent = css;
    doc.head.appendChild(style);
  }

  // 首次悬停时才建竖线与高亮点
  function ensureHoverNodes(svg, colors, geom) {
    if (svg._chGuide) return;
    var guide = svgEl('line', {
      x1: 0, x2: 0, y1: geom.padT, y2: geom.padT + geom.plotH,
      stroke: 'var(--grey)', 'stroke-width': 1, 'stroke-dasharray': '3 3',
      'vector-effect': 'non-scaling-stroke',
    });
    guide.style.display = 'none';
    svg.appendChild(guide);
    var dots = colors.map(function (color) {
      var dot = svgEl('circle', { cx: 0, cy: 0, r: 2.6, fill: color });
      dot.style.display = 'none';
      svg.appendChild(dot);
      return dot;
    });
    svg._chGuide = guide;
    svg._chDots = dots;
  }

  // 提示框内容: 时间 + 每条线的值
  function fillTip(tip, t, seriesList, tmaps, geom, o) {
    var doc = global.document;
    tip.innerHTML = '';
    var head = doc.createElement('div');
    head.className = 't';
    head.textContent = hhmm(t);
    tip.appendChild(head);
    for (var i = 0; i < seriesList.length; i++) {
      var s = seriesList[i];
      if (!s.points.length) continue;
      var p = tmaps[i].get(t);
      if (!p) continue;
      var row = doc.createElement('div');
      row.className = 'r';
      var sw = doc.createElement('span');
      sw.className = 'sw';
      sw.style.background = s.color;
      var nm = doc.createElement('span');
      nm.className = 'nm';
      nm.textContent = s.label || s.name || '';
      var vv = doc.createElement('span');
      vv.className = 'vv';
      vv.textContent = (s.fmt || o.fmtY || fmtCount)(p.v);
      row.appendChild(sw);
      if (nm.textContent) row.appendChild(nm);
      row.appendChild(vv);
      tip.appendChild(row);
    }
    return tip;
  }

  // 把提示框挪到鼠标旁边, 贴边时翻到另一侧
  // touch=true: 手指就在触点下方, 气泡放到上方并水平居中; 鼠标悬停放右下 (保持原样)。
  function placeTip(tip, ev, touch) {
    var pad = 14;
    tip.style.display = 'block';
    tip.style.left = '0px';
    tip.style.top = '0px';
    var box = tip.getBoundingClientRect ? tip.getBoundingClientRect() : { width: 0, height: 0 };
    var vw = global.innerWidth || 0;
    var vh = global.innerHeight || 0;
    var x, y;
    if (touch) {
      x = ev.clientX - box.width / 2;
      y = ev.clientY - box.height - 28;   // 28px 让开指尖
      if (y < 8) y = ev.clientY + 28;     // 贴近顶部时退回手指下方
    } else {
      x = ev.clientX + pad;
      y = ev.clientY + pad;
      if (vh && y + box.height > vh - 8) y = ev.clientY - box.height - pad;
      if (vw && x + box.width > vw - 8) x = ev.clientX - box.width - pad;
    }
    if (vw) x = Math.min(x, vw - box.width - 4);
    if (vh) y = Math.min(y, vh - box.height - 4);
    tip.style.left = Math.max(4, x) + 'px';
    tip.style.top = Math.max(4, y) + 'px';
  }

  // 绑定悬停: 一个 svg 只绑一次, 重绘时更新几何信息
  function bindHover(svg, seriesList, tmaps, geom, o) {
    var doc = global.document;
    if (!doc || !svg.addEventListener) return;
    injectTipStyle(doc);
    if (!svg._chTip) {
      svg._chTip = doc.createElement('div');
      svg._chTip.className = 'chart-tip';
      svg._chTip.style.display = 'none';
      if (doc.body && doc.body.appendChild) doc.body.appendChild(svg._chTip);
    }
    svg._chSeries = seriesList;
    svg._chMaps = tmaps;
    svg._chGeom = geom;
    svg._chFmt = o;
    if (svg._chBound) return;
    svg._chBound = true;

    var nearest = function (x) {
      var g = svg._chGeom;
      var span = g.t1 - g.t0;
      var target = g.t0 + (x - g.padL) / Math.max(1, g.plotW) * span;
      var lo = 0, hi = g.times.length - 1;
      if (hi < 0) return null;
      while (lo < hi) {
        var mid = (lo + hi) >> 1;
        if (g.times[mid] < target) lo = mid + 1; else hi = mid;
      }
      var i = lo > 0 && Math.abs(g.times[lo - 1] - target) < Math.abs(g.times[lo] - target) ? lo - 1 : lo;
      return g.times[i];
    };
    // CSS 像素 -> viewBox 坐标。viewBox 的宽高等于绘制时的尺寸, 若元素之后被拉伸
    // (窗口缩放、布局变化) 浏览器会等比缩放并居中, 直接拿 clientX 当坐标就会偏。
    var toViewX = function (clientX, rect) {
      var vb = svg.viewBox && svg.viewBox.baseVal;
      var x = clientX - rect.left;
      if (!vb || !(vb.width > 0) || !(vb.height > 0) || !(rect.width > 0) || !(rect.height > 0)) return x;
      var scale = Math.min(rect.width / vb.width, rect.height / vb.height);
      if (!(scale > 0)) return x;
      var offX = (rect.width - vb.width * scale) / 2;   // meet 时水平居中
      return (x - offX) / scale;
    };
    var hideTimer = null;
    var show = function (ev, forceTouch) {
      // 触摸/触控笔: 拖动时也要按"手指在下面"布局, 不能因为走的是 pointermove
      // 就退回鼠标的右下放置。
      var touch = !!forceTouch || ev.pointerType === 'touch' || ev.pointerType === 'pen';
      if (hideTimer) { clearTimeout(hideTimer); hideTimer = null; }
      var g = svg._chGeom;
      if (!g) return;
      // 兜底: 若调用方直接清空了 svg.innerHTML 而未走 CHART.clear(svg), 悬停时
      // 不要用残留的 _chGeom/_chSeries 在空白画布上弹出旧浮窗。
      if (svg.children && svg.children.length === 0) { clearHover(svg); return; }
      var rect = svg.getBoundingClientRect();
      var x = toViewX(ev.clientX, rect);
      if (x < g.padL || x > g.padL + g.plotW) { hide(); return; }
      var t = nearest(x);
      if (t === null) return;
      ensureHoverNodes(svg, svg._chSeries.map(function (s) { return s.color; }), g);
      var gx = g.x(t);
      svg._chGuide.setAttribute('x1', gx.toFixed(1));
      svg._chGuide.setAttribute('x2', gx.toFixed(1));
      svg._chGuide.style.display = '';
      for (var i = 0; i < svg._chSeries.length; i++) {
        var dot = svg._chDots[i];
        var p = svg._chMaps[i].get(t);
        if (!p) { dot.style.display = 'none'; continue; }
        dot.setAttribute('cx', gx.toFixed(1));
        dot.setAttribute('cy', g.y(p.v).toFixed(1));
        dot.style.display = '';
      }
      fillTip(svg._chTip, t, svg._chSeries, svg._chMaps, g, svg._chFmt);
      placeTip(svg._chTip, ev, touch);
    };
    var hide = function () {
      if (hideTimer) { clearTimeout(hideTimer); hideTimer = null; }
      if (svg._chTip) svg._chTip.style.display = 'none';
      if (svg._chGuide) svg._chGuide.style.display = 'none';
      if (svg._chDots) for (var i = 0; i < svg._chDots.length; i++) svg._chDots[i].style.display = 'none';
    };
    svg._chHide = hide;
    svg.addEventListener('pointermove', function (ev) { show(ev, false); });
    // 触屏: 按下就是 hover, 拖动就是 mousemove (竖向滑动仍能滚页面, 见注入的
    // touch-action: pan-y)
    svg.addEventListener('pointerdown', function (ev) { show(ev, true); });
    svg.addEventListener('pointerup', function (ev) {
      // 抬手后先留着读数 (否则拖到目标点松手就看不见了), 1.5 秒后自动收起
      if (ev.pointerType === 'touch' || ev.pointerType === 'pen') {
        if (hideTimer) clearTimeout(hideTimer);
        hideTimer = setTimeout(hide, 1500);
      }
    });
    svg.addEventListener('pointerleave', hide);
    svg.addEventListener('pointercancel', hide);
    // 长按在部分浏览器会弹右键菜单/放大镜, 趋势图上不需要
    svg.addEventListener('contextmenu', function (ev) {
      if (ev && ev.preventDefault) ev.preventDefault();
    });
  }

  // 带纵横坐标的折线图. seriesList: [{points:[{t,v}], color}]
  // opts: {fmtY, zeroBased, logY, nonNegative, allowNegative, height}
  // 采样步长: 相同时间点去重后相邻间隔的中位数 (缺采样时也不会被拉偏)
  function medianStep(points) {
    const times = [...new Set(points.map(p => p.t))].sort((a, b) => a - b);
    if (times.length < 3) return 0;
    const dts = [];
    for (let i = 1; i < times.length; i++) dts.push(times[i] - times[i - 1]);
    dts.sort((a, b) => a - b);
    return dts[Math.floor(dts.length / 2)] || 0;
  }

  // 把点列按"间隔 > limit"切成多段; limit <= 0 时不断开
  function splitByGap(points, limit) {
    if (!(limit > 0)) return [points];
    const segs = [];
    let cur = [];
    for (const p of points) {
      if (cur.length && p.t - cur[cur.length - 1].t > limit) {
        segs.push(cur);
        cur = [];
      }
      cur.push(p);
    }
    if (cur.length) segs.push(cur);
    return segs;
  }

  function clearHover(svg) {
    if (!svg) return;
    svg._chGeom = null;
    svg._chSeries = null;
    svg._chMaps = null;
    svg._chFmt = null;
    svg._chGuide = null;
    svg._chDots = null;
    if (svg._chHide) svg._chHide();
    else if (svg._chTip) svg._chTip.style.display = 'none';
  }

  function clear(svg) {
    if (!svg) return;
    svg.innerHTML = '';
    clearHover(svg);
  }

  function line(svg, seriesList, opts) {
    const o = opts || {};
    // 高度以元素真实渲染出来的为准: viewBox 高和 CSS 高不一致时, 浏览器会按
    // preserveAspectRatio 等比缩放并把内容居中, 图会变窄, hover 算出来的位置也偏。
    const cssH = svg.clientHeight || 0;
    const h = cssH > 0 ? cssH : (o.height || DEFAULT_LINE_HEIGHT);
    const fmtY = o.fmtY || fmtCount;
    const zeroBased = !!o.zeroBased;
    const width = Math.max(200, Math.round(
      svg.clientWidth || (svg.parentElement && svg.parentElement.clientWidth) || 320));
    svg.setAttribute('data-chart', '1');
    svg.setAttribute('viewBox', '0 0 ' + width + ' ' + h);
    svg.innerHTML = '';
    // 重绘会扔掉上一次的竖线/高亮点, 句柄要一起失效, 否则悬停时不会再建
    svg._chGuide = null;
    svg._chDots = null;

    const pts = [];
    for (const s of seriesList) for (const p of s.points) if (p.v != null) pts.push(p);
    if (pts.length < 2) {
      clearHover(svg);
      return false;
    }

    let t0 = Infinity, t1 = -Infinity, vMin = Infinity, vMax = -Infinity;
    for (const p of pts) {
      if (p.t < t0) t0 = p.t;
      if (p.t > t1) t1 = p.t;
      if (p.v < vMin) vMin = p.v;
      if (p.v > vMax) vMax = p.v;
    }
    // 默认数据全部非负时视为非负折线图 (仪表盘所有监控指标都不可能 < 0);
    // 仅当显式传入 allowNegative:true 或数据本身含负数时才允许纵轴出现负标尺。
    const nonNegative = o.allowNegative ? false : (o.nonNegative !== undefined ? !!o.nonNegative : vMin >= 0);
    const rawMin = vMin;
    const rawMax = vMax;

    const padL = 2, padR = 46, padT = 6, padB = 14;
    const plotW = width - padL - padR;
    const plotH = h - padT - padB;

    // 对数纵轴 (opts.logY): 数据跨几个数量级时, 线性刻度会让一个尖峰把其余曲线
    // 压成一条贴底的线。领域上下取整到 10 的幂, 刻度按十进制档画。
    // 当存在 0 值或 zeroBased 时, 在最低正数档下方留一档线性过渡到 0 (symlog),
    // 让纵坐标底部在精确位置标出 "0", 零值点不再与最低正档混在一起;
    // 全非正时自动退回线性。
    let eLo = 0, eHi = 0, eStep = 1;
    let expLo = 1, logLo = 0, logHi = 0, logStep = Math.LN10, logSpan = Math.LN10;
    let useLog = false;
    let logZero = false;
    if (o.logY) {
      let pMin = Infinity, pMax = 0;
      for (const p of pts) {
        if (!(p.v > 0)) continue;
        if (p.v < pMin) pMin = p.v;
        if (p.v > pMax) pMax = p.v;
      }
      if (pMax > 0 && Number.isFinite(pMin)) {
        eLo = Math.floor(Math.log10(pMin));
        eHi = Math.ceil(Math.log10(pMax));
        if (eHi <= eLo) eHi = eLo + 1;
        // 避免极小正值 (如 0.01 B/s) 生成被格式化成重复 "0" 的无效底档
        const zeroText = fmtY(0);
        while (eLo < 0 && fmtY(Math.pow(10, eLo)) === zeroText) eLo++;
        if (eHi <= eLo) eHi = eLo + 1;
        expLo = Math.pow(10, eLo);
        logZero = nonNegative && (zeroBased || rawMin <= 0 || pMin < expLo);
        const rawDecades = eHi - eLo;
        const maxSteps = Math.max(2, Math.floor(plotH / 16));
        if (rawDecades + (logZero ? 1 : 0) > maxSteps) {
          eStep = Math.ceil(rawDecades / Math.max(1, maxSteps - (logZero ? 1 : 0)));
          eHi = eLo + Math.ceil(rawDecades / eStep) * eStep;
        }
        logLo = Math.log(expLo);
        logHi = Math.log(Math.pow(10, eHi));
        logStep = eStep * Math.LN10;
        logSpan = (logHi - logLo) + (logZero ? logStep : 0);
        useLog = true;
      }
    }
    if (!useLog) {
      if (nonNegative && rawMin === 0 && rawMax === 0) {
        // 全 0 序列: 标尺取 0 / 1 / 2, 避免出现负底档或三个重复的 "0"
        vMin = 0;
        vMax = 2;
      } else {
        if (vMax === vMin) vMax = vMin + Math.abs(vMin || 1) * 0.1;
        const span = vMax - vMin;
        if (zeroBased) vMin = nonNegative ? 0 : Math.min(0, vMin);
        vMax += span * 0.12;
        if (!zeroBased) {
          vMin -= span * 0.12;
          if (nonNegative && vMin < 0) vMin = 0;
        }
      }
    }

    // 采样缺口: dialer 掉线时 exporter 会删掉那条 series (见 latency_selector 的
    // Delete4), 历史里就少了若干采样点。把缺口两侧的点连起来画成一条直线会让人
    // 以为"这段时间时延平稳", 所以要在缺口处断开。步长取所有点间隔的中位数,
    // 超过 gapFactor 倍即视为缺口。
    const gapLimit = medianStep(pts) * (o.gapFactor || 3);

    const x = t => padL + ((t - t0) / Math.max(1, t1 - t0)) * plotW;
    const y = useLog
      ? (logZero
        ? v => {
          if (v <= 0) return padT + plotH;
          const u = v < expLo
            ? (v / expLo) * logStep
            : logStep + (Math.log(v) - logLo);
          return padT + plotH - (u / logSpan) * plotH;
        }
        : v => padT + plotH - ((Math.log(Math.max(v, expLo)) - logLo) / (logHi - logLo)) * plotH)
      : v => padT + plotH - ((v - vMin) / Math.max(1e-9, vMax - vMin)) * plotH;

    // 水平网格 + 右侧刻度: 线性三条等分; 对数取 10 的幂 (含 0 基线时底部标 0,
    // 无 0 且只有一档时补 2x/5x)
    let ticks;
    if (useLog) {
      ticks = [];
      if (logZero) ticks.push(0);
      for (let e = eLo; e <= eHi; e += eStep) {
        ticks.push(Math.pow(10, e));
      }
      if (logZero && eHi - eLo === 1 && eStep === 1) {
        // 单正数量级含 0 基线: [0, 10^e, 5*10^e, 10^(e+1)], 4 条网格线清晰不拥挤
        ticks.splice(2, 0, Math.pow(10, eLo) * 5);
      } else if (!logZero && ticks.length < 3) {
        const more = [];
        for (let i = 0; i < ticks.length - 1; i++) more.push(ticks[i], ticks[i] * 2, ticks[i] * 5);
        more.push(ticks[ticks.length - 1]);
        ticks = more;
      }
    } else {
      ticks = [vMin, (vMin + vMax) / 2, vMax];
    }
    for (const v of ticks) {
      const gy = y(v);
      svg.appendChild(svgEl('line', {
        x1: padL, x2: padL + plotW, y1: gy, y2: gy,
        stroke: 'var(--divider-color)', 'stroke-width': 1, 'vector-effect': 'non-scaling-stroke',
      }));
      const label = svgEl('text', { x: width - 2, y: gy + 3, 'text-anchor': 'end', 'font-size': 9 });
      label.style.fill = 'var(--grey)';
      label.textContent = fmtY(v === 0 ? 0 : v);
      svg.appendChild(label);
    }

    // 底部时间轴: 起 / 中 / 止
    [t0, Math.round((t0 + t1) / 2), t1].forEach((t, i) => {
      const label = svgEl('text', {
        x: x(t), y: h - 3,
        'text-anchor': i === 0 ? 'start' : (i === 2 ? 'end' : 'middle'),
        'font-size': 9,
      });
      label.style.fill = 'var(--muted)';
      label.textContent = hhmm(t);
      svg.appendChild(label);
    });

    for (const s of seriesList) {
      const usable = s.points.filter(p => p.v != null);
      if (usable.length < 2) continue;
      // 按缺口切成若干段, 每段独立成子路径 (M 开始), 缺口处不连线
      const segs = splitByGap(usable, gapLimit);
      const segPath = seg => seg.map((p, i) => (i ? 'L' : 'M') + x(p.t).toFixed(1) + ' ' + y(p.v).toFixed(1)).join(' ');
      const d = segs.map(segPath).join(' ');
      if (!s.dash) {
        // 面积也要按段闭合, 否则缺口两侧会连成一片
        const area = segs
          .filter(seg => seg.length >= 2)
          .map(seg => segPath(seg) +
            ' L' + x(seg[seg.length - 1].t).toFixed(1) + ' ' + (padT + plotH) +
            ' L' + x(seg[0].t).toFixed(1) + ' ' + (padT + plotH) + ' Z')
          .join(' ');
        if (area) {
          svg.appendChild(svgEl('path', { d: area, fill: s.color, 'fill-opacity': 0.12 }));
        }
      }
      svg.appendChild(svgEl('path', {
        d, fill: 'none', stroke: s.color, 'stroke-width': 1.5, 'vector-effect': 'non-scaling-stroke',
      }));
      const last = usable[usable.length - 1];
      svg.appendChild(svgEl('circle', { cx: x(last.t), cy: y(last.v), r: 2, fill: s.color }));
    }

    // 悬停读数: 记录几何 + 每个时间点的值, 鼠标移动时查最近的点
    if (o.tip !== false) {
      const times = [...new Set(pts.map(p => p.t))].sort((a, b) => a - b);
      const tmaps = seriesList.map(s => new Map(s.points.map(p => [p.t, p])));
      bindHover(svg, seriesList, tmaps, {
        padL, padT, plotW, plotH, t0, t1, times, x, y,
      }, o);
    } else {
      clearHover(svg);
    }
    return true;
  }

  // 环形图: slices [{name, bytes, color}], 中心写 total
  function donut(svg, slices, total, opts) {
    const o = opts || {};
    svg.innerHTML = '';
    const c = 70, r = 54, w = o.strokeWidth || 18, circ = 2 * Math.PI * r;
    svg.appendChild(svgEl('circle', {
      cx: c, cy: c, r, fill: 'none', stroke: 'var(--divider-color)', 'stroke-width': w,
    }));
    let offset = 0;
    for (const s of slices) {
      const len = s.bytes / total * circ;
      svg.appendChild(svgEl('circle', {
        cx: c, cy: c, r, fill: 'none', stroke: s.color, 'stroke-width': w,
        'stroke-dasharray': len.toFixed(2) + ' ' + (circ - len).toFixed(2),
        'stroke-dashoffset': (-offset).toFixed(2),
        transform: 'rotate(-90 ' + c + ' ' + c + ')',
      }));
      offset += len;
    }
    const label = svgEl('text', {
      x: c, y: c, 'text-anchor': 'middle', 'dominant-baseline': 'central',
      'font-size': o.fontSize || 15, 'font-weight': 700,
    });
    label.style.fill = 'var(--text-color)';
    label.textContent = (o.fmt || fmtBytes)(total);
    svg.appendChild(label);
  }

  const pieColor = i => 'var(--chart-' + ((i % 8) + 1) + ')';

  // 饼图图例: 色块 / 名称 / 数值 / 占比 四列。样式由各页面的 .pie-legend 提供,
  // 这里只建 DOM, 免得每个页面各写一遍同样的行结构。
  // items: [{name, bytes, color}]; opts: {total, fmt, empty}
  function pieLegend(container, items, opts) {
    const o = opts || {};
    const total = o.total || items.reduce((s, it) => s + it.bytes, 0);
    const fmt = o.fmt || fmtBytes;
    container.innerHTML = '';
    if (!items.length || !total) {
      const empty = document.createElement('span');
      empty.className = 'empty';
      empty.textContent = o.empty || '';
      container.appendChild(empty);
      return;
    }
    for (const it of items) {
      const row = document.createElement('div');
      row.className = 'row';
      const swatch = document.createElement('span');
      swatch.className = 'swatch';
      swatch.style.background = it.color;
      const name = document.createElement('span');
      name.className = 'name';
      name.textContent = it.name;
      name.title = it.name;
      if (it.extra) {
        // 例如错误数: 同一行里补一段红色小字
        const extra = document.createElement('span');
        extra.className = 'x';
        extra.textContent = it.extra;
        name.appendChild(extra);
      }
      const val = document.createElement('span');
      val.className = 'val';
      val.textContent = fmt(it.bytes);
      const pct = document.createElement('span');
      pct.className = 'pct';
      pct.textContent = fmtPct(it.bytes / total * 100);
      row.appendChild(swatch);
      row.appendChild(name);
      row.appendChild(val);
      row.appendChild(pct);
      container.appendChild(row);
    }
  }

  // 可切换图例: items [{name, label?, color, value?, off}]
  // name 是切换用的 key, label 是显示文案 (缺省用 name)。
  // opts: {title, fmt, onToggle(name, nextHidden)}
  // 三个页面共用同一种"点图例显示/隐藏"交互, 样式由各页面的 .trend-legend 提供。
  // 图例: 按 name 就地更新, 不重建整块。
  //
  // 页面会定期重画 (连接页每秒刷新一次列表并顺带重画趋势), 重建会把用户正按着的
  // 节点换成新节点: mousedown 落在旧节点、mouseup 落在新节点, click 事件根本不会
  // 触发 —— 表现就是"图例有时候点不动"。
  function legend(container, items, opts) {
    const o = opts || {};
    const doc = global.document;
    const keep = container._chLegend || (container._chLegend = { rows: new Map(), opts: null });
    const rows = keep.rows;
    keep.opts = o;
    const seen = new Set();

    items.forEach((it, i) => {
      let row = rows.get(it.name);
      if (!row) {
        const span = doc.createElement('span');
        span.innerHTML = '<span class="swatch"></span><span class="name"></span><span class="val"></span>';
        row = {
          span,
          swatch: span.querySelector('.swatch'),
          name: span.querySelector('.name'),
          val: span.querySelector('.val'),
          item: it,
        };
        // 处理函数只绑一次, 具体是哪个项/回调走 row.item 与容器上的最新 opts
        span.addEventListener('click', () => {
          const cur = row.item;
          const curOpts = container._chLegend && container._chLegend.opts;
          if (cur && curOpts && curOpts.onToggle) curOpts.onToggle(cur.name, !cur.off);
        });
        rows.set(it.name, row);
        container.appendChild(span);
      }
      row.item = it;
      row.span.className = 'item' + (it.off ? ' off' : '');
      // 单项说明优先于整条图例的说明 (例如每个拒绝原因各自的含义)
      const title = it.title || o.title || '';
      if (title) row.span.title = title;
      else if (row.span.removeAttribute) row.span.removeAttribute('title');
      row.swatch.style.background = it.color;
      row.name.textContent = it.label || it.name;
      const hasValue = it.value !== undefined && it.value !== null;
      row.val.textContent = hasValue ? (o.fmt || fmtBytes)(it.value) : '';
      row.val.style.display = hasValue ? '' : 'none';
      // 顺序: 已有的行可能因为排序变化挪位置
      if (container.insertBefore && container.children && container.children[i] !== row.span) {
        container.insertBefore(row.span, container.children[i] || null);
      }
      seen.add(it.name);
    });

    for (const [name, row] of rows) {
      if (seen.has(name)) continue;
      // 注意 container.children 在浏览器里是 HTMLCollection (没有 indexOf)
      const at = Array.prototype.indexOf.call(container.children || [], row.span);
      if (at >= 0 && container.removeChild) container.removeChild(row.span);
      rows.delete(name);
    }
  }

  // ---------- 页面级时间范围 ----------

  // 一个页面一个控件: 状态存在 localStorage['dae.rangeWindow'], 默认 1h。
  // init 之后调用 onChange 由页面自己取数。
  // 延迟配色: <100ms 绿, <200ms 橙, 更高红。dialer 面板和总览的出口行共用,
  // 免得两个地方对"什么叫慢"给出不同判断。
  function latClass(ms) {
    if (!(ms > 0)) return '';
    return ms < 100 ? 'lat-good' : (ms < 200 ? 'lat-mid' : 'lat-bad');
  }

  // ---- 趋势图的纵轴刻度偏好 ----
  //
  // 按"量"分开记: 流量是尖峰型的 (一次大下载就能把其余曲线压到底), 延迟常年在
  // 几十到几百毫秒, 用户可能只想对其中一个用对数。同一类的图共用一把开关
  // (总览与流量页共用 traffic, 拨号器与 DNS 页共用 latency)。
  var LOG_PREF_KEYS = {
    traffic: 'dae.logTraffic',
    trafficLive: 'dae.logTrafficLive',
    latency: 'dae.logLatency',
  };

  function logPref(kind) {
    const key = LOG_PREF_KEYS[kind] || LOG_PREF_KEYS.traffic;
    try {
      const v = global.localStorage && global.localStorage.getItem(key);
      return v !== '0';
    } catch (_) {
      return true;
    }
  }

  function setLogPref(kind, on) {
    const key = LOG_PREF_KEYS[kind] || LOG_PREF_KEYS.traffic;
    try {
      if (global.localStorage) global.localStorage.setItem(key, on ? '1' : '0');
    } catch (_) {}
  }

  // ---- 时间范围: Grafana 风格的快捷范围下拉 ----
  //
  // 是下拉而不是分段按钮: 范围从 5 分钟到 24 小时共 8 档, 分段按钮在手机上放不下,
  // 而下拉只占一个按钮的宽度。窗口字符串会原样进 /api/metrics/history?window=,
  // 服务端接受任意 Go duration 但上限 24h, 这里的列表与那个上限对齐。

  var RANGE_STYLE_ID = 'range-dd-style';

  function injectRangeStyle() {
    var doc = global.document;
    if (!doc || !doc.head || doc.getElementById(RANGE_STYLE_ID)) return;
    var css = ''
      + '.range-dd { position: relative; display: inline-flex; }'
      + '.range-dd-btn {'
      + '  display: inline-flex; align-items: center; gap: 6px;'
      + '  font: inherit; font-size: 12px; font-weight: 600; line-height: 1.4;'
      + '  padding: 4px 9px; border: 1px solid var(--divider-color); border-radius: 8px;'
      + '  background: var(--card-bg); color: var(--text-color); cursor: pointer;'
      + '}'
      + '.range-dd-btn:hover { border-color: var(--primary-color); }'
      + '.range-dd-btn:focus-visible { outline: 2px solid var(--primary-color); outline-offset: 1px; }'
      + '.range-dd-icon { font-size: 12px; opacity: .85; }'
      + '.range-dd-text { white-space: nowrap; }'
      + '.range-dd-caret { color: var(--grey); font-size: 10px; }'
      + '.range-dd-menu {'
      + '  position: absolute; top: calc(100% + 4px); right: 0; z-index: 60;'
      + '  min-width: 100%; margin: 0; padding: 4px;'
      + '  list-style: none; border: 1px solid var(--divider-color); border-radius: 10px;'
      + '  background: var(--elevated-bg); box-shadow: 0 8px 24px rgba(0, 0, 0, .18);'
      + '  max-height: 60vh; overflow-y: auto;'
      + '}'
      + '.range-dd-menu[hidden] { display: none; }'
      + '.range-dd-menu button {'
      + '  display: block; width: 100%; text-align: left;'
      + '  font: inherit; font-size: 12.5px; padding: 6px 9px; border: none; border-radius: 7px;'
      + '  background: transparent; color: var(--text-color); cursor: pointer; white-space: nowrap;'
      + '}'
      + '.range-dd-menu button:hover { background: var(--row-hover); }'
      + '.range-dd-menu button[aria-selected="true"] {'
      + '  background: var(--primary-color); color: #fff; font-weight: 600;'
      + '}'
      + '.range-dd-menu button:focus-visible { outline: 2px solid var(--primary-color); outline-offset: -2px; }'
      // 窄屏: 控件靠左, 菜单也跟着从左边展开 (靠右会滑出屏幕)
      + '@media (max-width: 620px) {'
      + '  .range-dd-menu { left: 0; right: auto; max-width: calc(100vw - 24px); }'
      + '}';
    var style = global.document.createElement('style');
    style.id = RANGE_STYLE_ID;
    style.textContent = css;
    doc.head.appendChild(style);
  }

  const RANGE = {
    // 与服务端 /api/metrics/history 的上限 (48h) 对齐。
    // 页面可以传 opts.windows 收窄 (DNS 面板的 top 表只保留 24 个整点槽)。
    windows: ['5m', '15m', '30m', '1h', '3h', '6h', '12h', '24h', '48h'],
    current: null,
    onChange: null,
    _els: null,
    _docClick: null,

    init(containerId, onChange, opts) {
      this.windows = (opts && opts.windows && opts.windows.length)
        ? opts.windows.slice()
        : RANGE.windows;
      const saved = global.localStorage && global.localStorage.getItem('dae.rangeWindow');
      this.current = this.windows.indexOf(saved) >= 0 ? saved : '1h';
      this.onChange = onChange || null;
      const doc = global.document;
      const box = doc && doc.getElementById ? doc.getElementById(containerId) : null;
      if (box) {
        this._build(box);
        this._bind();
        this.sync();
      }
      return this.current;
    },

    // 按钮 + 菜单只建一次; 重复 init 会重建 (页面可能重复调用)
    _build(box) {
      const doc = global.document;
      injectRangeStyle();
      box.classList.add('range-dd');
      box.innerHTML = '';

      const btn = doc.createElement('button');
      btn.type = 'button';
      btn.className = 'range-dd-btn';
      btn.setAttribute('aria-haspopup', 'true');
      btn.setAttribute('aria-expanded', 'false');
      btn.setAttribute('aria-label', this._t('range.title'));
      const icon = doc.createElement('span');
      icon.className = 'range-dd-icon';
      icon.setAttribute('aria-hidden', 'true');
      icon.textContent = '🕘';
      const text = doc.createElement('span');
      text.className = 'range-dd-text';
      const caret = doc.createElement('span');
      caret.className = 'range-dd-caret';
      caret.setAttribute('aria-hidden', 'true');
      caret.textContent = '▾';
      btn.appendChild(icon);
      btn.appendChild(text);
      btn.appendChild(caret);

      const menu = doc.createElement('div');
      menu.className = 'range-dd-menu';
      menu.setAttribute('role', 'listbox');
      menu.hidden = true;
      for (let i = 0; i < this.windows.length; i++) {
        const w = this.windows[i];
        const opt = doc.createElement('button');
        opt.type = 'button';
        opt.setAttribute('role', 'option');
        opt.setAttribute('data-window', w);
        opt.textContent = this.optionLabel(w);
        if (i === 0) opt.tabIndex = 0;
        menu.appendChild(opt);
      }

      box.appendChild(btn);
      box.appendChild(menu);
      this._els = { box: box, btn: btn, menu: menu, text: text };
    },

    _bind() {
      const els = this._els;
      const doc = global.document;
      els.btn.addEventListener('click', (e) => {
        e.stopPropagation();
        this.toggle();
      });
      els.menu.addEventListener('click', (e) => {
        const opt = e.target && e.target.closest ? e.target.closest('button[data-window]') : null;
        if (!opt) return;
        e.stopPropagation();
        this.select(opt.getAttribute('data-window'));
      });
      els.btn.addEventListener('keydown', (e) => {
        if (e.key === 'ArrowDown' || e.key === 'Down') {
          e.preventDefault();
          this.open();
          this._focusOption(0);
        }
      });
      els.menu.addEventListener('keydown', (e) => {
        if (e.key === 'Escape' || e.key === 'Esc') {
          e.preventDefault();
          this.close();
          return;
        }
        const step = e.key === 'ArrowDown' || e.key === 'Down' ? 1
          : e.key === 'ArrowUp' || e.key === 'Up' ? -1 : 0;
        if (!step) return;
        e.preventDefault();
        const opts = els.menu.querySelectorAll('button[data-window]');
        let idx = -1;
        for (let i = 0; i < opts.length; i++) if (opts[i] === doc.activeElement) idx = i;
        const next = Math.min(opts.length - 1, Math.max(0, (idx < 0 ? 0 : idx + step)));
        this._focusOption(step > 0 && idx < 0 ? 0 : next);
      });
    },

    _focusOption(i) {
      const opts = this._els.menu.querySelectorAll('button[data-window]');
      if (opts[i]) opts[i].focus();
    },

    _t(key, vars) {
      return typeof global.t === 'function' ? global.t(key, vars) : key;
    },

    optionLabel(w) {
      return this._t('range.label', { range: this._t('range.' + w) });
    },

    open() {
      if (!this._els) return;
      this._els.menu.hidden = false;
      this._els.btn.setAttribute('aria-expanded', 'true');
      const doc = global.document;
      if (!this._docClick && doc && doc.addEventListener) {
        this._docClick = () => this.close();
        doc.addEventListener('click', this._docClick);
      }
    },

    close() {
      if (!this._els) return;
      this._els.menu.hidden = true;
      this._els.btn.setAttribute('aria-expanded', 'false');
      const doc = global.document;
      if (this._docClick && doc && doc.removeEventListener) {
        doc.removeEventListener('click', this._docClick);
      }
      this._docClick = null;
    },

    toggle() {
      if (!this._els) return;
      if (this._els.menu.hidden) this.open();
      else this.close();
    },

    select(w) {
      if (this.windows.indexOf(w) < 0) return;
      this.current = w;
      if (global.localStorage) global.localStorage.setItem('dae.rangeWindow', w);
      this.sync();
      this.close();
      if (this.onChange) this.onChange(w);
    },

    // 按钮文案 + 菜单的选中态
    sync() {
      if (!this._els) return;
      const doc = global.document;
      this._els.text.textContent = this.optionLabel(this.current);
      const opts = this._els.menu.querySelectorAll('button[data-window]');
      for (let i = 0; i < opts.length; i++) {
        const w = opts[i].getAttribute('data-window');
        opts[i].textContent = this.optionLabel(w);
        const on = w === this.current;
        opts[i].setAttribute('aria-selected', on ? 'true' : 'false');
        if (on) opts[i].setAttribute('tabindex', '0');
        else opts[i].removeAttribute('tabindex');
      }
    },

    // "最近 1 小时"; 页面自己拼到标题/副标题里
    label() {
      return this.optionLabel(this.current);
    },
  };

  // ---------- 增量历史: schema hash + 时间戳合并 ----------
  //
  // 面板都通过 historyClient 取 /api/metrics/history:
  //  - 首次 / 切时间范围 / 缺口 (页面被隐藏、请求失败、daemon 重启) -> 取满整个窗口;
  //  - 其余每 15s 只取最近 HISTORY_INCR_WINDOW 的增量, 按时间戳并进累计块:
  //    只收比已有点更新的行 (增量窗口会重叠返回最近几个样本), 列取并集
  //    (新列追加到 schema, 老行缺的列读作 undefined), 丢掉早于 now - range 的点;
  //  - 响应带 #schema-hash <hash> 时记住 hash -> 列名; 增量请求带上
  //    &schema=<hash>, 命中时服务器只回 #schema-reuse (不带 ident 行).
  // 累计数据始终是一个块 {schema, rows}, 每行第一个字段是 unix 秒时间戳.
  const HISTORY_INCR_WINDOW = '2m';

  function rangeSeconds(range) {
    const m = /^(\d+)([mh])$/.exec(String(range || ''));
    if (!m) return 3600;
    const n = Number(m[1]);
    return m[2] === 'h' ? n * 3600 : n * 60;
  }

  // 丢掉 ts < cutoff 的行 (rows 按时间升序).
  function pruneRows(acc, cutoff) {
    let i = 0;
    while (i < acc.rows.length && acc.rows[i][0] < cutoff) i++;
    if (i > 0) acc.rows.splice(0, i);
  }

  // 把一次响应里的块并进累计块 acc: 返回 {gap: true} 表示新数据与已有点之间
  // 没有重叠 (页面被隐藏 / 请求失败 / daemon 重启), 调用方应改为取整个窗口.
  function mergeBlocks(acc, fresh, nowSec, rangeSec) {
    let minTs = 0, maxTs = 0;
    for (const b of fresh) {
      for (const r of b.rows) {
        if (!minTs || r[0] < minTs) minTs = r[0];
        if (r[0] > maxTs) maxTs = r[0];
      }
    }
    const lastTs = acc.rows.length ? acc.rows[acc.rows.length - 1][0] : 0;
    if (lastTs && minTs && minTs > lastTs) return { gap: true };
    if (maxTs) {
      const pos = new Map();
      for (let i = 0; i < acc.schema.length; i++) pos.set(acc.schema[i], i);
      for (const b of fresh) {
        for (const id of b.schema) {
          if (!pos.has(id)) { pos.set(id, acc.schema.length); acc.schema.push(id); }
        }
      }
      for (const b of fresh) {
        const cols = b.schema.map(id => pos.get(id));
        for (const r of b.rows) {
          if (r[0] <= lastTs) continue;
          const row = [r[0]];
          for (let c = 0; c < cols.length; c++) {
            const v = r[c + 1];
            if (!Number.isFinite(v)) continue;
            row[cols[c] + 1] = v;
          }
          acc.rows.push(row);
        }
      }
    }
    pruneRows(acc, nowSec - rangeSec);
    return { gap: false };
  }

  // 一个面板的历史客户端. apiText(url) 返回响应文本; names 是请求的指标名.
  // poll() 返回累计块 (永远是一块的数组), 供面板的 render 函数使用.
  function historyClient(apiText, names) {
    const schemas = new Map();   // schema hash -> [ident...]
    let hint = '';               // 增量请求带的 schema hash (上次 2m 响应的)
    let range = '';              // 累计数据对应的 RANGE.current
    let acc = null;              // 累计块 {schema, rows}
    let reqGen = 0;              // 并发请求代号: 过期的慢响应不覆盖最新状态

    function remember(hash, schema) {
      if (!hash || !schema || !schema.length) return;
      schemas.set(hash, schema);
      while (schemas.size > 8) schemas.delete(schemas.keys().next().value);
    }

    // 文本 -> {blocks, hash, stale}. #schema-reuse 时按发起请求时携带的 sentHint
    // 展开列名, 避免并发请求改写 hint 导致错配; 不认识这个 hash 时 stale, 回退全量.
    function parse(text, sentHint) {
      const src = String(text || '');
      const reuse = /^#schema-reuse$/m.test(src);
      let body = src;
      if (reuse) {
        const key = sentHint !== undefined ? sentHint : hint;
        const schema = schemas.get(key);
        if (!schema) return { blocks: [], hash: '', stale: true };
        body = src.replace(/^#schema-reuse$/m, () =>
          '#schema ' + schema.length + '\n' + schema.join('\n'));
      }
      const parsed = blocks(body);
      const m = /^#schema-hash (\S+)$/m.exec(body);
      const hash = m ? m[1] : '';
      if (hash && parsed.length) remember(hash, parsed[0].schema);
      return { blocks: parsed, hash: hash, stale: false };
    }

    async function fetchWindow(win, schemaHint) {
      let url = '/api/metrics/history?window=' + win + '&names=' + names;
      if (schemaHint) url += '&schema=' + encodeURIComponent(schemaHint);
      return parse(await apiText(url), schemaHint);
    }

    async function full() {
      const gen = ++reqGen;
      const r = RANGE.current || '1h';
      const res = await fetchWindow(r, '');
      if (gen !== reqGen) return acc ? [acc] : [];
      hint = '';
      acc = { schema: [], rows: [] };
      mergeBlocks(acc, res.blocks, Date.now() / 1000, rangeSeconds(r));
      range = r;
      return [acc];
    }

    async function poll() {
      const cur = RANGE.current || '1h';
      if (!acc || range !== cur) return full();
      const gen = ++reqGen;
      const sentHint = hint;
      const res = await fetchWindow(HISTORY_INCR_WINDOW, sentHint);
      if (gen !== reqGen) return acc ? [acc] : [];
      if (res.stale) {
        hint = '';
        return full();
      }
      // 命中时响应里没有 hash (还是同一个 schema); 不命中时带回新的 hash
      if (res.hash) hint = res.hash;
      if (mergeBlocks(acc, res.blocks, Date.now() / 1000, rangeSeconds(range)).gap) return full();
      return [acc];
    }

    return { poll, state: () => acc, range: () => range };
  }

  global.HIST = {
    fillTail,
    historyClient,
    blocks, series, rate, delta, groupedSeries, groupedRates,
    groupDeltas, perLabelDeltas, nameOf, labelOf, groupKey, groupKeyBy,
  };
  global.CHART = {
    line, clear, donut, legend, pieLegend, pieColor, fmtBytes, fmtRate, fmtPct, fmtCount, hhmm,
    latClass, logPref, setLogPref,
  };
  global.RANGE = RANGE;
})(window);
