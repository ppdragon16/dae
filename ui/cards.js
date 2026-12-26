// SPDX-License-Identifier: AGPL-3.0-only
//
// 卡片拖动排序 (共用): 给容器里带 data-card-id 的卡片加一个抓手 (⠿ U+283F,
// 盲文点阵 2x3, 纯文本符号, 不是 emoji; 比两个 ⋮ 更紧凑也更好看).
//
// 交互: 按住抓手 -> 卡片跟着指针走, 原位置留下一个虚线占位框. 落点按被抓
// 卡片的中心点判定: 落在另一张卡的中间段 = 交换 (卡片虚线框); 落在它的顶部/
// 底部边缘带或空白处 = 插入 (虚线空框, 其他卡让位); 指针在 .split 的空格子里
// = 插回该分组 (半宽). 松手才生效, 没目标就放回原位. 拖动时指针靠近视口上下
// 边缘会自动滚动页面. 布局 (行 + 分组) 记在 localStorage 里, 下次打开页面按
// 同样的结构恢复.
//
// 用法:
//   <script src="cards.js"></script>
//   CARDS.init({ container: '#main', orderKey: 'dae.cardOrder.dns', title: t('card.dragTitle') });
// 抓手插在卡片自己的 .hd 行尾 (没有 .hd 就插到 .live-row, 再没有就插到卡片末尾).
// 卡片需要自己带 data-card-id (稳定 id; 动态重建的卡片要保证 id 不变).
// 容器里还混着别的卡片容器时 (dialers 的 #main), 传 direct: true 只认容器的
// 直接子卡片. 卡片集合变了 (group 增删) 就按当前顺序, 不保留不在场的 id.
(function (global) {
  'use strict';

  const STYLE_ID = 'cards-style';
  // 距视口上下边缘多少 px 内开始自动滚动 (越靠边越快)
  const EDGE = 64;
  const EDGE_SPEED = 22;      // 贴边时每帧最多滚多少 px
  // 被抓卡片中心点落在另一张卡的上/下这段里 -> 插入; 中间段 -> 交换
  const ZONE_EDGE = 0.3;

  const STYLE = [
    '.card-grip {',
    '  flex: 0 0 auto; align-self: center;',
    '  display: inline-flex; align-items: center; justify-content: center;',
    '  width: 22px; height: 22px; padding: 0; margin: 0;',
    '  border: none; border-radius: 6px;',
    '  background: transparent; color: var(--muted);',
    '  font-size: 15px; line-height: 1;',
    '  cursor: grab; touch-action: pan-y; user-select: none;',
    '}',
    // 没有 .hd 的卡片 (实时摘要的 .live-row / 指标条的 .metric-row): 抓手靠行尾,
    // 别跟在最后一项后面
    '.live-row > .card-grip, .metric-row > .card-grip, .live-vals > .card-grip { margin-left: auto; }',
    '.card-grip:hover { background: var(--row-hover); color: var(--text-color); }',
    '.card-grip:active { cursor: grabbing; }',
    // 被抓卡片原来的位置: 同尺寸的虚线空框, 保持布局不塌
    '.card-placeholder {',
    '  box-sizing: border-box; background: transparent;',
    '  border: 2px dashed var(--muted); border-radius: var(--border-radius);',
    '  pointer-events: none;',
    '}',
    // 被抓着走的卡片: 浮在页面上 (left/top/width/height 由 JS 内联设置)
    '.card-dragging {',
    '  box-sizing: border-box; margin: 0; z-index: 1000;',
    '  pointer-events: none; transition: none;',
    '  box-shadow: 0 14px 34px rgba(0, 0, 0, .35);',
    '}',
    // 松手可交换的目标卡片: 另一种颜色的虚线框
    '.card-drop-target { outline: 2px dashed var(--green); outline-offset: -2px; }',
    // 空白处松手 = 插入: 插在哪一行前的绿色虚线空框 (同高, 插在流里, 下面的卡片会
    // 跟着让位, 直接看到插入后的位置)
    // 页面高度变化时滚动条出现/消失不能再改布局宽度 (否则重置/拖高度时内容会横向
    // 跳一下, 抓手和鼠标错位)
    'html { scrollbar-gutter: stable; }',
    // 页面上的"重置布局"按钮 (data-reset-cards, 放在时间范围那一行最左边)
    '.reset-layout {',
    '  margin-right: auto;',
    '  border: 1px solid var(--divider-color); background: var(--card-bg);',
    '  color: var(--grey); font-size: 11.5px; padding: 3px 8px; border-radius: 6px;',
    '  cursor: pointer; white-space: nowrap;',
    '}',
    '.reset-layout:hover { color: var(--text-color); border-color: var(--primary-color); }',
    // 图类卡片: 底边一条横线抓手, 上下拖只改高度 (卡片撑满行, 同行的另一张卡一起变高)
    '.card-resizable { position: relative; display: flex; flex-direction: column; }',
    // 被拖过高度的卡片: 高度就是拖到的值 (能往小拖). 内容要跟着缩: 图表 svg/canvas
    // 的 min-height 归零 (不然内容顶住卡片); 内容真的放不下时裁掉, 不要溢出盖住抓手.
    '.card-resized { overflow: hidden; }',
    '.card-resized svg, .card-resized canvas { min-height: 0 !important; }',
    // 被拖过高度的饼图卡: 饼图按高度等比放大 (保持正方形, 图例在右边)
    '.card-resized .pie-body { flex: 1 1 auto; min-height: 0; }',
    // 饼图的宽 = 高 (正方形), 但不能超过饼图区的 60% (否则把右边的图例挤没/挤出界);
    // min-height: 0 让它跟着卡片缩小时也能缩回去
    '.card-resized .pie-body > svg { height: 100%; width: auto; max-width: 60%; min-height: 0; flex: 0 1 auto; }',
    '.card-resize {',
    '  position: absolute; left: 0; right: 0; bottom: 0; height: 14px;',
    '  cursor: ns-resize; touch-action: pan-y; z-index: 2;',
    '}',
    '.card-resize::after {',
    "  content: ''; position: absolute; left: 50%; bottom: 4px;",
    '  width: 36px; height: 4px; border-radius: 2px; transform: translateX(-50%);',
    '  background: var(--divider-color);',
    '}',
    '.card-resize:hover::after { background: var(--muted); }',
    // 折叠起来的图类卡片只留标题行: 不显示高度抓手, 也不保留拖出来的高度
    '.card-resizable.folded > .card-resize { display: none; }',
    '.card-resizable.folded { height: auto !important; min-height: 0 !important; }',
    '.card-resize:active::after { background: var(--primary-color); }',
    // 图类卡片底边一根横线抓手
    '.card-insert-slot {',
    '  box-sizing: border-box; flex: 0 0 auto; min-width: 0;',
    '  border: 2px dashed var(--green); border-radius: var(--border-radius);',
    '  background: transparent; pointer-events: none;',
    '}',
    'body.card-dragging { user-select: none; }',
  ].join('\n');

  function ensureStyle() {
    if (document.getElementById(STYLE_ID)) return;
    const style = document.createElement('style');
    style.id = STYLE_ID;
    style.textContent = STYLE;
    (document.head || document.documentElement).appendChild(style);
  }

  // direct: 只认容器的直接子卡片 (容器里还有别的动态容器时, 不把里面的卡片算进来)
  function cardsOf(container, direct) {
    if (direct) {
      const kids = container.children ? Array.from(container.children) : [];
      return kids.filter(c => c && c.getAttribute && c.getAttribute('data-card-id'));
    }
    return Array.from(container.querySelectorAll('[data-card-id]'));
  }

  function removeNode(n) {
    if (n && n.parentNode) n.parentNode.removeChild(n);
  }

  // 交换两张卡片的 DOM 位置 (可以在不同的容器里: 网格分组 / #main 直接子元素)
  function swap(a, b) {
    if (!a || !b || a === b || !a.parentNode || !b.parentNode) return false;
    const pa = a.parentNode, pb = b.parentNode;
    const markA = document.createComment('card-slot');
    const markB = document.createComment('card-slot');
    pa.insertBefore(markA, a);
    pb.insertBefore(markB, b);
    pa.insertBefore(b, markA);
    pb.insertBefore(a, markB);
    removeNode(markA);
    removeNode(markB);
    return true;
  }

  // ---- 拖动状态 ----
  // 一次只拖一张: { card, grip, container, orderKey, id, startX, startY, target, placeholder }
  let drag = null;

  function rectOf(c) {
    const r = c.getBoundingClientRect ? c.getBoundingClientRect() : null;
    return r || { left: 0, top: 0, right: 0, bottom: 0, width: 0, height: 0 };
  }

  // 视口上下边缘 -> 这一帧要滚多少 px (负 = 往上滚)
  function edgeScrollDelta(y, viewportHeight) {
    if (!viewportHeight) return 0;
    if (y < EDGE) {
      const k = Math.min(1, (EDGE - Math.max(0, y)) / EDGE);
      return -Math.ceil(k * EDGE_SPEED);
    }
    if (y > viewportHeight - EDGE) {
      const k = Math.min(1, (Math.min(viewportHeight, y) - (viewportHeight - EDGE)) / EDGE);
      return Math.ceil(k * EDGE_SPEED);
    }
    return 0;
  }

  // 指针在一个 .split 分组空着的格子里 (该分组不足两张卡, 且指针不在它的卡片上):
  // 拖到这里 = 插回分组里 (半宽的窄卡), 不会变成整行.
  function emptySplitAt(container, px, py) {
    if (typeof px !== 'number' || typeof py !== 'number') return null;
    const splits = container.querySelectorAll('.split');
    for (const sp of splits) {
      const r = rectOf(sp);
      if (!r.width || !r.height) continue;
      if (px < r.left || px > r.right || py < r.top || py > r.bottom) continue;
      const kids = Array.from(sp.querySelectorAll('[data-card-id]'));
      if (kids.length >= 2) continue;
      let onCard = false;
      for (const c of kids) {
        const cr = rectOf(c);
        if (px >= cr.left && px <= cr.right && py >= cr.top && py <= cr.bottom) { onCard = true; break; }
      }
      if (!onCard) return sp;
    }
    return null;
  }

  // 分组里的卡都被搬走后, 加个类留一行虚线空位 (还能作为插入目标)
  // 分组里的卡都搬走了: 空的 .split 直接删掉 (不留虚线占位行)
  function pruneEmptySplits(container) {
    const splits = Array.from(container.querySelectorAll('.split'));
    for (const sp of splits) {
      if (!sp.classList) continue;
      if (sp.classList.contains('card-insert-split')) continue;   // 拖动中的临时分组
      if (sp.querySelectorAll('[data-card-id]').length === 0) removeNode(sp);
    }
  }

  // 卡片所在的"行": 容器 (#main) 的直接子元素 (卡片自己, 或包着它的 .split 分组)
  function rowOf(card, container) {
    let n = card;
    while (n && n.parentNode && n.parentNode !== container) n = n.parentNode;
    return n && n.parentNode === container ? n : null;
  }

  // 空白处松手 = 插入 (不交换): 找中心在被拖卡片下方的第一张卡, 插到它所在的行前;
  // 下方已经没有卡 (拖到最后) 就插在最后一行之后. 同时给出虚线的位置.
  function insertionPoint(container, cards, exclude, rect) {
    const cy = (rect.top + rect.bottom) / 2;
    let beforeRow = null, beforeCenter = Infinity;
    let lastRow = null, lastCenter = -Infinity;
    for (const c of cards) {
      if (c === exclude) continue;
      const r = rectOf(c);
      const rc = (r.top + r.bottom) / 2;
      const row = rowOf(c, container);
      if (!row) continue;
      if (rc > cy && rc < beforeCenter) { beforeCenter = rc; beforeRow = row; }
      if (rc > lastCenter) { lastCenter = rc; lastRow = row; }
    }
    if (!beforeRow && !lastRow) return null;
    if (beforeRow) return { before: beforeRow, after: null };
    return { before: null, after: lastRow };
  }

  // ---- 半宽插入提示: 整行提示出现后向左拖过阈值 -> 框变成左半行 (右边留空) ----
  // 向右拖不变半宽: 抓手在卡片右侧, 指针通常已经接近页面右边缘了.
  // 参照点是这次整行提示刚出现时被拖卡片的横向位置, 目标行不变就不重置.
  const HALF_X = 0.15;

  function withHalfLeft(drag, ins, rect) {
    if (!ins || ins.split) { drag.half = null; return ins; }
    const row = ins.before || ins.after;
    const cx = (rect.left + rect.right) / 2;
    if (!drag.half || drag.half.row !== row) drag.half = { row: row, ref: cx };
    const r = rectOf(row);
    const thr = Math.max(40, r.width * HALF_X);
    return cx <= drag.half.ref - thr ? { half: ins } : ins;
  }

  // 插入位置的绿色虚线空框: 直接插到目标行前/后 (在流里, 下面的卡片让位,
  // 就能看到松手后卡片会落在哪儿). 高度跟被拖卡片一样.
  // 半宽 (ins.half): 临时包一个 .split, 空框占左边那格, 右边那格空着 ——
  // 松手后是一张半宽卡, 之后还能把别的半宽卡拖进右边空格 (emptySplitAt).
  let insertSlot = null;
  let halfSplit = null;

  function clearHalfSlot() {
    const sp = halfSplit;
    halfSplit = null;
    if (!sp) return;
    if (insertSlot && insertSlot.parentNode === sp) { removeNode(insertSlot); insertSlot = null; }
    removeNode(sp);
  }

  function makeSlot(card) {
    if (!insertSlot) {
      insertSlot = document.createElement('div');
      insertSlot.className = 'card-insert-slot';
      insertSlot.setAttribute('data-card-insert-slot', '');
    }
    if (card) insertSlot.style.height = rectOf(card).height + 'px';
    return insertSlot;
  }

  function paintInsertSlot(ins, card) {
    if (!ins) {
      clearHalfSlot();
      removeNode(insertSlot);
      insertSlot = null;
      return;
    }
    if (ins.half) {
      const base = ins.half;
      if (!halfSplit || !halfSplit.parentNode) {
        halfSplit = document.createElement('div');
        halfSplit.className = 'split card-insert-split';
      }
      const slot = makeSlot(card);
      if (base.before && base.before.parentNode) {
        base.before.parentNode.insertBefore(halfSplit, base.before);
        halfSplit.appendChild(slot);
      } else if (base.after && base.after.parentNode) {
        base.after.parentNode.insertBefore(halfSplit, base.after.nextSibling);
        halfSplit.appendChild(slot);
      } else {
        clearHalfSlot();
      }
      return;
    }
    // 整行/分组插入: 先拆掉半宽用的临时 .split (空框若是它的子节点也会被删, 稍后重建)
    clearHalfSlot();
    const slot = makeSlot(card);
    if (ins.split) {
      ins.split.appendChild(slot);
    } else if (ins.before && ins.before.parentNode) {
      ins.before.parentNode.insertBefore(slot, ins.before);
    } else if (ins.after && ins.after.parentNode) {
      ins.after.parentNode.insertBefore(slot, ins.after.nextSibling);
    }
  }

  // 被拖卡片的中心是否还在它原来的槽位里 (回到原位 = 没有目标 = 松手放回)
  function inHome(home, rect) {
    const cx = (rect.left + rect.right) / 2, cy = (rect.top + rect.bottom) / 2;
    return cx >= home.left && cx <= home.right && cy >= home.top && cy <= home.bottom;
  }

  // 被抓卡片的中心点落在哪张卡的哪一段:
  // 顶部/底部边缘带是插入区 (插到这张卡所在行的前/后), 中间段才是交换区.
  // 边缘带高度取 min(目标卡 30%, 被抓卡 30%): 目标卡很高 (buffer 的表格卡) 时,
  // 只看目标卡比例会把"还在卡中间"的卡片误判成插入; 目标卡很矮时也不能让
  // 插入带大到永远交换不了.
  function zoneAt(rect, cards, exclude) {
    const cx = (rect.left + rect.right) / 2, cy = (rect.top + rect.bottom) / 2;
    for (const c of cards) {
      if (c === exclude) continue;
      const r = rectOf(c);
      if (!r.width || !r.height) continue;
      if (cx < r.left || cx > r.right || cy < r.top || cy > r.bottom) continue;
      const band = Math.min(ZONE_EDGE * r.height, ZONE_EDGE * rect.height);
      const rel = cy - r.top;
      if (rel < band) return { card: c, zone: 'top' };
      if (rel > r.height - band) return { card: c, zone: 'bottom' };
      return { card: c, zone: 'mid' };
    }
    return null;
  }

  function detectTarget() {
    if (!drag) return;
    // 目标判定 (按被抓卡片的中心点):
    //  - 只点一下 (指针没怎么动), 或卡片中心还在原来的槽位里 -> 没有目标 (放回原位)
    //  - 指针停在分组 (.split) 空着的格子里 -> 插回分组 (半宽)
    //  - 中心点落在另一张卡的中间段 -> 那张卡 (绿色虚线框), 松手交换
    //  - 中心点落在另一张卡的顶部/底部 30% -> 插到那张卡所在行的前/后
    //  - 中心点在空白 (卡片间隙 / 最后一张下方 / 第一张上方) -> 按位置插入
    //    用中心点判定而不是"面积重叠 40%": 窄卡盖到整行卡上时重叠永远是 100%,
    //    以前那样插入区只剩 12px 的间隙, 正常拖动几乎命中不了.
    let target = null, ins = null;
    const rect = rectOf(drag.card);
    if (drag.moved && !inHome(drag.home, rect)) {
      const empty = emptySplitAt(drag.container, drag.px, drag.py);
      if (empty) ins = { split: empty };
      else {
        const z = zoneAt(rect, drag.cards, drag.card);
        if (z && z.zone === 'mid') target = z.card;
        else if (z) {
          const row = rowOf(z.card, drag.container);
          if (row) ins = z.zone === 'top' ? { before: row, after: null } : { before: null, after: row };
        } else {
          ins = insertionPoint(drag.container, drag.cards, drag.card, rect);
        }
      }
    }
    ins = withHalfLeft(drag, ins, rect);
    if (target !== drag.target) {
      if (drag.target && drag.target.classList) drag.target.classList.remove('card-drop-target');
      drag.target = target;
      if (target && target.classList) target.classList.add('card-drop-target');
    }
    drag.ins = ins;
    paintInsertSlot(ins, drag.card);
  }

  function onDragMove(ev) {
    if (!drag || ev.pointerId !== drag.id) return;
    drag.px = ev.clientX;
    drag.py = ev.clientY;
    const dx = ev.clientX - drag.startX, dy = ev.clientY - drag.startY;
    // 指针至少挪 12px 才算真的在拖 (单纯点一下不能算换位)
    if (dx * dx + dy * dy >= 144) drag.moved = true;
    drag.card.style.transform = 'translate(' + dx + 'px,' + dy + 'px)';
    detectTarget();
  }

  function onDragEnd(ev) {
    if (!drag || (ev && ev.pointerId !== undefined && ev.pointerId !== drag.id)) return;
    // pointercancel / blur 不算正常松手: 放回原位, 不交换
    const commit = !(ev && (ev.type === 'pointercancel' || ev.type === 'blur'));
    finishDrag(commit);
  }

  // 自动滚动: 拖动期间一直跑 (指针停在边缘也要持续滚), 滚动后重新判定目标
  function dragFrame() {
    if (!drag) return;
    drag.raf = 0;
    const shell = global.PAGE_SHELL;
    const vh = (shell && shell.clientHeight) || global.innerHeight || 0;
    const top = shell && shell.getBoundingClientRect ? shell.getBoundingClientRect().top : 0;
    const delta = edgeScrollDelta(drag.py - top, vh);
    if (delta) {
      if (shell && shell.scrollHeight > shell.clientHeight) {
        shell.scrollTop += delta;
        detectTarget();
      } else if (typeof global.scrollBy === 'function') {
        global.scrollBy(0, delta);
        detectTarget();
      }
    }
    if (global.requestAnimationFrame) drag.raf = global.requestAnimationFrame(dragFrame);
  }

  function clearInline(card) {
    const st = card.style;
    if (!st) return;
    st.position = '';
    st.left = '';
    st.top = '';
    st.width = '';
    st.height = '';
    st.margin = '';
    st.zIndex = '';
    st.transform = '';
  }

  function finishDrag(commit) {
    if (!drag) return;
    const d = drag;
    drag = null;
    if (d.raf && global.cancelAnimationFrame) global.cancelAnimationFrame(d.raf);
    global.removeEventListener('pointermove', onDragMove);
    global.removeEventListener('pointerup', onDragEnd);
    global.removeEventListener('pointercancel', onDragEnd);
    global.removeEventListener('blur', onDragEnd);
    global.removeEventListener('touchmove', blockTouchScroll);
    if (d.target && d.target.classList) d.target.classList.remove('card-drop-target');
    if (d.card.classList) d.card.classList.remove('card-dragging');
    if (document.body && document.body.classList) document.body.classList.remove('card-dragging');
    clearInline(d.card);
    let moved = false;
    if (commit && d.target) {
      // 目标卡进被抓卡片原来的槽位 (占位框所在处), 被抓卡片进目标卡的槽位
      d.target.parentNode.insertBefore(d.card, d.target);
      if (d.placeholder.parentNode) d.placeholder.parentNode.insertBefore(d.target, d.placeholder);
      moved = true;
    } else if (commit && d.ins) {
      // 空白目标: 插入到对应行的前/后 (其他卡片依次让位, 不交换)
      const ins = d.ins;
      if (ins.half) {
        // 左半行: 卡片进临时 .split 的左边那格, 右边留空 (组本身保留)
        const sp = halfSplit;
        removeNode(insertSlot);
        insertSlot = null;
        if (sp && sp.parentNode) {
          sp.appendChild(d.card);
          if (sp.classList) sp.classList.remove('card-insert-split');
          halfSplit = null;
          moved = true;
        }
      } else if (ins.split) {
        // 插回分组里 (并排的窄卡): 排在现有卡片后面
        removeNode(insertSlot);
        insertSlot = null;
        ins.split.appendChild(d.card);
        moved = true;
      } else if (ins.before && ins.before.parentNode) {
        ins.before.parentNode.insertBefore(d.card, ins.before);
        moved = true;
      } else if (ins.after && ins.after.parentNode) {
        ins.after.parentNode.insertBefore(d.card, ins.after.nextSibling);
        moved = true;
      }
    }
    removeNode(d.placeholder);
    paintInsertSlot(null);
    pruneEmptySplits(d.container);
    if (moved) save(d.container, d.orderKey, d.direct);
    // 整行 <-> 半宽组会改卡片宽度: 通知页面按新宽度重画图表 (各页面都有 resize
    // 监听, viewBox 是绘制时的尺寸, 不重画会被拉伸/变小).
    if (moved && typeof global.dispatchEvent === 'function') {
      try { global.dispatchEvent(new Event('resize')); } catch (_) {}
    }
  }

  // 触摸长按才起拖: 按住超过 HOLD_MS 且手指没挪动 (HOLD_MOVE 以内) 才开始
  const HOLD_MS = 350;
  const HOLD_MOVE = 8;
  let hold = null;

  function cancelHold() {
    if (!hold) return;
    const h = hold;
    hold = null;
    clearTimeout(h.timer);
    global.removeEventListener('pointermove', onHoldMove);
    global.removeEventListener('pointerup', onHoldEnd);
    global.removeEventListener('pointercancel', onHoldEnd);
    global.removeEventListener('blur', onHoldEnd);
    if (!drag && !resize) global.removeEventListener('touchmove', blockTouchScroll);
  }

  function onHoldMove(ev) {
    if (!hold || ev.pointerId !== hold.id) return;
    const dx = ev.clientX - hold.x, dy = ev.clientY - hold.y;
    if (dx * dx + dy * dy >= HOLD_MOVE * HOLD_MOVE) cancelHold();   // 挪了 = 想滚动, 不拖
  }

  function onHoldEnd(ev) {
    if (!hold || (ev && ev.pointerId !== undefined && ev.pointerId !== hold.id)) return;
    cancelHold();
  }

  function startHold(ev, onFire) {
    cancelHold();
    const h = { id: ev.pointerId, x: ev.clientX, y: ev.clientY, timer: 0, fire: onFire };
    hold = h;
    h.timer = setTimeout(() => {
      if (hold !== h) return;
      const fire = h.fire;
      cancelHold();
      fire();
    }, HOLD_MS);
    global.addEventListener('pointermove', onHoldMove);
    global.addEventListener('pointerup', onHoldEnd);
    global.addEventListener('pointercancel', onHoldEnd);
    global.addEventListener('blur', onHoldEnd);
  }

  // 拖动期间 (长按之后) 挡住 touchmove 的默认滚动: touch-action 是 pan-y, 不挡的话
  // 手指一动浏览器就把手势接管去滚页面 (pointercancel), 卡片拖一半就断.
  function blockTouchScroll(ev) {
    if ((drag || resize) && ev.cancelable) ev.preventDefault();
  }

  function startDrag(ev, card, grip, container, orderKey, direct) {
    if (drag) return;
    if (ev.button !== undefined && ev.button !== 0) return;
    const rect = rectOf(card);
    // 占位框留在原位置, 卡片本身 fixed 出来跟着指针
    const placeholder = document.createElement('div');
    placeholder.className = 'card-placeholder';
    placeholder.style.width = rect.width + 'px';
    placeholder.style.height = rect.height + 'px';
    card.parentNode.insertBefore(placeholder, card);
    card.style.position = 'fixed';
    card.style.left = rect.left + 'px';
    card.style.top = rect.top + 'px';
    card.style.width = rect.width + 'px';
    card.style.height = rect.height + 'px';
    card.style.zIndex = '1000';
    if (card.classList) card.classList.add('card-dragging');
    if (document.body && document.body.classList) document.body.classList.add('card-dragging');
    drag = {
      half: null,
      card, grip, container, orderKey, id: ev.pointerId,
      startX: ev.clientX, startY: ev.clientY, px: ev.clientX, py: ev.clientY, moved: false, home: rect,
      target: null, ins: null, placeholder, cards: cardsOf(container, direct), direct: !!direct, raf: 0,
    };
    // 监听挂在 window 上: 卡片在 DOM 里被移动时 pointer capture 会丢, 挂卡片上
    // 就会收不到 pointerup, 状态卡住后所有抓手都失效 (之前踩过的坑).
    global.addEventListener('pointermove', onDragMove);
    global.addEventListener('pointerup', onDragEnd);
    global.addEventListener('pointercancel', onDragEnd);
    global.addEventListener('blur', onDragEnd);
    global.addEventListener('touchmove', blockTouchScroll, { passive: false });
    if (global.requestAnimationFrame) drag.raf = global.requestAnimationFrame(dragFrame);
  }

  function injectHandles(container, orderKey, title, direct) {
    ensureStyle();
    for (const card of cardsOf(container, direct)) {
      injectResizeHandle(card, container, orderKey);
      if (card.querySelector('[data-card-grip]')) continue;
      const grip = document.createElement('button');
      grip.type = 'button';
      grip.className = 'card-grip';
      grip.setAttribute('data-card-grip', '');
      grip.textContent = '⠿';
      if (title) { grip.title = title; grip.setAttribute('aria-label', title); }
      // 点抓手不触发卡片自己的点击 (折叠卡的标题行整体可点)
      grip.addEventListener('click', (ev) => { ev.stopPropagation(); });
      grip.addEventListener('pointerdown', (ev) => {
        ev.stopPropagation();
        // 触摸要按住一小会儿 (长按) 才开始拖: 手机上滚动页面时手指碰到抓手不该
        // 把卡片拖走. 这期间不 preventDefault, 浏览器还能按 touch-action: pan-y
        // 滚页面; 手指挪动超过阈值就取消 (当作滑动). 鼠标/笔直接开始.
        if (ev.pointerType === 'touch') {
          // 一开始就挂 touchmove 监听 (非 passive): 浏览器才会在滚动前等主线程的
          // 决定 —— 长按期间不拦, 拖动开始后 preventDefault. 只到拖动开始才挂的话,
          // 浏览器已经用 pan-y 接管了手势 (pointercancel), 拖一下就断.
          global.addEventListener('touchmove', blockTouchScroll, { passive: false });
          startHold(ev, () => startDrag({ pointerId: ev.pointerId, clientX: ev.clientX, clientY: ev.clientY, button: 0 },
            card, grip, container, orderKey, direct));
          return;
        }
        ev.preventDefault();
        startDrag(ev, card, grip, container, orderKey, direct);
      });
      const hd = card.querySelector('.range-bar') || card.querySelector('.hd') || card.querySelector('.card-head') || card.querySelector('.toolbar') ||
        card.querySelector('.group-head') || card.querySelector('.redir-head') ||
        card.querySelector('.dns-head') || card.querySelector('.pie-head') ||
        card.querySelector('.live-row') || card.querySelector('.metric-row') ||
        card.querySelector('.live-vals');
      (hd || card).appendChild(grip);
    }
  }

  function readSaved(orderKey) {
    let saved = null;
    try { saved = JSON.parse(localStorage.getItem(orderKey) || 'null'); } catch (_) {}
    if (!Array.isArray(saved) || !saved.length) return null;
    const structured = saved.every(r => Array.isArray(r));
    const flat = structured ? saved.flat().filter(id => id != null && id !== '') : saved;
    return { structured, saved, flat: flat };
  }

  // 当前布局: 一行一个数组 —— 整行的卡片是 [id], 分组 (.split) 里并排的卡是 [id, id].
  // 保存它 (而不只是卡片顺序), 刷新后分组/宽度才不会错位.
  function layoutOf(container, direct) {
    const rows = [];
    if (direct) {
      for (const c of cardsOf(container, true)) rows.push([c.getAttribute('data-card-id')]);
      return rows;
    }
    const kids = container.children ? Array.from(container.children) : [];
    for (const child of kids) {
      if (!child || !child.getAttribute) continue;
      const own = child.getAttribute('data-card-id');
      if (own) { rows.push([own]); continue; }
      if (!child.querySelectorAll) continue;
      const ids = Array.from(child.querySelectorAll('[data-card-id]')).map(c => c.getAttribute('data-card-id'));
      // 组里只剩一张卡 (半宽, 右边留空): 记 [id, null], 刷新/重建后仍保持半宽
      if (ids.length === 1) rows.push([ids[0], null]);
      else if (ids.length) rows.push(ids);
    }
    return rows;
  }

  function save(container, orderKey, direct) {
    if (!orderKey) return;
    try { localStorage.setItem(orderKey, JSON.stringify(layoutOf(container, direct))); } catch (_) {}
  }

  // 按保存的"行"重建: 分组行放回 .split (复用现有分组, 不够就新建), 单张卡直接进容器;
  // 不再用的分组清掉. direct 模式 (只认直接子卡) 不碰别的包裹容器 (dialers 的 #groups).
  function restoreRows(container, rows, byId, direct) {
    const kids = container.children ? Array.from(container.children) : [];
    const oldRows = direct
      ? cardsOf(container, true)
      : kids.filter(ch => ch && ch.getAttribute &&
        (ch.getAttribute('data-card-id') || (ch.querySelector && ch.querySelector('[data-card-id]'))));
    const splits = direct ? [] : oldRows.filter(ch => !ch.getAttribute('data-card-id'));
    const mark = document.createComment('cards-rows');
    if (oldRows.length) container.insertBefore(mark, oldRows[0]);
    else container.appendChild(mark);
    const used = new Set();
    let si = 0;
    for (const row of rows) {
      const cards = row.map(id => (id == null ? null : byId.get(id))).filter(Boolean);
      if (!cards.length) continue;
      // 两个槽的行是并排组 (只有一张卡 = 半宽单卡, 右边空着); [id] 是整行卡
      if (cards.length === 1 && row.length < 2) {
        container.insertBefore(cards[0], mark);
        used.add(cards[0]);
        continue;
      }
      let sp = splits[si] || null;
      if (sp) si++;
      else {
        sp = document.createElement('div');
        sp.className = 'split';
      }
      used.add(sp);
      container.insertBefore(sp, mark);
      for (const c of cards) sp.appendChild(c);
    }
    for (const r of oldRows) {
      if (used.has(r)) continue;
      if (r.getAttribute && r.getAttribute('data-card-id')) continue;   // 卡已被搬到新位置
      removeNode(r);
    }
    removeNode(mark);
    return true;
  }

  // 按保存的布局恢复. 兼容旧格式 (只有一个卡片顺序数组): 按现有槽位排.
  // 卡片集合对不上 (增删过) 就整份作废, 回到当前顺序.
  function restore(container, orderKey, direct) {
    if (!orderKey) return false;
    const got = readSaved(orderKey);
    if (!got) return false;
    const { structured, saved, flat } = got;
    const cur = cardsOf(container, direct);
    const byId = new Map(cur.map(c => [c.getAttribute('data-card-id'), c]));
    if (flat.length !== cur.length || new Set(flat).size !== flat.length || !flat.every(id => byId.has(id))) return false;
    if (structured) {
      restoreRows(container, saved, byId, direct);
      pruneEmptySplits(container);
      return true;
    }
    // 旧格式: 只有顺序 -> 每个原位置一个注释标记, 按保存顺序放回槽位
    const marks = cur.map(c => {
      const m = document.createComment('card-slot');
      c.parentNode.insertBefore(m, c);
      return m;
    });
    for (let i = 0; i < saved.length; i++) {
      const c = byId.get(saved[i]);
      marks[i].parentNode.insertBefore(c, marks[i]);
    }
    for (const m of marks) removeNode(m);
    return true;
  }

  // ---- 图类卡片 (含 svg/canvas 的折线图/饼图/画布) 的高度拖拽 ----
  // 卡片底边一根横线抓手: 上下拖只改高度 (min-height, 宽度不动); 同一行 (.split) 的
  // 另一张卡跟着行高走 (grid stretch). 高度按页面记在 localStorage:
  // dae.cardHeights.<page> = { cardId: px }. 表类卡片 (列表/表格) 不加抓手.
  const RESIZE_MIN_H = 120;   // 合理的最小高度 (卡片标题行 + 一点图表/图例)

  function heightsKey(orderKey) {
    return 'dae.cardHeights.' + (orderKey ? String(orderKey).split('.').pop() : 'page');
  }

  function readHeights(orderKey) {
    let saved = null;
    try { saved = JSON.parse(localStorage.getItem(heightsKey(orderKey)) || 'null'); } catch (_) {}
    return saved && typeof saved === 'object' ? saved : {};
  }

  function writeHeights(orderKey, map) {
    try { localStorage.setItem(heightsKey(orderKey), JSON.stringify(map)); } catch (_) {}
  }

  function isChartCard(card) {
    return !!(card.querySelector && card.querySelector('svg, canvas'));
  }

  function fireResize() {
    if (typeof global.dispatchEvent !== 'function') return;
    try { global.dispatchEvent(new Event('resize')); } catch (_) {}
  }

  // 拖高度改的是"行"的高度: 卡片在 .split 里就设整行 (grid 容器), 同行的另一张卡
  // 被 stretch 成同样高; 整行的卡就设它自己.
  // .split 只在宽屏才是并排的一行: 窄屏 (minmax 装不下两列) 两张卡上下堆叠,
  // 这时 "行" 就是卡片自己 —— 把高度设在整组上会把两张卡一起压扁.
  function splitIsOneRow(split) {
    const kids = [];
    for (let i = 0; i < split.children.length; i++) {
      const c = split.children[i];
      if (c.getAttribute && c.getAttribute('data-card-id')) kids.push(c);
    }
    if (kids.length < 2) return false;
    const top = rectOf(kids[0]).top;
    for (const k of kids) if (Math.abs(rectOf(k).top - top) > 2) return false;
    return true;
  }

  function resizeTarget(card, container) {
    const row = container && rowOf ? rowOf(card, container) : null;
    if (!row || row === card) return card;
    if (row.classList && row.classList.contains('split')) return splitIsOneRow(row) ? row : card;
    return row;
  }

  // 行被拖高了: 行里的卡 (包括同行的另一张) 都标 card-resized, 让它们的内容
  // 跟着行高缩/裁 —— 否则另一张卡的图表还按原高度画, 会溢出盖住下一行.
  function markRowResized(target, card) {
    const cards = target === card ? [card] : Array.from(target.querySelectorAll('[data-card-id]'));
    for (const c of cards) if (c.classList) c.classList.add('card-resized');
  }

  // 高度随手套到当前布局的单位上:
  //   - .split 并排成一行 (宽屏): 套在整行 (.split) 上, 行高 = 行里各卡记住的高度的
  //     最大值 (窄屏时可能两张卡各拖各的); 行里的卡都标 card-resized 由 stretch 跟随;
  //   - 卡片上下堆叠 (窄屏) 或整行的单卡: 套在卡片自己身上.
  // 每次套之前都把上一次布局留在卡片/.split 上的 height 与 card-resized 清掉:
  // 窗口宽窄一变, 旧的单位就不对了 —— 窄屏留在卡片上的 height 会挡住 stretch
  // (变宽后同一行对不齐, 再拖整行另一张卡也不跟随); 宽屏留在 .split 上的行高在
  // 变窄后会把堆叠的两张卡挤进同一个高度, 内容溢出/盖住下面一行.
  function applyHeights(container, direct, orderKey) {
    const saved = readHeights(orderKey);
    const cards = cardsOf(container, direct);
    for (const card of cards) {
      if (card.style) card.style.height = '';
      if (card.classList) card.classList.remove('card-resized');
    }
    if (!direct && container.children) {
      for (const ch of Array.from(container.children)) {
        if (ch && ch.style && ch.classList && ch.classList.contains('split')) ch.style.height = '';
      }
    }
    const handledRows = new Set();
    for (const card of cards) {
      const h = Number(saved[card.getAttribute('data-card-id')]);
      const target = resizeTarget(card, container);
      if (target === card) {
        if (h > 0) {
          // height 按 border-box 算 = 量到的高度 (否则会多出 padding 那么高);
          // 刷新后仍能往上/往下拖 (下限是 RESIZE_MIN_H, 不是记着的这个高度)
          card.style.boxSizing = 'border-box';
          card.style.height = Math.max(RESIZE_MIN_H, Math.round(h)) + 'px';
          if (card.classList) card.classList.add('card-resized');
        }
        continue;
      }
      if (handledRows.has(target)) continue;
      handledRows.add(target);
      let rowH = 0;
      const rowCards = target.querySelectorAll ? Array.from(target.querySelectorAll('[data-card-id]')) : [];
      for (const c of rowCards) {
        const v = Number(saved[c.getAttribute('data-card-id')]);
        if (v > rowH) rowH = v;
      }
      if (rowH > 0) {
        target.style.boxSizing = 'border-box';
        target.style.height = Math.max(RESIZE_MIN_H, Math.round(rowH)) + 'px';
        markRowResized(target, rowCards[0] || card);
      }
    }
  }

  // 窗口宽窄变化 -> 布局的"行"会变 (并排 <-> 堆叠), 高度要按新布局重套一次.
  // 注册一次全局 resize; 每个 init 过的容器记下 orderKey/direct 供重套使用.
  const layouts = new Map();
  let layoutResizeBound = false;

  function reflowHeights() {
    if (drag || resize) return;   // 拖动/拖高度中: 松手后那一下 resize 会再套
    for (const [container, l] of layouts) applyHeights(container, l.direct, l.orderKey);
  }

  function injectResizeHandle(card, container, orderKey) {
    if (!isChartCard(card)) return;
    if (card.querySelector('[data-card-resize]')) return;
    if (card.classList) card.classList.add('card-resizable');
    const bar = document.createElement('div');
    bar.className = 'card-resize';
    bar.setAttribute('data-card-resize', '');
    bar.addEventListener('pointerdown', (ev) => {
      ev.preventDefault();
      ev.stopPropagation();
      if (ev.pointerType === 'touch') {
        global.addEventListener('touchmove', blockTouchScroll, { passive: false });
        startHold(ev, () => startResize({ pointerId: ev.pointerId, clientY: ev.clientY, button: 0 }, card, orderKey, container));
        return;
      }
      startResize(ev, card, orderKey, container);
    });
    card.appendChild(bar);
  }

  let resize = null;

  function startResize(ev, card, orderKey, container) {
    if (resize) return;
    if (ev.button !== undefined && ev.button !== 0) return;
    const target = resizeTarget(card, container);
    const r0 = rectOf(card);
    const h0 = r0.height;   // 卡片被行 stretch 过: 就是行高
    resize = { card, target, orderKey, id: ev.pointerId, y: ev.clientY, h0, h: h0, top0: r0.top };
    // 卡片没有全局 box-sizing: border-box: 不设置的话高度按 content-box 算,
    // 按下的一瞬间卡片会多出 padding 那么高 (咯噔一下)
    // 用 height (固定) 而不是 min-height: min-height 记的是拖到的值, 下次只能
    // 往大拖、缩不回去.
    target.style.boxSizing = 'border-box';
    target.style.height = Math.round(h0) + 'px';
    markRowResized(target, card);
    global.addEventListener('pointermove', onResizeMove);
    global.addEventListener('pointerup', onResizeEnd);
    global.addEventListener('pointercancel', onResizeEnd);
    global.addEventListener('blur', onResizeEnd);
    global.addEventListener('touchmove', blockTouchScroll, { passive: false });
  }

  function onResizeMove(ev) {
    if (!resize || ev.pointerId !== resize.id) return;
    // 页面总高度变了 (滚动条出现/消失, 滚动位置被夹回) 时卡片在视口里的位置会跳:
    // 用卡片当前的 top 补偿, 让抓手始终贴着指针 (不跟手的问题).
    const top = rectOf(resize.card).top;
    const h = Math.max(RESIZE_MIN_H, Math.round(resize.h0 + (ev.clientY - resize.y) - (top - resize.top0)));
    resize.h = h;
    resize.target.style.height = h + 'px';
    fireResize();   // 图按新高度重画 (页面里的 resize 处理会 debounce)
  }

  function onResizeEnd(ev) {
    if (!resize || (ev && ev.pointerId !== undefined && ev.pointerId !== resize.id)) return;
    const cancelled = !!(ev && (ev.type === 'pointercancel' || ev.type === 'blur'));
    const r = resize;
    resize = null;
    global.removeEventListener('pointermove', onResizeMove);
    global.removeEventListener('pointerup', onResizeEnd);
    global.removeEventListener('pointercancel', onResizeEnd);
    global.removeEventListener('blur', onResizeEnd);
    global.removeEventListener('touchmove', blockTouchScroll);
    if (cancelled) {
      r.target.style.height = Math.round(r.h0) + 'px';
    } else {
      const saved = readHeights(r.orderKey);
      if (r.target !== r.card && r.target.querySelectorAll) {
        // 整行的高度: 行里每张卡都记同一个高度, 变窄成堆叠时两张卡还是同高
        for (const c of Array.from(r.target.querySelectorAll('[data-card-id]'))) {
          saved[c.getAttribute('data-card-id')] = r.h;
        }
      } else {
        saved[r.card.getAttribute('data-card-id')] = r.h;
      }
      writeHeights(r.orderKey, saved);
    }
    fireResize();
  }

  // 调试/修复用: 清掉本面板记住的卡片布局 (顺序/分组) 和高度, 刷新后回到默认.
  // 控制台里跑 CARDS.forget() 或全局的 resetCards() 即可 (返回删掉的 key).
  let lastOrderKey = '';

  function forget() {
    const orderKey = lastOrderKey;
    const removed = [];
    try {
      if (orderKey) {
        localStorage.removeItem(orderKey);
        removed.push(orderKey);
      }
      const hk = heightsKey(orderKey);
      localStorage.removeItem(hk);
      removed.push(hk);
    } catch (_) {}
    return removed;
  }

  // 页面上的"重置布局"按钮: 清掉本面板记住的布局/高度并刷新页面
  function bindResetButtons() {
    if (!document || !document.querySelectorAll) return;
    for (const b of document.querySelectorAll('[data-reset-cards]')) {
      if (b.getAttribute && b.getAttribute('data-reset-bound')) continue;
      if (b.setAttribute) b.setAttribute('data-reset-bound', '1');
      b.addEventListener('click', () => { if (typeof global.resetCards === 'function') global.resetCards(); });
    }
  }

  function init(opts) {
    const o = opts || {};
    if (!document || !document.querySelector) return null;
    const container = typeof o.container === 'string' ? document.querySelector(o.container) : o.container;
    if (!container) return null;
    const orderKey = o.orderKey || '';
    lastOrderKey = orderKey;
    const direct = !!o.direct;
    bindResetButtons();
    injectHandles(container, orderKey, o.title, direct);
    restore(container, orderKey, direct);
    pruneEmptySplits(container);
    applyHeights(container, direct, orderKey);
    layouts.set(container, { orderKey, direct });
    if (!layoutResizeBound && typeof global.addEventListener === 'function') {
      layoutResizeBound = true;
      global.addEventListener('resize', reflowHeights);
    }
    return {
      ids: () => cardsOf(container, direct).map(c => c.getAttribute('data-card-id')),
      rows: () => layoutOf(container, direct),
      swap,
      save: () => save(container, orderKey, direct),
      restore: () => restore(container, orderKey, direct),
    };
  }

  global.CARDS = { init, swap, edgeScrollDelta, dragging: () => !!drag, forget };
  // 控制台里直接 resetCards(): 清掉本面板记住的布局/高度并刷新页面 (页面里的 DOM
  // 顺序不会自己变, 刷新后才回到源码里的默认顺序).
  global.resetCards = () => {
    const removed = forget();
    try { if (global.location && global.location.reload) global.location.reload(); } catch (_) {}
    return removed;
  };
})(window);
