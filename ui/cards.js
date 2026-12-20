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

  // 被拖卡片的中心是否还在它原来的槽位里 (回到原位 = 没有目标 = 松手放回)
  function inHome(home, rect) {
    const cx = (rect.left + rect.right) / 2, cy = (rect.top + rect.bottom) / 2;
    return cx >= home.left && cx <= home.right && cy >= home.top && cy <= home.bottom;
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
    const delta = edgeScrollDelta(drag.py, global.innerHeight || 0);
    if (delta && typeof global.scrollBy === 'function') {
      global.scrollBy(0, delta);
      detectTarget();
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
    if (!drag) global.removeEventListener('touchmove', blockTouchScroll);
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

  function startHold(ev, card, grip, container, orderKey, direct) {
    cancelHold();
    const h = { id: ev.pointerId, x: ev.clientX, y: ev.clientY, timer: 0 };
    hold = h;
    h.timer = setTimeout(() => {
      if (hold !== h) return;
      const id = h.id, x = h.x, y = h.y;
      cancelHold();
      startDrag({ pointerId: id, clientX: x, clientY: y, button: 0 }, card, grip, container, orderKey, direct);
    }, HOLD_MS);
    global.addEventListener('pointermove', onHoldMove);
    global.addEventListener('pointerup', onHoldEnd);
    global.addEventListener('pointercancel', onHoldEnd);
    global.addEventListener('blur', onHoldEnd);
  }

  // 拖动期间 (长按之后) 挡住 touchmove 的默认滚动: touch-action 是 pan-y, 不挡的话
  // 手指一动浏览器就把手势接管去滚页面 (pointercancel), 卡片拖一半就断.
  function blockTouchScroll(ev) {
    if (drag && ev.cancelable) ev.preventDefault();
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
          startHold(ev, card, grip, container, orderKey, direct);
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

  function init(opts) {
    const o = opts || {};
    if (!document || !document.querySelector) return null;
    const container = typeof o.container === 'string' ? document.querySelector(o.container) : o.container;
    if (!container) return null;
    const orderKey = o.orderKey || '';
    const direct = !!o.direct;
    injectHandles(container, orderKey, o.title, direct);
    restore(container, orderKey, direct);
    pruneEmptySplits(container);
    return {
      ids: () => cardsOf(container, direct).map(c => c.getAttribute('data-card-id')),
      rows: () => layoutOf(container, direct),
      swap,
      save: () => save(container, orderKey, direct),
      restore: () => restore(container, orderKey, direct),
    };
  }

  global.CARDS = { init, swap, edgeScrollDelta, dragging: () => !!drag };
})(window);
