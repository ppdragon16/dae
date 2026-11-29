// SPDX-License-Identifier: AGPL-3.0-only
//
// 面板 i18n: 中文是源语言, 英文是译文. 单个文件 (词典 + 逻辑), 同步加载.
//
// 语言解析顺序 (最高优先在前):
//   1. ?lang=zh|en     -- 只影响本次浏览, 不写 localStorage
//   2. localStorage['dae.lang']
//   3. navigator.languages (zh* -> zh, en* -> en)
//   4. zh
//
// 两种用法:
//   - 静态文案: 元素加 data-i18n="key", 由 applyI18n() 一次性替换 textContent.
//     需要翻译的属性用 data-i18n-placeholder / data-i18n-title.
//   - 动态文案: render 函数里直接调用 t('key', {n: 1}).
// 动态容器 (表格/日志/编辑框) 会被打上 data-no-i18n, applyI18n 整棵跳过,
// 避免日志原文或用户数据被误翻译.
(function (global) {
  'use strict';

  var ZH = {
    // ---- 通用 ----
    'common.save': '保存',
    'common.refresh': '刷新',
    'common.follow': '跟随',
    'common.close': '关闭',
    'common.ready': '准备就绪',
    'common.loading': '加载中...',
    'common.noData': '没有匹配的数据',
    'common.loadFailed': '加载失败',
    'common.emptyContent': '内容不能为空',
    'theme.auto': '跟随系统',
    'theme.light': '浅色',
    'theme.dark': '深色',

    // ---- 总览页 ----
    'nav.overview': '总览',
    'nav.label': '面板导航',
    'status.checking': '检查中…',
    'status.connected': '已连接',
    'status.needToken': '未登录（进入页面时输入 token）',
    'status.apiError': 'API 异常 HTTP {status}',
    'status.unreachable': 'API 不可达',
    'footer.apiUnreachable': 'API 不可达: {msg}',

    'action.restart': 'restart',
    'action.restarting': 'restarting…',
    'action.restartSent': 'restart 已发出, 等待重连…',
    'action.restartConfirm': '重启 dae 服务？（现有连接会断开）',

    'live.memory': '内存',
    'live.trends': '趋势',
    'pie.title': '出站流量',
    'range.title': '时间范围',
    'range.label': '最近 {range}',
    'dns.title': 'DNS 缓存',
    'pie.total': '上下行合计',
    'range.10m': '10 分钟',
    'range.1h': '1 小时',
    'range.6h': '6 小时',
    'pie.other': '其他',
    'pie.empty': '还没有流量',
    'live.trendMemory': '内存',
    'live.trendConn': '连接',
    'live.trendTraffic': '流量',
    'status.startedAt': '启动于 {time}',
    'live.connections': '连接',
    'live.total': '累计',
    'live.heap': 'heap',
    'live.buffer': 'buffer',
    'live.limit': 'limit',

    'tile.log.name': '日志',
    'tile.logRaw.name': '原始日志',
    'tile.conn.name': '连接',
    'tile.traffic.name': '流量',
    'tile.dialer.name': '拨号器',
    'tile.buffer.name': '缓冲池',
    'tile.conf.name': '配置',
    'tile.redir.name': '映射',
    'tile.pri.name': '优先级',
    'tile.static.name': '静态 DNS',

    // ---- 配置页 ----
    'conf.files': '配置文件',
    'conf.filesSummary': '{files} 个文件 · {included} 个参与合并',
    'conf.loadingFiles': '正在读取配置文件列表...',
    'conf.loadFilesFailed': '读取文件列表失败',
    'conf.editor': '编辑区域',
    'conf.tag.entry': '入口',
    'conf.tag.unused': '未启用',
    'conf.stats': '{chars} 字符 · {lines} 行',
    'conf.loadingFile': '正在加载 {name}...',
    'conf.loaded': '已加载 {name}：{chars} 字符 / {lines} 行',
    'conf.loadFileFailed': '加载 {name} 失败: {msg}',
    'conf.noFile': '还没有选择要保存的文件',
    'conf.saving': '正在保存 {name}...',
    'conf.saved': '已保存 {name}（服务端已校验并备份为 .bak）',
    'conf.saveFailed': '保存失败: {msg}',
    'conf.placeholder': '在此输入或编辑 config.dae 内容...',

    // ---- 日志页 ----
    'log.matched': '服务端匹配 {n} 条',
    'log.matchedLoaded': '服务端匹配 {total} 条 · 已加载最近 {loaded} 条',
    'log.searchPlaceholder': '搜索 time / src / dst / dialer…',
    'log.perPage': '每页',
    'log.showing': '显示 {from}-{to} 条，共 {total} 条',
    'log.loading': '正在加载数据…',
    'log.fetchFailed': '获取数据失败: {msg}',
    'log.parseFailed': '处理数据失败: {msg}',
    'log.dataEmpty': '数据为空',
    'log.lookup.pending': '正在查询...',
    'log.lookup.notFound': '未找到域名信息',
    'log.lookup.failed': '查询失败: {msg}',
    'log.lookup.title': '域名信息 ({n})',
    'log.lookup.hint': '点击查询此 IP 对应的域名信息',
    'log.rawLink': 'raw 全量',
    'log.followTitle': '开：每 5 秒取一次新日志，停在最新一页',
    'log.rawLinkTitle': '全量 raw log（支持正则 find）',

    // ---- 原始日志页 ----
    'raw.findPlaceholder': 'find（支持正则）…',
    'raw.prev': '上一个',
    'raw.next': '下一个',
    'raw.prevTitle': '上一个 (Shift+Enter)',
    'raw.nextTitle': '下一个 (Enter)',
    'raw.filter': 'filter',
    'raw.followTitle': '开：每 2 秒追加新行并滚到底部',
    'raw.filterTitle': '开：只显示匹配行；关：高亮匹配文字',
    'raw.reload': '重新加载',
    'raw.loading': '正在加载日志…',
    'raw.loadFailed': '加载失败: {msg}',
    'raw.invalidRegex': '正则无效',
    'raw.lines': '{n} 行',
    'raw.matches': '{pos}/{total} 处 · {lines} 行',

    // ---- 连接页 ----
    'conn.searchPlaceholder': '过滤: 域名 / IP / 出口 / 拨号器 / tcp·udp…',
    'conn.showing': '显示 {shown} / 共 {total} 条',
    'conn.closeAll': '关闭全部',
    'conn.closeFiltered': '关闭筛选 ({n})',
    'conn.scopeFiltered': '筛选出的 {n} 条连接（关键字 "{q}"）',
    'conn.scopeAll': '全部 {n} 条连接',
    'conn.confirmClose': '关闭{scope}？',
    'conn.closed': '已关闭 {n} 条',
    'conn.closedFailed': '，{n} 条未能关闭',
    'conn.loadFailed': '无法加载连接表: {msg}',
    'conn.col.network': '网络',
    'conn.col.src': '来源',
    'conn.col.dst': '目标',
    'conn.col.outbound': '出口',
    'conn.col.dialer': '拨号器',
    'conn.col.age': '时长',

    // ---- 流量页 ----
    'traffic.up': '↑ 上行',
    'traffic.down': '↓ 下行',
    'traffic.hint': '最近 {n} 秒 · 1s 采样 · 纵轴自动缩放',
    'traffic.totals': '累计 ↑ {up}   ↓ {down}（自进程启动）',
    'traffic.fetchFailed': '读取失败: {msg}',
    'traffic.historyTitle': '流量趋势',
    'traffic.rateHint': '每个点 = 该采样间隔内的平均速率（字节/秒）',
    'trend.toggleHint': '点击隐藏/显示这条线',
    'conn.trendTitle': '连接数趋势',
    'conn.all': '全部',
    'traffic.byDialer': '按 dialer 排行',
    'traffic.rankEmpty': '该窗口内没有流量',

    // ---- 拨号器页 ----
    'dialer.loading': '加载中...',
    'dialer.noData': '没有 dialer 数据',
    'dialer.loadFailed': '无法加载 dialer 数据: {msg}',
    'dialer.condTitle': '条件优先级: {p}',
    'dialer.selectedTitle': '当前选中: {nets}',
    'dialer.trendTitle': '时延趋势',
    'dialer.trendHint': '点击表格行查看该 dialer 的时延趋势（最多 4 条）',
    'dialer.trendNote': '当前时延（current）随时间的变化',
    'dialer.trendNoData': '该窗口内还没有采样数据',
    'dialer.trendRemove': '点击从图中移除',

    // ---- 缓冲池页 ----
    'buffer.retained': 'Retained（当前驻留）',
    'buffer.memory': '内存',
    'buffer.split': '中转池 {userspace} · QUIC 池 {quic}',
    'buffer.total': '总计',
    'buffer.ringPoolHit': 'ring 命中 {ring} · pool 命中 {pool}',
    'buffer.transit': '中转缓冲池（按字节档位）',
    'buffer.quic': 'QUIC 缓冲池',
    'buffer.loadFailed': '无法加载缓冲统计: {msg}',
    'buffer.col.class': '档位',
    'buffer.col.name': '名称',
    'buffer.col.ringHit': 'ring命中',
    'buffer.col.poolHit': 'pool命中',
    'buffer.col.hit': '命中',
    'buffer.col.alloc': 'alloc',
    'buffer.col.occupancy': '占用',
    'buffer.col.resident': '驻留',
    'buffer.col.max': '上限',
    'buffer.col.demoted': '降级',
    'buffer.col.bytes': '字节',

    // ---- 优先级页 ----
    'pri.saved': '✅ 已保存',
    'pri.savedPersisted': '✅ 已保存，并写回配置文件 {file}（该行覆盖 {n} 个 dialer）',
    'pri.savedRuntimeOnly': '⚠️ 运行时已更新，但写回配置失败: {err}',
    'pri.persist': '写回配置',
    'pri.specHint': '配置格式，如 0 或 0,2(,300ms)',
    'pri.unsetPlaceholder': '未设置（默认 0）',
    'persist.stale': '配置文件在面板打开后已被修改，已取消写回（只改运行时请取消勾选“写回配置”）。刷新页面可重新载入最新配置。',
    'persist.unavailable': '无法读取配置快照，已取消写回（{err}）。只改运行时请取消勾选“写回配置”。',
    'pri.currentTitle': '当前生效优先级（按条件规则与延迟解算）',
    'pri.save': '保存',
    'pri.noGroup': '没有可编辑的出口组',
    'pri.loadFailed': '无法加载优先级: {msg}',

    // ---- 重定向页 ----
    'redir.saved': '✅ 已保存',
    'redir.savedPersisted': '✅ 已保存，并写回配置文件 {file}',
    'redir.savedRuntimeOnly': '⚠️ 运行时已更新，但写回配置失败: {err}',
    'redir.empty': '当前没有任何 outbound 重定向',
    'redir.save': '保存',

    'static.save': '保存',
    'static.new': '新建条目',
    'static.create': '新增',
    'static.name': '名称',
    'static.persist': '写回配置',
    'static.needName': '请填写条目名称',
    'static.needPersist': '新增条目必须先写回配置（运行时表在解析配置时建立）',
    'static.created': '✅ 已新增 {name} 并写回 {file}，dns 已重新加载',
    'static.createdNoDns': '⚠️ 已写回 {file}，但 dns 重载失败: {err}',
    'static.savedPersisted': '✅ 已保存 {name} 并写回 {file}',
    'static.savedRuntimeOnly': '⚠️ 运行时已更新，但写回配置失败: {err}',
    'static.clear': '清空记录',
    'static.saved': '✅ 已保存 {name}',
    'static.cleared': '已清空 {name} 的记录（条目保留）',
    'static.saveFailed': '保存失败: {msg}',
    'static.confirmClear': '清空 {name} 的所有记录？（条目本身保留，只是不再返回记录）',
    'static.empty': '还没有静态 DNS 条目',
    'static.loadFailed': '无法加载静态条目: {msg}',
    'static.hint': '这里只能修改配置 dns.static 中已声明的条目；新增条目请编辑配置后执行 dae update dns。多个值用逗号或空格分隔，TTL 为 0 表示沿用原值。',
    'redir.loadFailed': '无法加载重定向: {msg}'
  };

  var EN = {
    'common.save': 'Save',
    'common.refresh': 'Refresh',
    'common.follow': 'follow',
    'common.close': 'Close',
    'common.ready': 'Ready',
    'common.loading': 'Loading...',
    'common.loadFailed': 'Load failed',
    'common.noData': 'No matching data',
    'common.emptyContent': 'Content must not be empty',
    'theme.auto': 'follow system',
    'theme.light': 'light',
    'theme.dark': 'dark',

    'nav.overview': 'Overview',
    'nav.label': 'Dashboard sections',
    'status.checking': 'Checking…',
    'status.connected': 'Connected',
    'status.needToken': 'Not signed in (enter a token on a page)',
    'status.apiError': 'API error HTTP {status}',
    'status.unreachable': 'API unreachable',
    'footer.apiUnreachable': 'API unreachable: {msg}',

    'action.restart': 'restart',
    'action.restarting': 'restarting…',
    'action.restartSent': 'restart requested, waiting to reconnect…',
    'action.restartConfirm': 'Restart the dae service? Existing connections will drop.',

    'live.memory': 'Memory',
    'live.trends': 'Trends',
    'pie.title': 'Outbound traffic',
    'range.title': 'Range',
    'range.label': 'last {range}',
    'dns.title': 'DNS cache',
    'pie.total': 'up+down',
    'range.10m': '10 min',
    'range.1h': 'hour',
    'range.6h': '6 hours',
    'pie.other': 'other',
    'pie.empty': 'no traffic yet',
    'live.trendMemory': 'Memory',
    'live.trendConn': 'Connections',
    'live.trendTraffic': 'Traffic',
    'status.startedAt': 'started {time}',
    'live.connections': 'Connections',
    'live.total': 'Total',
    'live.heap': 'heap',
    'live.buffer': 'buffer',
    'live.limit': 'limit',

    'tile.log.name': 'Log',
    'tile.logRaw.name': 'Raw log',
    'tile.conn.name': 'Connections',
    'tile.traffic.name': 'Traffic',
    'tile.dialer.name': 'Dialers',
    'tile.buffer.name': 'Buffer pools',
    'tile.conf.name': 'Config',
    'tile.redir.name': 'Redirects',
    'tile.pri.name': 'Priorities',
    'tile.static.name': 'Static DNS',

    'conf.files': 'Config files',
    'conf.filesSummary': '{files} files · {included} merged',
    'conf.loadingFiles': 'Reading the file list...',
    'conf.loadFilesFailed': 'Failed to read the file list',
    'conf.editor': 'Editor',
    'conf.tag.entry': 'entry',
    'conf.tag.unused': 'unused',
    'conf.stats': '{chars} chars · {lines} lines',
    'conf.loadingFile': 'Loading {name}...',
    'conf.loaded': 'Loaded {name}: {chars} chars / {lines} lines',
    'conf.loadFileFailed': 'Failed to load {name}: {msg}',
    'conf.noFile': 'No file selected to save',
    'conf.saving': 'Saving {name}...',
    'conf.saved': 'Saved {name} (validated server-side, previous version kept as .bak)',
    'conf.saveFailed': 'Save failed: {msg}',
    'conf.placeholder': 'Edit config.dae here...',

    'log.matched': '{n} lines matched on the server',
    'log.matchedLoaded': '{total} matched · newest {loaded} loaded',
    'log.searchPlaceholder': 'Search time / src / dst / dialer…',
    'log.perPage': 'Per page',
    'log.showing': 'Showing {from}-{to} of {total}',
    'log.loading': 'Loading…',
    'log.fetchFailed': 'Fetch failed: {msg}',
    'log.parseFailed': 'Parsing failed: {msg}',
    'log.dataEmpty': 'No data',
    'log.lookup.pending': 'Looking up...',
    'log.lookup.notFound': 'No domain information found',
    'log.lookup.failed': 'Lookup failed: {msg}',
    'log.lookup.title': 'Domains ({n})',
    'log.lookup.hint': 'Click to look up the domains seen for this IP',
    'log.rawLink': 'raw',
    'log.followTitle': 'on: fetch new lines every 5s and stay on the newest page',
    'log.rawLinkTitle': 'Whole raw log (regex find)',

    'raw.findPlaceholder': 'find (regex supported)…',
    'raw.prev': 'Prev',
    'raw.next': 'Next',
    'raw.prevTitle': 'Previous match (Shift+Enter)',
    'raw.nextTitle': 'Next match (Enter)',
    'raw.filter': 'filter',
    'raw.followTitle': 'on: append new lines every 2s and scroll to the bottom',
    'raw.filterTitle': 'On: matching lines only. Off: highlight matches.',
    'raw.reload': 'Reload',
    'raw.loading': 'Loading the log…',
    'raw.loadFailed': 'Load failed: {msg}',
    'raw.invalidRegex': 'Invalid regex',
    'raw.lines': '{n} lines',
    'raw.matches': '{pos}/{total} matches · {lines} lines',

    'conn.searchPlaceholder': 'Filter: domain / IP / outbound / dialer / tcp·udp…',
    'conn.showing': 'Showing {shown} of {total}',
    'conn.closeAll': 'Close all',
    'conn.closeFiltered': 'Close filtered ({n})',
    'conn.scopeFiltered': 'the {n} filtered connections (keyword "{q}")',
    'conn.scopeAll': 'all {n} connections',
    'conn.confirmClose': 'Close {scope}?',
    'conn.closed': 'Closed {n}',
    'conn.closedFailed': ', {n} could not be closed',
    'conn.loadFailed': 'Cannot load the connection table: {msg}',
    'conn.col.network': 'net',
    'conn.col.src': 'source',
    'conn.col.dst': 'destination',
    'conn.col.outbound': 'outbound',
    'conn.col.dialer': 'dialer',
    'conn.col.age': 'age',

    'traffic.up': '↑ Up',
    'traffic.down': '↓ Down',
    'traffic.hint': 'Last {n}s · 1s sampling · auto-scaled',
    'traffic.totals': 'Total ↑ {up}   ↓ {down} (since start)',
    'traffic.fetchFailed': 'Fetch failed: {msg}',
    'traffic.historyTitle': 'Traffic trend',
    'traffic.rateHint': 'each point = average rate over that sampling interval (bytes/s)',
    'trend.toggleHint': 'click to show/hide this line',
    'conn.trendTitle': 'Connections trend',
    'conn.all': 'all',
    'traffic.byDialer': 'By dialer',
    'traffic.rankEmpty': 'no traffic in this window',

    'dialer.loading': 'Loading...',
    'dialer.noData': 'No dialer data',
    'dialer.loadFailed': 'Cannot load dialer data: {msg}',
    'dialer.condTitle': 'Conditional priority: {p}',
    'dialer.selectedTitle': 'Selected for: {nets}',
    'dialer.trendTitle': 'Latency trend',
    'dialer.trendHint': 'Click a table row to plot its latency (up to 4)',
    'dialer.trendNote': 'current latency over time',
    'dialer.trendNoData': 'no samples in this window yet',
    'dialer.trendRemove': 'click to remove from the chart',

    'buffer.retained': 'Retained (currently held)',
    'buffer.memory': 'Memory',
    'buffer.split': 'Relay pool {userspace} · QUIC pool {quic}',
    'buffer.total': 'Total',
    'buffer.ringPoolHit': 'ring hits {ring} · pool hits {pool}',
    'buffer.transit': 'Relay buffer pool (by size class)',
    'buffer.quic': 'QUIC buffer pools',
    'buffer.loadFailed': 'Cannot load buffer statistics: {msg}',
    'buffer.col.class': 'class',
    'buffer.col.name': 'name',
    'buffer.col.ringHit': 'ring hit',
    'buffer.col.poolHit': 'pool hit',
    'buffer.col.hit': 'hit',
    'buffer.col.alloc': 'alloc',
    'buffer.col.occupancy': 'in use',
    'buffer.col.resident': 'resident',
    'buffer.col.max': 'max',
    'buffer.col.demoted': 'demoted',
    'buffer.col.bytes': 'bytes',

    'pri.saved': '✅ Saved',
    'pri.savedPersisted': '✅ Saved and written back to {file} (that line covers {n} dialers)',
    'pri.savedRuntimeOnly': '⚠️ Applied at runtime, but writing the config failed: {err}',
    'pri.persist': 'write config',
    'pri.specHint': 'Config syntax, e.g. 0 or 0,2(,300ms)',
    'pri.unsetPlaceholder': 'not set (default 0)',
    'persist.stale': 'The config changed since this panel was opened, so write-back was cancelled (uncheck "write config" to change only the runtime). Reload the page to pick up the new config.',
    'persist.unavailable': 'Could not read the config snapshot, so write-back was cancelled ({err}). Uncheck "write config" to change only the runtime.',
    'pri.currentTitle': 'Effective priority after conditional rules and latency',
    'pri.save': 'Save',
    'pri.noGroup': 'No editable outbound groups',
    'pri.loadFailed': 'Cannot load priorities: {msg}',

    'redir.saved': '✅ Saved',
    'redir.savedPersisted': '✅ Saved and written back to {file}',
    'redir.savedRuntimeOnly': '⚠️ Applied at runtime, but writing the config failed: {err}',
    'redir.empty': 'No outbound redirects configured',
    'redir.save': 'Save',

    'static.save': 'Save',
    'static.new': 'New entry',
    'static.create': 'Add',
    'static.name': 'name',
    'static.persist': 'write config',
    'static.needName': 'Give the entry a name',
    'static.needPersist': 'Creating an entry requires writing the config (the runtime table is built at parse time)',
    'static.created': '✅ Added {name} and wrote {file}; dns reloaded',
    'static.createdNoDns': '⚠️ Wrote {file}, but the dns reload failed: {err}',
    'static.savedPersisted': '✅ Saved {name} and wrote {file}',
    'static.savedRuntimeOnly': '⚠️ Applied at runtime, but writing the config failed: {err}',
    'static.clear': 'Clear records',
    'static.saved': '✅ Saved {name}',
    'static.cleared': 'Cleared the records of {name} (the entry stays)',
    'static.saveFailed': 'Save failed: {msg}',
    'static.confirmClear': 'Clear every record of {name}? The entry itself stays, it just stops returning records.',
    'static.empty': 'No static DNS entries yet',
    'static.loadFailed': 'Cannot load static entries: {msg}',
    'static.hint': 'Only entries declared under dns.static in the config can be edited here; add new ones in the config and run dae update dns. Separate multiple values with commas or spaces; a TTL of 0 keeps the current one.',
    'redir.loadFailed': 'Cannot load redirects: {msg}'
  };

  var DICT = { zh: ZH, en: EN };
  var SUPPORTED = ['zh', 'en'];
  var SOURCE = 'zh';

  function normalize(v) {
    if (!v) return null;
    v = String(v).toLowerCase();
    if (v.indexOf('zh') === 0) return 'zh';
    if (v.indexOf('en') === 0) return 'en';
    return null;
  }

  function fromQuery() {
    try {
      return normalize(new URLSearchParams(location.search).get('lang'));
    } catch (_) {
      return null;
    }
  }

  function fromStorage() {
    try {
      var v = localStorage.getItem('dae.lang');
      return SUPPORTED.indexOf(v) >= 0 ? v : null;
    } catch (_) {
      return null;
    }
  }

  function fromNavigator() {
    var langs = navigator.languages || [navigator.language || ''];
    for (var i = 0; i < langs.length; i++) {
      var n = normalize(langs[i]);
      if (n) return n;
    }
    return null;
  }

  var queryLang = fromQuery();      // ?lang= 只影响本次浏览
  var lang = queryLang || fromStorage() || fromNavigator() || SOURCE;

  function interpolate(text, vars) {
    if (!vars) return text;
    return text.replace(/\{(\w+)\}/g, function (m, name) {
      return Object.prototype.hasOwnProperty.call(vars, name) ? String(vars[name]) : m;
    });
  }

  // t(): 查表 -> 回退源语言 -> 回退 key 本身 (后者说明漏了词条)
  function t(key, vars) {
    var table = DICT[lang] || DICT[SOURCE];
    var text = table[key];
    if (text === undefined) text = DICT[SOURCE][key];
    if (text === undefined) return key;
    return interpolate(text, vars);
  }

  // 静态文案替换: 只处理带 data-i18n* 的元素, 并跳过 data-no-i18n 子树.
  function applyI18n(root) {
    root = root || document;
    var nodes = root.querySelectorAll('[data-i18n],[data-i18n-placeholder],[data-i18n-title]');
    for (var i = 0; i < nodes.length; i++) {
      var el = nodes[i];
      if (el.closest('[data-no-i18n]')) continue;
      if (el.hasAttribute('data-i18n')) {
        el.textContent = t(el.getAttribute('data-i18n'));
      }
      var ph = el.getAttribute('data-i18n-placeholder');
      if (ph) el.setAttribute('placeholder', t(ph));
      var ti = el.getAttribute('data-i18n-title');
      if (ti) el.setAttribute('title', t(ti));
    }
    var html = document.documentElement;
    if (html) html.setAttribute('lang', lang === 'zh' ? 'zh-CN' : 'en');
    document.documentElement.classList.add('i18n-ready');
  }

  // setLang(): 显式选择, 写 localStorage 并清掉 URL 里的 ?lang= (那只是临时视图)
  function setLang(next) {
    if (SUPPORTED.indexOf(next) < 0) return lang;
    lang = next;
    try { localStorage.setItem('dae.lang', next); } catch (_) {}
    if (queryLang) {
      try {
        var url = new URL(location.href);
        url.searchParams.delete('lang');
        history.replaceState(null, '', url.pathname + url.search + url.hash);
      } catch (_) {}
      queryLang = null;
    }
    applyI18n(document);
    return lang;
  }

  global.I18N = {
    get lang() { return lang; },
    // ?lang= 存在时, 页面跳转要带着它, 否则子页面会掉回 localStorage
    get queryLang() { return queryLang; },
    supported: SUPPORTED,
    t: t,
    apply: applyI18n,
    setLang: setLang,
    // 给磁贴等链接用: 保留/附加 ?lang=
    withLang: function (href) {
      if (!queryLang) return href;
      return href + (href.indexOf('?') >= 0 ? '&' : '?') + 'lang=' + queryLang;
    }
  };
  global.t = t; // 页面里少写一个前缀

  // 尽早设置 <html lang>, 减少英文用户看到中文首屏的时间
  try {
    document.documentElement.setAttribute('lang', lang === 'zh' ? 'zh-CN' : 'en');
  } catch (_) {}
})(window);
