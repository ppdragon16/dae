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
    'common.fullText': '全文',
    'common.loading': '加载中...',
    'common.noData': '没有匹配的数据',
    'common.loadFailed': '加载失败',
    'common.emptyContent': '内容不能为空',
    'theme.auto': '跟随系统',
    'theme.light': '浅色',
    'theme.dark': '深色',

    // ---- 总览页 ----
    'nav.overview': '总览',
    'title.overview': '总览 · dae',
    'title.conf': '配置 · dae',
    'title.log': '日志 · dae',
    'title.dns': 'DNS · dae',
    'title.dialer': '拨号器 · dae',
    'title.traffic': '流量 · dae',
    'title.conn': '连接 · dae',
    'title.buffer': '缓冲池 · dae',
    'nav.logBlocked': '日志解析页没有内容: 需要 global.log_level 为 info（或更详细）',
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
    'action.apiRestartSent': 'API 更新已发出, 等待重连…',
    'action.smartUpdateSent': '更新已发出, 等待重连…',
    'cmd.menu': '命令',
    'cmd.running': '执行中…',
    'cmd.failed': '失败: {msg}',

    'live.memory': '内存',
    'live.outbounds': '出口',
    'live.outboundTitle': '选中: {dialer}（{net}）',
    'live.outLatencyTitle': '出口时延',
    'live.noSelection': '没有选中的 dialer',
    'live.outBroken': '故障',
    'live.outBrokenTitle': '没有可用的 dialer: {names}',
    'pie.title': '出站流量',
    'range.title': '时间范围',
    'range.label': '最近 {range}',
    'range.5m': '5 分钟',
    'range.15m': '15 分钟',
    'range.30m': '30 分钟',
    'range.1h': '1 小时',
    'range.3h': '3 小时',
    'range.6h': '6 小时',
    'range.12h': '12 小时',
    'range.24h': '24 小时',
    'range.48h': '48 小时',
    'pie.other': '其他',
    'pie.empty': '还没有流量',
    'pie.connTitle': '活动连接',
    'pie.connNow': '当前',
    'pie.connEmpty': '还没有连接',
    'live.trendMemory': '内存趋势',
    'live.trendConn': '连接趋势',
    'live.trendTraffic': '流量趋势',
    'status.startedAt': '启动于 {time}',
    'live.connections': '连接',
    'live.total': '累计',
    'live.heap': 'heap',
    'live.limit': 'limit',

    'tile.log.name': '日志',
    'tile.conn.name': '连接',
    'tile.traffic.name': '流量',
    'tile.dns.name': 'DNS',
    'tile.dialer.name': '拨号器',
    'tile.buffer.name': '缓冲池',
    'tile.conf.name': '配置',
    'tile.redir.name': '映射',
    'tile.static.name': '静态 DNS',

    // ---- 配置页 ----
    'conf.files': '配置文件',
    'conf.filesSummary': '{files} 个文件 · {included} 个参与合并',
    'conf.loadingFiles': '正在读取配置文件列表...',
    'conf.loadFilesFailed': '读取文件列表失败',
    'conf.editor': '编辑区域',
    'conf.tag.entry': '入口',
    'conf.tag.unused': '未启用',
    'conf.state.ready': '就绪',
    'conf.state.busy': '处理中',
    'conf.state.saved': '已保存',
    'conf.state.failed': '失败',
    'conf.state.warn': '注意',
    'conf.loadingFile': '正在加载 {name}...',
    'conf.loaded': '已加载 {name}',
    'conf.loadFileFailed': '加载 {name} 失败: {msg}',
    'conf.noFile': '还没有选择要保存的文件',
    'conf.saving': '正在保存 {name}...',
    'conf.saved': '已保存 {name}（服务端已校验并备份为 .bak）',
    'conf.saveFailed': '保存失败: {msg}',
    'conf.placeholder': '在此输入或编辑 config.dae 内容...',

    // ---- 日志页 ----
    'log.matched': '服务端匹配 {n} 条',
    'log.matchedLoaded': '服务端匹配 {total} 条 · 已加载最近 {loaded} 条',
    'log.searchPlaceholder': '搜索 time / src / dst / dialer / 设备名 / MAC…',
    'log.perPage': '每页',
    'log.modeTable': '表格',
    'log.modeRaw': 'raw',
    'log.showing': '显示 {from}-{to} 条，共 {total} 条',
    'log.loading': '正在加载数据…',
    'log.fetchFailed': '获取数据失败: {msg}',
    'log.parseFailed': '处理数据失败: {msg}',
    'log.dataEmpty': '数据为空',
    'log.lookup.pending': '正在查询...',
    'log.lookup.notFound': '未找到域名信息',
    'log.lookup.failed': '查询失败: {msg}',
    'log.lookup.title': '域名信息 ({n})',
    'log.bubble.domain': '域名',
    'log.bubble.ip': 'IP',
    'log.bubble.mac': 'MAC',
    'log.bubble.name': '名字',
    'log.bubble.unknown': '未解析',
    'log.followTitle': '开：每 5 秒取一次新日志，停在最新一页',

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
    'raw.rendering': '正在渲染 {done} / {total} 行…',
    'raw.largeConfirm': '日志文件 {size}，加载会消耗较多流量（手机流量也走这里），继续吗？',
    'raw.largeSkipped': '日志 {size}，已跳过加载；点"重新加载"可以再来一次。',
    'raw.metaCount': '{n} 行',
    'raw.loading': '正在加载日志…',
    'raw.loadFailed': '加载失败: {msg}',
    'raw.invalidRegex': '正则无效',
    'raw.matches': '{pos}/{total} 处 · {lines} 行',

    // ---- 连接页 ----
    'conn.searchPlaceholder': '过滤: 域名 / IP / 设备名 / MAC / 出口 / 拨号器…（空格分隔多个关键字 = 且）',
    'conn.showClosed': '显示已关闭',
    'conn.closedAgo': '已关闭 {t}',
    'conn.closedCount': '{n} 条已关闭',
    'conn.showing': '显示 {shown} / 共 {total} 条',
    'conn.closeAll': '关闭全部',
    'conn.closeFiltered': '关闭筛选 ({n})',
    'conn.scopeFiltered': '筛选出的 {n} 条连接（关键字 "{q}"）',
    'conn.scopeAll': '全部 {n} 条连接',
    'conn.confirmClose': '关闭{scope}？',
    'conn.closed': '已关闭 {n} 条',
    'conn.closedFailed': '，{n} 条未能关闭',
    'conn.loadFailed': '无法加载连接表: {msg}',
    'card.resetLayout': '重置布局',
    'card.dragTitle': '拖动调整卡片顺序',
    'conn.col.network': '网络',
    'conn.col.src': '来源',
    'conn.col.dst': '目标',
    'conn.col.outbound': '出口',
    'conn.col.dialer': '拨号器',
    'conn.col.actions': '操作',
    'conn.closeOneTitle': '关闭这条连接',
    'conn.closeConfirm': '确认?',
    'conn.closeConfirmTitle': '再点一次关闭这条连接',
    'conn.closeNotEstablished': '连接尚未建立，无法关闭',
    'conn.closeOneFailed': '关闭失败: {msg}',
    'conn.col.age': '时长',
    'conn.dialerRetiredTitle': '该 dialer 已退休，连接仍在排空',
    'explain.title': '为什么走这条路由',
    'explain.fallbackOf': '兜底自 {outbound}',
    'explain.subtitle': '{net} · {dst} · 来自 {src}',
    'explain.loading': '正在解析路由…',
    'explain.failed': '解释失败: {msg}',
    'explain.decision': '决策',
    'explain.verdict.kernel_direct': '内核直连',
    'explain.verdict.userspace': '用户态转发',
    'explain.verdict.drop': '丢弃',
    'explain.outbound': '出口',
    'explain.effective': '生效出口',
    'explain.must': '必须走用户态',
    'explain.mark': 'mark',
    'explain.rule': '命中规则',
    'explain.fallback': '没有规则命中, 使用 fallback:',
    'explain.steps': '匹配过程（{n} 条规则）',
    'explain.condNegated': '取反',
    'explain.condSkipped': '未求值',
    'explain.inputs': '输入来源',
    'explain.source.request': '请求',
    'explain.source.default': '默认值',
    'explain.source.unknown': '未知',
    'explain.notes': '说明',
    'explain.copy': '复制 JSON',
    'explain.copied': '已复制',
    'explain.copyFailed': '复制失败',
    'explain.unknownValue': '—',
    'explain.dns.from': '应答方',
    'explain.dns.upstream': '上游',
    'explain.dns.reroute': '换上游重查',
    'explain.dns.verdict.upstream': '指定上游',
    'explain.dns.verdict.reject': '拒绝',
    'explain.dns.verdict.asis': '客户端直连',
    'explain.dns.verdict.accept': '接受应答',
    'explain.dns.verdict.reroute': '换上游重查',
    'explain.dns.rerouteTitle': '改道',
    'explain.dns.assumed': '推断',
    'explain.dns.transport': '传输段: {upstream} 怎么被拨出',
    'explain.dns.observed': '日志所示',
    'explain.dns.stageRequest': '请求阶段 (dns.routing.request)',
    'explain.dns.stageResponse': '应答阶段 (dns.routing.response)',
    // explain 的备注: 服务端只给 code + 参数, 文案在这里
    'explain.note.NO_DOMAIN_EVIDENCE': '没有域名信息：域名规则无法匹配，因此这条连接由 IP/端口/网卡等规则解释',
    'explain.note.RUNTIME_REDIRECT': '在命中的规则之上还有一次运行时重定向（outbound {from} → {to}）',
    'explain.note.QTYPE_DEFAULTED': '未提供 dns.qtype，按 A 处理；要问其他类型请显式传入',
    'explain.note.REQUEST_STAGE_ONLY': '这里只解释请求阶段：dns.routing.response 还可能接受应答或换一个 upstream 重查（用 kind=dns-lookup 看这一步）',
    'explain.note.QUERY_REJECTED': '查询在本地被拒绝：不会询问任何 upstream，客户端得到空应答',
    'explain.note.QUERY_ASIS': '查询按客户端自己选择的解析器原样解析（asis），不经过 dns.upstream',
    'explain.note.NO_RESPONSE_RULES': 'dns.routing.response 没有规则，因此由 fallback 决定这条应答',
    'explain.note.ANSWER_ACCEPTED': '应答被接受并返回给客户端',
    'explain.note.ANSWER_DROPPED': '应答被丢弃，客户端得到空响应',
    'explain.note.ANSWER_REQUERIED': '应答未被接受，查询改到 upstream {upstream} 重问',
    'explain.note.OBSERVED_NOT_COMPARED': '观测到的服务器 {server} 没有与选中的 upstream「{upstream}」比较：它在进程内应答，或地址尚未解析',
    'explain.note.OBSERVED_SERVER_UNKNOWN': 'dns.observed_server {server} 不属于任何已配置的 upstream（查询可能走了 as-is 解析器）',
    'explain.note.OBSERVED_SERVER_AMBIGUOUS': '服务器 {server} 属于多个 upstream（{upstreams}）；日志行无法分辨是哪一个，这里报告第一个',
    'explain.note.RESPONSE_ROUTING_NOT_EVAL': '没有评估应答阶段：传入 dns.answers（和 dns.rcode）才能看到应答是被接受还是改道重查',
    'explain.note.REROUTE_INFERRED': '查询被发到了这台服务器，说明 dns.routing.response 的规则把查询改到了另一个 upstream；它按应答内容判断的条件在没有应答时无法评估',
    'explain.note.VIA_BINDING': '由 via() 绑定到 {outbound}：不经过流量路由',
    'explain.note.STATIC_ANSWER': '静态条目 {entry} 在进程内应答：不发送任何查询，也不涉及 dialer',
    'explain.note.UPSTREAM_UNRESOLVED': 'upstream 的地址尚未解析，因此无法评估流量路由',
    'explain.note.TRAFFIC_ROUTING_UNAVAILABLE': '流量路由不可用',

    'explain.noDestIp': '这条日志没有目标 IP（{dst}）。路由规则按地址匹配, 缺少地址无法解释; 连接面板里的同一行一定带 IP。',

    // ---- 流量页 ----
    'chart.logScale': '对数',
    'traffic.up': '↑ 上行',
    'traffic.down': '↓ 下行',
    'traffic.hint': '最近 {n} 秒 · 1s 采样 · 纵轴自动缩放',
    'traffic.totals': '累计 ↑ {up}   ↓ {down}（自进程启动）',
    'traffic.fetchFailed': '读取失败: {msg}',
    'traffic.liveTitle': '实时流量',
    'traffic.historyTitle': '流量趋势',
    'traffic.rateHint': '每个点 = 该采样间隔内的平均速率（字节/秒）',
    'trend.toggleHint': '点击隐藏/显示这条线',
    'conn.trendTitle': '连接数趋势',
    'conn.trendFold': '收起趋势图, 给列表腾地方',
    'conn.trendExpand': '展开趋势图',
    'conn.all': '全部',
    'traffic.byDialer': '按 dialer 排行',
    'traffic.rankEmpty': '该窗口内没有流量',

    // ---- 拨号器页 ----
    'dns.cacheSize': '缓存条目',
    'dns.upstreams': '上游',
    'dns.upstreamsTitle': '上游',
    'dns.totalQueries': '累计查询',
    'dns.queryRate': '查询速率',
    'dns.hitRate': '缓存命中率',
    'dns.qtype': '查询类型',
    'dns.rejects': '拒绝的查询',
    'dns.upstreamErrShort': '错误 {n}（{pct}）',
    'dns.topDomains': '域名排行',
    'dns.topDomain': '域名',
    'dns.topQueries': '查询',
    'dns.topShare': '占比',
    'dns.topBlocked': '被拦',
    'dns.topSummary': '共 {n} 个域名',
    'dns.topTruncated': '仅前 {n} 个',
    'dns.topDropped': '丢弃 {n}',
    'dns.topEmpty': '该窗口内还没有数据',
    'dns.topDisabled': '未启用（api.dns_top_dir）',
    'dns.topError': '加载失败：{msg}',
    'dns.upstreamLatency': '上游延迟',
    'dns.cacheTrend': '缓存条目',
    'dns.outcomeHit': '命中',
    'dns.outcomeStale': '过期命中',
    'dns.outcomeMiss': '未命中',
    'dns.reasonRouting': '规则拒绝',
    'dns.reasonAaaa': 'IPv6 不可用',
    'dns.tipHit': '缓存里有未过期的答案，直接用',
    'dns.tipStale': '缓存条目已过期：先返回旧答案，同时在后台刷新',
    'dns.tipMiss': '缓存里没有，向上游查询一次',
    'dns.tipRouting': '命中了 dns routing 里 -> reject 的规则（广告/遥测域名、qtype(https)、.lan 等），本地直接回空响应，不转发',
    'dns.tipAaaa': '所选 dialer 无法代理 IPv6，AAAA 查询由本地拒绝',
    'dns.perMin': '{n}/分钟',
    'dns.totalN': '共 {n} 次',
    'dns.bestLatency': '最快 {ms}ms',
    'dns.total': '总量',
    'dns.rejectRatio': '拦截 {pct}',
    'dns.tipRejectRatio': '窗口内被拒绝的查询 / 全部查询；拒绝的查询不会再向上游发出',
    'dns.tipTotal': '每分钟查询总数 = 命中+过期命中+未命中',
    'dns.hitFresh': '命中',
    'dns.hitWithStale': '含过期命中',
    'dns.tipHitFresh': '新鲜命中率 = 命中/(命中+过期+未命中)：拿到的是未过期的缓存答案',
    'dns.tipHitWithStale': '含过期命中率 = (命中+过期)/总数：由缓存回答、根本没去上游的比例；与"命中"差距大说明大量查询在用过期条目',
    'dns.noSamples': '该窗口内还没有数据',
    'dialer.loading': '加载中...',
    'dialer.noData': '没有 dialer 数据',
    'dialer.loadFailed': '无法加载 dialer 数据: {msg}',
    'dialer.selectedTitle': '当前选中: {nets}',
    'dialer.trendTitle': '时延趋势',
    'dialer.retiredDialers': '已退休拨号器',
    'dialer.retiredConnections': '活跃连接: {n}',
    'dialer.trendHint': '点击表格行查看该 dialer 的时延趋势（最多 8 条）',
    'dialer.trendNoData': '该窗口内还没有采样数据',
    'dialer.trendRemove': '点击从图中移除',
    'dialer.priLine': 'priority: {v}',
    'dialer.priNotSet': '未设置',
    'dialer.priEditTitle': '编辑 priority',
    'dialer.priTitle': 'priority',
    'dialer.priShared': '{group} · {n} 个 dialer 共享这条 annotation',

    // ---- 缓冲池页 ----
    'buffer.summary': '缓冲池总览',
    'buffer.retained': 'Retained（当前驻留）',
    'buffer.inUse': 'In use（借用中）',
    'buffer.userspacePart': '中转池 {v}',
    'buffer.quicPart': 'QUIC 池 {v}',
    'buffer.budgetPart': '预算 {v}',
    'buffer.total': '总计',
    'buffer.transit': '中转缓冲池（按字节档位）',
    'buffer.tinyShow': '显示 1B–16B（{n} 档）',
    'buffer.tinyHide': '收起 1B–16B（{n} 档）',
    'buffer.quic': 'QUIC 缓冲池',
    'buffer.loadFailed': '无法加载缓冲统计: {msg}',
    'buffer.col.class': '档位',
    'buffer.col.name': '名称',
    'buffer.col.hitPct': '命中%',
    'buffer.col.inUse': '在用',
    'buffer.col.occupancy': '缓存',
    'buffer.col.l1Cache': 'L1 cache',
    'buffer.col.l2Cache': 'L2 cache',
    'buffer.col.alloc': 'alloc',
    'buffer.col.demoted': '降级',

    // ---- 优先级页 ----
    'pri.saved': '✅ 已保存',
    'pri.partialRuntime': '配置已写回，但这些 dialer 的运行时优先级没跟上: {names}',
    'pri.savedPersisted': '✅ 已保存，并写回配置文件 {file}（该行覆盖 {n} 个 dialer）',
    'pri.persist': '写回配置',
    'pri.specHint': '配置格式，如 0 或 0,2(,300ms)；留空保存 = 删除 priority 注解',
    'pri.unsetPlaceholder': '未设置（默认 0）',
    'persist.conflict': '写回被拒绝：{msg}',
    'pri.currentTitle': '当前生效优先级（按条件规则与延迟解算）',

    // ---- 重定向页 ----
    'redir.saved': '✅ 已保存',
    'redir.savedPersisted': '✅ 已保存，并写回配置文件 {file}',
    'redir.pending': '{n} 条待保存',
    'redir.savedN': '✅ 已保存 {n} 条',
    'redir.saveFailed': '❌ {ok} 条已保存, {failed} 条失败: {msg}',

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
    'static.clear': '清空记录',
    'static.saved': '✅ 已保存 {name}',
    'static.cleared': '已清空 {name} 的记录（条目保留）',
    'static.saveFailed': '保存失败: {msg}',
    'static.confirmClear': '清空 {name} 的所有记录？（条目本身保留，只是不再返回记录）',
    'static.empty': '还没有静态 DNS 条目',
    'static.loadFailed': '无法加载静态条目: {msg}',
    'static.hint': '这里只能修改配置 dns.static 中已声明的条目；新增条目请编辑配置后执行 dae update dns。多个值用逗号或空格分隔，TTL 为 0 表示沿用原值。',
    'static.entries': '{n} 条',
    'redir.groups': '{n} 组'
  };

  var EN = {
    'common.save': 'Save',
    'common.refresh': 'Refresh',
    'common.follow': 'follow',
    'common.close': 'Close',
    'common.fullText': 'Full text',
    'common.loading': 'Loading...',
    'common.loadFailed': 'Load failed',
    'common.noData': 'No matching data',
    'common.emptyContent': 'Content must not be empty',
    'theme.auto': 'follow system',
    'theme.light': 'light',
    'theme.dark': 'dark',

    'nav.overview': 'Overview',
    'title.overview': 'Overview · dae',
    'title.conf': 'Config · dae',
    'title.log': 'Log · dae',
    'title.dns': 'DNS · dae',
    'title.dialer': 'Dialers · dae',
    'title.traffic': 'Traffic · dae',
    'title.conn': 'Connections · dae',
    'title.buffer': 'Buffer pools · dae',
    'nav.logBlocked': 'Nothing to show: the parsed log needs global.log_level info (or more verbose)',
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
    'action.apiRestartSent': 'API update requested, waiting to reconnect…',
    'action.smartUpdateSent': 'Update requested, waiting to reconnect…',
    'cmd.menu': 'Commands',
    'cmd.running': 'running…',
    'cmd.failed': 'failed: {msg}',

    'live.memory': 'Memory',
    'live.outbounds': 'Outbounds',
    'live.outboundTitle': 'selected: {dialer} ({net})',
    'live.outLatencyTitle': 'Outbound latency',
    'live.noSelection': 'no dialer selected',
    'live.outBroken': 'broken',
    'live.outBrokenTitle': 'no live dialer: {names}',
    'pie.title': 'Outbound traffic',
    'range.title': 'Range',
    'range.label': 'last {range}',
    'range.5m': '5 minutes',
    'range.15m': '15 minutes',
    'range.30m': '30 minutes',
    'range.1h': 'hour',
    'range.3h': '3 hours',
    'range.6h': '6 hours',
    'range.12h': '12 hours',
    'range.24h': '24 hours',
    'range.48h': '48 hours',
    'pie.other': 'other',
    'pie.empty': 'no traffic yet',
    'pie.connTitle': 'Active connections',
    'pie.connNow': 'now',
    'pie.connEmpty': 'no connections yet',
    'live.trendMemory': 'Memory trend',
    'live.trendConn': 'Connections trend',
    'live.trendTraffic': 'Traffic trend',
    'status.startedAt': 'started {time}',
    'live.connections': 'Connections',
    'live.total': 'Total',
    'live.heap': 'heap',
    'live.limit': 'limit',

    'tile.log.name': 'Log',
    'tile.conn.name': 'Connections',
    'tile.traffic.name': 'Traffic',
    'tile.dns.name': 'DNS',
    'tile.dialer.name': 'Dialers',
    'tile.buffer.name': 'Buffer pools',
    'tile.conf.name': 'Config',
    'tile.redir.name': 'Redirects',
    'tile.static.name': 'Static DNS',
    'static.entries': '{n} entries',

    'conf.files': 'Config files',
    'conf.filesSummary': '{files} files · {included} merged',
    'conf.loadingFiles': 'Reading the file list...',
    'conf.loadFilesFailed': 'Failed to read the file list',
    'conf.editor': 'Editor',
    'conf.tag.entry': 'entry',
    'conf.tag.unused': 'unused',
    'conf.state.ready': 'Ready',
    'conf.state.busy': 'Working',
    'conf.state.saved': 'Saved',
    'conf.state.failed': 'Failed',
    'conf.state.warn': 'Check',
    'conf.loadingFile': 'Loading {name}...',
    'conf.loaded': 'Loaded {name}',
    'conf.loadFileFailed': 'Failed to load {name}: {msg}',
    'conf.noFile': 'No file selected to save',
    'conf.saving': 'Saving {name}...',
    'conf.saved': 'Saved {name} (validated server-side, previous version kept as .bak)',
    'conf.saveFailed': 'Save failed: {msg}',
    'conf.placeholder': 'Edit config.dae here...',

    'log.matched': '{n} lines matched on the server',
    'log.matchedLoaded': '{total} matched · newest {loaded} loaded',
    'log.searchPlaceholder': 'Search time / src / dst / dialer / device / MAC…',
    'log.perPage': 'Per page',
    'log.modeTable': 'table',
    'log.modeRaw': 'raw',
    'log.showing': 'Showing {from}-{to} of {total}',
    'log.loading': 'Loading…',
    'log.fetchFailed': 'Fetch failed: {msg}',
    'log.parseFailed': 'Parsing failed: {msg}',
    'log.dataEmpty': 'No data',
    'log.lookup.pending': 'Looking up...',
    'log.lookup.notFound': 'No domain information found',
    'log.lookup.failed': 'Lookup failed: {msg}',
    'log.lookup.title': 'Domains ({n})',
    'log.bubble.domain': 'Domain',
    'log.bubble.ip': 'IP',
    'log.bubble.mac': 'MAC',
    'log.bubble.name': 'name',
    'log.bubble.unknown': 'unresolved',
    'log.followTitle': 'on: fetch new lines every 5s and stay on the newest page',

    'raw.findPlaceholder': 'find (regex supported)…',
    'raw.prev': 'Prev',
    'raw.next': 'Next',
    'raw.prevTitle': 'Previous match (Shift+Enter)',
    'raw.nextTitle': 'Next match (Enter)',
    'raw.filter': 'filter',
    'raw.followTitle': 'on: append new lines every 2s and scroll to the bottom',
    'raw.filterTitle': 'On: matching lines only. Off: highlight matches.',
    'raw.reload': 'Reload',
    'raw.rendering': 'Rendering {done} / {total} lines…',
    'raw.largeConfirm': 'The log file is {size}; loading it uses that much data even on mobile. Continue?',
    'raw.largeSkipped': 'Log is {size}; loading was skipped — press Reload to try again.',
    'raw.metaCount': '{n} lines',
    'raw.loading': 'Loading the log…',
    'raw.loadFailed': 'Load failed: {msg}',
    'raw.invalidRegex': 'Invalid regex',
    'raw.matches': '{pos}/{total} matches · {lines} lines',

    'conn.searchPlaceholder': 'Filter: domain / IP / device / MAC / outbound / dialer… (space-separated = AND)',
    'conn.showClosed': 'Show closed',
    'conn.closedAgo': 'closed {t} ago',
    'conn.closedCount': '{n} closed',
    'conn.showing': 'Showing {shown} of {total}',
    'conn.closeAll': 'Close all',
    'conn.closeFiltered': 'Close filtered ({n})',
    'conn.scopeFiltered': 'the {n} filtered connections (keyword "{q}")',
    'conn.scopeAll': 'all {n} connections',
    'conn.confirmClose': 'Close {scope}?',
    'conn.closed': 'Closed {n}',
    'conn.closedFailed': ', {n} could not be closed',
    'conn.loadFailed': 'Cannot load the connection table: {msg}',
    'card.resetLayout': 'Reset layout',
    'card.dragTitle': 'drag to reorder cards',
    'conn.col.network': 'net',
    'conn.col.src': 'source',
    'conn.col.dst': 'destination',
    'conn.col.outbound': 'outbound',
    'conn.col.dialer': 'dialer',
    'conn.col.actions': 'Actions',
    'conn.closeOneTitle': 'Close this connection',
    'conn.closeConfirm': 'Sure?',
    'conn.closeConfirmTitle': 'Click again to close this connection',
    'conn.closeNotEstablished': 'Connection is not established yet; nothing to close',
    'conn.closeOneFailed': 'Close failed: {msg}',
    'conn.col.age': 'age',
    'conn.dialerRetiredTitle': 'this dialer is retired; the connection is still draining',
    'explain.title': 'Why this route',
    'explain.fallbackOf': 'fallback of {outbound}',
    'explain.subtitle': '{net} · {dst} · from {src}',
    'explain.loading': 'Resolving the route…',
    'explain.failed': 'Explanation failed: {msg}',
    'explain.decision': 'Decision',
    'explain.verdict.kernel_direct': 'Direct (kernel)',
    'explain.verdict.userspace': 'Proxied (user space)',
    'explain.verdict.drop': 'Dropped',
    'explain.outbound': 'outbound',
    'explain.effective': 'effective',
    'explain.must': 'must',
    'explain.mark': 'mark',
    'explain.rule': 'Matched rule',
    'explain.fallback': 'No rule matched; using the fallback:',
    'explain.steps': 'Match trace ({n} rules)',
    'explain.condNegated': 'negated',
    'explain.condSkipped': 'not evaluated',
    'explain.inputs': 'Inputs',
    'explain.source.request': 'request',
    'explain.source.default': 'default',
    'explain.source.unknown': 'unknown',
    'explain.notes': 'Notes',
    'explain.copy': 'Copy JSON',
    'explain.copied': 'Copied',
    'explain.copyFailed': 'Copy failed',
    'explain.unknownValue': '—',
    'explain.dns.from': 'answered by',
    'explain.dns.upstream': 'upstream',
    'explain.dns.reroute': 're-query at',
    'explain.dns.verdict.upstream': 'Upstream',
    'explain.dns.verdict.reject': 'Rejected',
    'explain.dns.verdict.asis': 'Client resolver',
    'explain.dns.verdict.accept': 'Accepted',
    'explain.dns.verdict.reroute': 'Re-query',
    'explain.dns.rerouteTitle': 'Re-routed',
    'explain.dns.assumed': 'inferred',
    'explain.dns.transport': 'Transport: how {upstream} is dialed',
    'explain.dns.observed': 'observed',
    'explain.dns.stageRequest': 'Request stage (dns.routing.request)',
    'explain.dns.stageResponse': 'Response stage (dns.routing.response)',
    'explain.note.NO_DOMAIN_EVIDENCE': 'no domain evidence: domain rules could not match, so this flow is explained by IP/port/interface rules',
    'explain.note.RUNTIME_REDIRECT': 'a runtime redirect (outbound {from} -> {to}) applies on top of the matched rule',
    'explain.note.QTYPE_DEFAULTED': 'dns.qtype was omitted and treated as A; pass it to ask about another type',
    'explain.note.REQUEST_STAGE_ONLY': 'this is the request stage only: dns.routing.response can accept the answer or re-query another upstream (use kind=dns-lookup to see that stage)',
    'explain.note.QUERY_REJECTED': 'the query is rejected locally: no upstream is asked and the client gets an empty answer',
    'explain.note.QUERY_ASIS': 'the query is resolved as-is by the resolver the client chose, bypassing dns.upstream',
    'explain.note.NO_RESPONSE_RULES': 'dns.routing.response has no rules, so the fallback decided this answer',
    'explain.note.ANSWER_ACCEPTED': 'the answer is accepted and returned to the client',
    'explain.note.ANSWER_DROPPED': 'the answer is dropped; the client gets an empty response instead',
    'explain.note.ANSWER_REQUERIED': 'the answer is not accepted; the query is asked again at upstream {upstream}',
    'explain.note.OBSERVED_NOT_COMPARED': 'the observed server {server} was not compared against the chosen upstream {upstream}: it answers in process or its address is not known yet',
    'explain.note.OBSERVED_SERVER_UNKNOWN': 'dns.observed_server {server} belongs to no configured upstream (the query may have gone to an as-is resolver)',
    'explain.note.OBSERVED_SERVER_AMBIGUOUS': 'dns.observed_server {server} belongs to several upstreams ({upstreams}); the log line cannot say which one, so the first is reported',
    'explain.note.RESPONSE_ROUTING_NOT_EVAL': 'the response routing was not evaluated: pass dns.answers (and dns.rcode) to see whether an answer is accepted or re-queried',
    'explain.note.REROUTE_INFERRED': 'the query was sent to this server, so a dns.routing.response rule re-queried another upstream; its answer-based conditions cannot be evaluated without the answer',
    'explain.note.VIA_BINDING': 'pinned to {outbound} by a via() binding: the traffic routing is not consulted',
    'explain.note.STATIC_ANSWER': 'served from the static entry {entry} in process: no query is sent and no dialer is involved',
    'explain.note.UPSTREAM_UNRESOLVED': 'the upstream address is not resolved yet, so the traffic routing cannot be evaluated',
    'explain.note.TRAFFIC_ROUTING_UNAVAILABLE': 'traffic routing is not available',

    'explain.noDestIp': 'This log line has no destination address ({dst}). Routing rules match on addresses, so without one there is nothing to explain; the same row in the connections panel always carries it.',

    'chart.logScale': 'log',
    'traffic.up': '↑ Up',
    'traffic.down': '↓ Down',
    'traffic.hint': 'Last {n}s · 1s sampling · auto-scaled',
    'traffic.totals': 'Total ↑ {up}   ↓ {down} (since start)',
    'traffic.fetchFailed': 'Fetch failed: {msg}',
    'traffic.liveTitle': 'Live traffic',
    'traffic.historyTitle': 'Traffic trend',
    'traffic.rateHint': 'each point = average rate over that sampling interval (bytes/s)',
    'trend.toggleHint': 'click to show/hide this line',
    'conn.trendTitle': 'Connections trend',
    'conn.trendFold': 'Collapse the chart to give the list more room',
    'conn.trendExpand': 'Show the chart',
    'conn.all': 'all',
    'traffic.byDialer': 'By dialer',
    'traffic.rankEmpty': 'no traffic in this window',

    'dns.cacheSize': 'cached entries',
    'dns.upstreams': 'upstreams',
    // 卡片标题用首字母大写, 与 Query rate / Upstream latency 一致
    'dns.upstreamsTitle': 'Upstreams',
    'dns.totalQueries': 'queries total',
    'dns.queryRate': 'Query rate',
    'dns.hitRate': 'Cache hit rate',
    'dns.qtype': 'Query types',
    'dns.rejects': 'Rejected queries',
    'dns.upstreamErrShort': 'errors {n} ({pct})',
    'dns.topDomains': 'Top domains',
    'dns.topDomain': 'Domain',
    'dns.topQueries': 'Queries',
    'dns.topShare': 'Share',
    'dns.topBlocked': 'Blocked',
    'dns.topSummary': '{n} domains',
    'dns.topTruncated': 'top {n} only',
    'dns.topDropped': '{n} dropped',
    'dns.topEmpty': 'no data in this window',
    'dns.topDisabled': 'not enabled (api.dns_top_dir)',
    'dns.topError': 'failed: {msg}',
    'dns.upstreamLatency': 'Upstream latency',
    'dns.cacheTrend': 'Cached entries',
    'dns.outcomeHit': 'hit',
    'dns.outcomeStale': 'stale hit',
    'dns.outcomeMiss': 'miss',
    'dns.reasonRouting': 'rule reject',
    'dns.reasonAaaa': 'no IPv6',
    'dns.tipHit': 'a fresh answer was in the cache',
    'dns.tipStale': 'the entry expired: the stale answer is returned while a refresh runs in the background',
    'dns.tipMiss': 'nothing cached, the query went to an upstream',
    'dns.tipRouting': 'matched a `-> reject` rule in the dns routing block (ads/telemetry domains, qtype(https), .lan, ...): answered locally with an empty response, never forwarded',
    'dns.tipAaaa': 'the selected dialer cannot proxy IPv6, so the AAAA query was answered locally',
    'dns.perMin': '{n}/min',
    'dns.totalN': '{n} total',
    'dns.bestLatency': 'best {ms}ms',
    'dns.total': 'total',
    'dns.rejectRatio': 'blocked {pct}',
    'dns.tipRejectRatio': 'rejected queries / all queries in the window; a rejected query never reaches an upstream',
    'dns.tipTotal': 'all queries per minute = hit + stale + miss',
    'dns.hitFresh': 'hit',
    'dns.hitWithStale': 'hit incl. stale',
    'dns.tipHitFresh': 'fresh hit rate = hit/(hit+stale+miss): the answer came from the cache and was not expired',
    'dns.tipHitWithStale': 'hit incl. stale = (hit+stale)/total: answered from the cache without going upstream; a large gap from "hit" means expired entries are being served heavily',
    'dns.noSamples': 'no samples in this window',
    'dialer.loading': 'Loading...',
    'dialer.noData': 'No dialer data',
    'dialer.loadFailed': 'Cannot load dialer data: {msg}',
    'dialer.selectedTitle': 'Selected for: {nets}',
    'dialer.trendTitle': 'Latency trend',
    'dialer.retiredDialers': 'Retired dialers',
    'dialer.retiredConnections': 'active connections: {n}',
    'dialer.trendHint': 'Click a table row to plot its latency (up to 8)',
    'dialer.trendNoData': 'no samples in this window yet',
    'dialer.trendRemove': 'click to remove from the chart',
    'dialer.priLine': 'priority: {v}',
    'dialer.priNotSet': 'not set',
    'dialer.priEditTitle': 'Edit priority',
    'dialer.priTitle': 'priority',
    'dialer.priShared': '{group} · {n} dialers share this annotation',

    'buffer.summary': 'Buffer pools',
    'buffer.retained': 'Retained (currently held)',
    'buffer.inUse': 'In use (borrowed)',
    'buffer.userspacePart': 'Relay pool {v}',
    'buffer.quicPart': 'QUIC pool {v}',
    'buffer.budgetPart': 'Budget {v}',
    'buffer.total': 'Total',
    'buffer.transit': 'Relay buffer pool (by size class)',
    'buffer.tinyShow': 'Show 1B–16B ({n})',
    'buffer.tinyHide': 'Hide 1B–16B ({n})',
    'buffer.quic': 'QUIC buffer pools',
    'buffer.loadFailed': 'Cannot load buffer statistics: {msg}',
    'buffer.col.class': 'class',
    'buffer.col.name': 'name',
    'buffer.col.hitPct': 'hit%',
    'buffer.col.inUse': 'in use',
    'buffer.col.occupancy': 'cached',
    'buffer.col.l1Cache': 'L1 cache',
    'buffer.col.l2Cache': 'L2 cache',
    'buffer.col.alloc': 'alloc',
    'buffer.col.demoted': 'demoted',

    'pri.saved': '✅ Saved',
    'pri.partialRuntime': 'Config was written back, but these dialers did not take the runtime priority: {names}',
    'pri.savedPersisted': '✅ Saved and written back to {file} (that line covers {n} dialers)',
    'pri.persist': 'write config',
    'pri.specHint': 'Config syntax, e.g. 0 or 0,2(,300ms); save empty to remove the annotation',
    'pri.unsetPlaceholder': 'not set (default 0)',
    'persist.conflict': 'Write-back refused: {msg}',
    'pri.currentTitle': 'Effective priority after conditional rules and latency',

    'redir.saved': '✅ Saved',
    'redir.savedPersisted': '✅ Saved and written back to {file}',
    'redir.pending': '{n} pending',
    'redir.savedN': '✅ Saved {n} rows',
    'redir.saveFailed': '❌ {ok} saved, {failed} failed: {msg}',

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
    'static.clear': 'Clear records',
    'static.saved': '✅ Saved {name}',
    'static.cleared': 'Cleared the records of {name} (the entry stays)',
    'static.saveFailed': 'Save failed: {msg}',
    'static.confirmClear': 'Clear every record of {name}? The entry itself stays, it just stops returning records.',
    'static.empty': 'No static DNS entries yet',
    'static.loadFailed': 'Cannot load static entries: {msg}',
    'static.hint': 'Only entries declared under dns.static in the config can be edited here; add new ones in the config and run dae update dns. Separate multiple values with commas or spaces; a TTL of 0 keeps the current one.',
    'redir.groups': '{n} groups'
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
