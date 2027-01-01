# dae-ppdn

**中文** | [**English**](README.md)

**_dae-ppdn_** 是 [dae-next](https://github.com/LostAttractor/dae) 的个人分支，根据作者的实际使用体验和需求不断添加功能并优化性能。

与上游 dae 一样，它是一个基于 eBPF 的高性能透明代理方案，利用 Linux 内核进行流量分流——直连流量完全绕过代理进程，实现接近零损耗的转发。

## 项目谱系

```
dae (daeuniverse/dae)          — 原始项目
 └─ dae-next (LostAttractor/dae) — 重构 outbound 接口，新增配置项
      └─ dae-ppdn (本项目)       — 控制 API、DNS 增强、扩展协议支持
```

### dae-next vs dae

| 类别 | 变更 |
|---|---|
| `dial_mode` 替代 | 拆分为三个独立配置项：`dial_target_override`、`reroute_mode`、`sniff_verify_mode` |
| Group `priority` | Group 中的节点可定义 `priority`，支持权重、顺序和延迟参数（如 `priority: '0,2(,300ms)'`） |
| `min_moving_avg` EMA 参数 | `min_moving_avg` 策略支持可配置的 EMA 算法参数：`min_moving_avg(window, alpha)`（如 `min_moving_avg(10s, 0.2)`） |
| Metrics | 重构了内部指标 |
| Outbound 接口 | 重构——各协议需重新适配（进度见 [LostAttractor/dae](https://github.com/LostAttractor/dae)） |

**配置兼容性：** dae-ppdn 兼容 dae-next 配置。dae-next **不**兼容 dae 配置。

### dae-ppdn vs dae-next

| 类别 | 新增内容 |
|---|---|
| 控制 API | `api { listen / token }` 提供带鉴权的 HTTP API（连接、流量、指标、日志、配置、redirect、priority、静态 DNS） |
| 面板 | `ui/` 下的静态页面（无需构建），通过 `api.ui_dir` 托管：实时指标与趋势图、日志跟随、连接、流量、拨号器、配置编辑、映射、静态 DNS、优先级 |
| `udp_sniff_ports` | 可配置的 UDP 流量嗅探端口列表（默认 `443`） |
| DNS `dns_cache_tag` | 节点级 DNS 缓存域标注（`-l`），同 VPS/地区的节点可共享 DNS 缓存 |
| DNS `ecs` | EDNS0 Client Subnet 控制：全局 `dns.ecs` 默认值（`strip`）+ 节点级 `[ecs: ...]` 标注（`strip`/`<cidr>`/`pass`）——防止客户端网段经代理泄漏与 CDN 区域错配 |
| Group `race_tag` / `race_delay` | 节点级 TCP TLS 首回包（识别 `ClientHello` 后取首个非空响应分片）、UDP QUIC `Initial` 首回包（`udp_sniff_ports`，默认 `443`，取首个非空应答数据报）与 DNS 转发竞速 / 错峰对冲（同组同 tag 最多 3 个存活候选；覆盖 `udp://`、`tcp://`、`tls://`、`https://`、`h3://`、`quic://`、`tcp+udp://` DNS 上游并严格隔离各节点 `dns_cache_tag` / `ecs` 缓存域；同时兼容 TUIC/Hysteria2/AnyTLS 等 0-RTT/复用协议与 VLESS/Trojan/SS；非 TLS、TLS 1.3 0-RTT early_data、非 QUIC UDP 及合并了 0-RTT 的 QUIC 数据报自动安全回退） |
| Group `via` | 动态链式代理（组级 `via: <group>` 与 filter 级 `[via: '<group>'\|'direct']`）：落地节点动态经由前置 outbound 组拨号（实时跟随前置组选路策略与运行期 `redirect`），支持 `via` + `redirect` 联合 DAG 防环校验与 `dae update sub` 无中断热更新 |
| DNS `static` | 用户自定义静态 DNS 条目，支持 A、AAAA、TXT 记录，可通过 HTTP API 热更新 |
| DNS `via` | DNS 查询通过指定 outbound 组发出（如 `proxy_dns(via: ai)`） |
| DNS `race` | 并发查询多个上游，取最快响应——在 `upstream` 段定义 race 组 |
| DNS `response` 路由 | 按"应答来自哪个上游 / 应答码 / 应答 IP / qtype / 客户端"匹配 DNS 应答，然后 accept、reject 或换 upstream 重新解析 |
| DNS `mac` + `sip` | 基于 MAC 地址或源 IP 的客户端级 DNS 过滤 |
| DNS pool 调优 | 可配置 `udp_pool_size`、`udp_pool_ttl`、`tcp_pool_size`、`tcp_pool_ttl` |
| 协议 | 扩展支持：Trojan、SSR、SS、SS2022、VLESS、VMess、AnyTLS、Tuic (v5)、Juicity、Hysteria2、MASQUE、Snell (v4/v5/v6) |
| VLESS mux | 同时支持 v2ray 原生 mux 和 sing-box smux |

> **注意：** 部分协议参数可能支持不全，具体请参阅源码。

部分性能优化参考了 [kdae](https://github.com/olicesx/dae/tree/kdae) 的代码。例如 eBPF maps 使用 `BPF_MAP_TYPE_HASH` 而非 `BPF_MAP_TYPE_LRU_HASH`——内核不会静默淘汰条目，避免了内核态与用户态的状态不一致。取而代之的是用户态 **Janitor**（`control/bpf_map_janitor.go`），定期扫描并根据各 map 类型的超时设置显式清理过期条目。

## Node Priority

Group 中的每个节点可以通过 `filter` 行中的 `priority` 标注来控制节点选择的相对权重：

```shell
group {
  hk {
    filter: subtag(sub1) && name(regex:'香港') [priority: '0,2(,300ms)']
    filter: subtag(sub2) && name(regex:'香港') [priority: '0,1(,200ms)']
    filter: subtag(sub3) && name(regex:'香港')
    policy: min_moving_avg
  }
}
```

`priority` 值由一个**默认优先级**和可选的**条件优先级**（基于实测延迟）组成：

```
priority: '<default>[,<pri>(<latency_low>,<latency_high>)[; ...]]'
```

| 部分 | 含义 |
|---|---|
| `<default>` | 基础优先级，当没有延迟条件匹配时使用 |
| `<pri>(<low>,<high>)` | 当节点实测延迟落在 `[low, high]` 范围内时，覆盖为基础优先级 |

在上面的例子中：

- `sub1` 节点默认优先级为 0，但当延迟低于 300ms 时跳到优先级 **2**——配合 `min_moving_avg` 策略，更高优先级的节点会被优先选择，因此 sub1 在速度好时占据主导。
- `sub2` 节点默认优先级为 0，当延迟低于 200ms 时跳到优先级 **1**——更严格的延迟门槛但更低的激励。
- `sub3` 节点没有标注，优先级始终为 0，无条件提升。

这种机制实现了精细的流量调度：在质量较好的时段让优质节点承担更多流量，而不会永久性地冷落其他节点。

## Outbound Redirect

Outbound redirect 允许一个 group 将所有流量透明转发到另一个 group。Redirect group 自身没有节点、过滤器或策略——它只是一个轻量级别名。

Redirect 在**两个层面**生效：

- **配置层面** — 在 `group` 块中声明 `redirect: <target>`，所有路由到源 group 的流量通过 direct dialer 转发到目标 group。
- **运行时层面** — 通过 [HTTP API](#redirect-管理) 动态修改 redirect 目标，无需重载配置。

```shell
group {
  # 这些 group 将流量转发到对应地区的 group
  macbook {
    redirect: tw
  }
  wg {
    redirect: hk
  }
  ai {
    redirect: sg
  }

  # 具有节点和策略的实际 group
  hk {
    filter: subtag(sub1) && name(regex:'香港')
    policy: min_moving_avg(10s, 0.2)
  }
  tw {
    filter: subtag(sub1) && name(regex:'台湾')
    policy: min_moving_avg(10s, 0.2)
  }
  sg {
    filter: subtag(sub1) && name(regex:'新加坡')
    policy: min_moving_avg(10s, 0.2)
  }
}

routing {
  # 将特定设备/流量路由到 redirect group
  mac('11:22:33:44:55:66') -> macbook
  sip(10.0.0.1/24) -> wg
  domain(keyword:gemini, keyword:openai) -> ai
  fallback: hk
}
```

Redirect group 零开销：不携带节点、跳过连通性检查；当 redirect 目标是 `direct` 或 `block` 时，流量完全在 eBPF 内核空间短路处理，不经过用户态。

## 动态链式代理（Group `via`）

`via` 支持让落地组（或组内某条 `filter`）动态经由另一个 outbound `group` 作为前置跳拨号：

```text
本机 -> 前置组（按策略动态选优） -> 落地组 -> 目标网站
```

与现有 `next_hop` 的方向相反：`next_hop` 是 `本机 -> 本组 -> next_hop 单节点`，而 `via` 是 `本机 -> via 前置组 -> 本组`。

```shell
group {
  # 动态选优前置组（也可以是 redirect 组，例如 transit -> hk）
  transit {
    filter: subtag(sub1) && name(regex:'HK|SG')
    policy: min_moving_avg(10s, 0.2)
  }

  # 落地组经由 transit 拨号；routing 中指向 landing 即可走链式
  landing {
    via: transit
    filter: subtag(landing_sub) && name(regex:'WARP|Residential')
    # 单条 filter 覆盖：指定其他前置组，或用 'direct' 退出组级 via
    filter: subtag(landing_sub) && name(regex:'JP-Exit') [via: 'jp']
    filter: subtag(landing_sub) && name(regex:'Direct-Exit') [via: 'direct']
    policy: min_moving_avg(10s, 0.2)
  }
}

routing {
  domain(keyword:openai, keyword:claude) -> landing
}
```

关键规则与行为：

- **动态解析**：新建 TCP/UDP 连接每次都会从前置组动态选择当前最优存活节点；前置组成员变化时无需重建落地组 wrapper。
- **与 `redirect` 共存**：`via` 指向一个 redirect 组（或运行期通过 API 修改前置组的 redirect）会即时动态生效；同一个组在配置中不能同时声明 `redirect` 和 `via`（`block` 也不可作为 `via` 目标）。
- **DAG 防环校验**：启动、`dae update sub` 和运行期 `SetRedirect` 都会对 `via` + `redirect` 做联合有向无环图校验，环路及删除仍被引用的前置组都会在修改在线状态前被拒绝。
- **竞速与热更新**：落地组外层 `race_tag`/`race_delay` 照常生效（前置组不做竞速）。修改 `via` 支持 `dae update sub` 无中断热更：旧连接在退役 wrapper 上自然排空，不会误关共享的前置节点会话。

## Hot Config Update

`dae update` 支持无需完整重载地热更新配置的特定部分——重新读取配置文件并仅应用变更的部分。只要 outbound ID 仍在使用，现有连接就会被保留；移除 outbound ID（例如删除 group）会中断使用该 ID 的连接。

```bash
dae update          # 智能更新：对比配置文件，仅应用发生变化的热更新 section
dae update sub      # 重新拉取订阅，刷新节点与 group 拓扑
dae update dns      # 应用 DNS 配置变更（上游、路由规则）
dae update routing  # 应用路由规则变更
dae update global   # 应用可热更新的 global 设置
dae update api      # 重启控制 API server 以应用 api 设置
```

### `dae update`（智能更新）

不带子命令时，`dae update` 会重新读取合并后的配置，与最后一次已应用的配置
比较，然后按以下顺序只分派发生变化且支持热更新的 section：

1. `global`（支持的字段）
2. `group` / `node` / `subscription`
3. `dns`
4. `routing`
5. `api`

如果配置修改了不支持热更新的 `global` 字段（与 `dae update global` 拒绝的
字段相同），daemon 会自动回退到现有的完整 reload 路径。`dae reload` 本身
行为不变，仍然始终执行完整重载。它仍是受支持的操作：重置用户态控制面，
同时保留大部分内核数据面和 eBPF map 状态，也是非热更新 global 字段和干净
完整应用配置的恢复路径。

`global` 和动态 section 同时变化时，daemon 会用新的 global option 一次性
重建最终拓扑，而不是先对旧拓扑应用 transport 变更再重建，因此不会为即将被
拓扑更新淘汰的 dialer 做无谓的重建。

动态配置 section 未变化时，智能更新不会重新拉取订阅；需要刷新订阅请使用
`dae update sub`。如果顺序执行中某个 section 更新失败，命令会返回错误，
之前已经应用成功的 section 会保持生效；需要原子应用整份配置时请使用
`dae reload`。

同样的操作也提供 `POST /api/config/update`，面板命令菜单中对应 `dae update`。

### `dae update sub`

订阅更新会重新解析所有订阅并热替换节点，同时支持无需完整重载的 group 拓扑变更。当 group 名字集合发生变化时，会按新的 name→id 映射校验并重建 routing/DNS 引用；如果规则仍引用已删除或已改名的 group，更新会被拒绝，运行中的配置保持不变。

| 支持 | 说明 |
|---|---|
| 通过订阅增删节点；增删 subscription 块 | 从订阅刷新节点和 dialer |
| 新增或删除 `group` 块 | 新增 group 获得空闲 outbound ID。删除 group 后旧 ID 进入 retired，不会立即复用：旧的缓存 routing 结果和已建立连接继续通过旧 wrapper 工作直到流结束，之后的 `dae update sub` 在确认没有缓存 routing 结果引用它后才释放该 ID |
| 调整 `group` 块顺序 | outbound ID 不变，仅配置/展示顺序变化 |
| 修改 `filter` 规则/标注、`policy`、check 选项、redirect target、`next_hop`、`via` | 在相同 outbound ID 上重建 group；尽可能按节点 Property（含 `via`）复用 dialer 实例 |
| 重命名 group | 仅改名字时保留 outbound ID 和现有连接；需在同一次配置中更新所有对该名字的引用（routing、DNS、redirect target、next-hop、`via`） |

> **改名且不断连接：** 请在**一次** `dae update sub` 中只修改 group 的**名字**（以及所有引用该名字的配置，如 routing、DNS、redirect target、next-hop、`via`）。如果还想修改该 group 的其他属性，请分两次执行 `dae update sub`：先只改名，再修改属性。改名同时修改其他属性无法被识别为改名，会被当作删除+新增处理：group 会获得新的 outbound ID；旧 ID 会进入 retired，现有连接继续走旧 wrapper 直到结束，待缓存 routing 结果不再引用旧 ID 后由后续 `dae update sub` 回收。

> **注意：** `dae update sub` 只覆盖订阅和 group/outbound 配置；其他 section 分别使用 `dae update global`、`dae update dns`、`dae update routing`、`dae update api`，剩余不支持热更新的 `global` 字段仍需完整重载（`SIGUSR1`）。

> **注意：** 同一时间只能执行一个 `dae update` 命令——并发更新会被静默跳过。

#### 订阅自动更新

在 `global` 段设置 `subscription_auto_update_interval`，即可周期性地执行
与 `dae update sub` 等价的操作，无需任何外部脚本：

```shell
global {
  subscription_auto_update_interval: 24h # 0（默认值）表示关闭自动更新
}
```

每轮仍需一次抓取和一次解析，但解析出的状态会被哈希（排序后的 tag+节点链接
组合，外加 group 配置）并与上次应用的哈希比较：内容未变时完全跳过 dialer
热换——不重建 DialerSet、不扰动连通性检查。哈希同时覆盖 group 配置，因此
从配置文件中读取到的 `filter`/标注修改即使节点链接完全相同也会生效。失败的
更新会在下一轮重试。手动命令与定时器共享同一把更新锁，不会并发运行。

### `dae update global`

热更新不需要重建监听器或内核数据面的 `global` 字段：

- `log_level`、`pprof_port`
- `enable_traffic_log`
- `unexpected_exit_behavior`：`bypass` 放行全部流量；`block` 丢弃除 DNS 和 ICMP
  外的流量；`respect_routing` 丢弃有明确 proxy verdict 的流和需要 dae 的新流，但没有
  routing verdict 的已建立 TCP 流保持历史放行行为（因此 WAN 转发的 TCP 和
  路由器本机 TCP 服务仍可访问；无 verdict 的 UDP 流仍按 crash 路由处理）。
  DNS 和 ICMP 始终放行。
- `dial_target_override`、`reroute_mode`、`sniffing_timeout`、
  `sniff_verify_mode`、`udp_sniff_ports`
- `subscription_auto_update_interval`
- `no_connectivity_behavior`、`no_connectivity_try_sniff`
- `check_interval`、`check_tolerance`、`udp_check_dns`（全局默认值；group 里
  显式 override 的字段仍以 group 为准，部分 override 的 group 其余字段跟随
  global）。dialer 和 selector 实时从共享 runtime 快照读取这些值，因此不会
  重建 group 或 dialer wrapper，既有连接也不会被打断；check timer 每轮到期时
  按最新 interval 安排下一次检查，`udp_check_dns` 变化会在下一次探测生效。
- `allow_insecure`、`tls_implementation`、`utls_imitate`、`tls_fragment`、
  `tls_fragment_length`、`tls_fragment_interval`、`bandwidth_max_tx`、
  `bandwidth_max_rx`、`bandwidth_rtt`、`udphop_interval`（TLS/transport
  默认值）。只会重建实际读取变更字段的协议节点，其他 wrapper 和底层 dialer
  保持不动；group 名称和 outbound ID 不变。被替换的 wrapper 会继续服务已有
  连接直到连接结束（最后一个 relay 连接或 UDP endpoint 关闭），没有强制 TTL。
  新连接使用新的 transport 默认值。

其他 `global` 变更（例如 `tproxy_port`、`lan_interface`、`wan_interface`、
`mptcp`、`fallback_resolver`、`so_mark_from_dae`）会被拒绝并列出变更字段，
需要通过完整重载（`SIGUSR1`）应用。`dae reload` 不是待废弃功能：它会重置
用户态控制面，同时保留大部分内核数据面和 eBPF map 状态。

### `dae update api`

重新读取并校验 `api` 段，然后只重启控制 API server 来应用配置。代理数据面、
outbound group、routing 和 DNS 都不受影响。由于控制 API server 本身会被替换：

- 当前面板/API 连接会断开；需要用新的 `listen`/`token` 重新连接
- 校验失败（例如 `api.listen` 没有 `api.token`，或 metrics history 目录的
  step 非正数）会保持旧 API server 不变
- 如果新的 listen 地址无法绑定，会尝试恢复之前的 `api` 配置
- `api.ui_dir` 无效时会像 reload 一样给出警告并禁用 `/ui/`

面板命令菜单提供相同的 `dae update api` 操作；如果重启期间请求断开，面板会
提示更新已发出，重新连接即可。

### `dae update dns`

热替换整个 DNS 子系统（上游、路由规则、缓存设置）。如果 `via` 引用了不存在的 group，命令会失败。

### `dae update routing`

热替换路由规则表。如果路由规则引用了不存在的 group（outbound），命令会失败。

## 控制 API

所有管理操作都走同一个 HTTP API。API 配置放在独立的 `api` 段（与 `global`、
`dns` 等并列），整段可省略——省略时 API 不监听，指标历史也不采集：

```jsonc
api {
    listen: '192.168.1.1:1112'   # 监听地址
    token: 'change-me'           # 访问令牌, 必填
    ui_dir: '/etc/dae/ui'        # 可选: 托管该目录下的静态文件（无需令牌）

    # 可选: 给面板里的设备起名（显示 "Pixel-9-Pro-XL" 而不是 44 位 IPv6）。
    # daemon 自己会读本机的 DHCP 租约、静态 host 和邻居表; 这个文件是兜底,
    # 每行 "IP 或 MAC 名字"。
    clients_file: '/etc/dae/clients'
    # 可选覆盖; 空 = 用下面注释里的默认值
    clients_leases: ''            # 空 = /tmp/dhcp.leases、/var/lib/misc/dnsmasq.leases…
    clients_hosts: ''             # 空 = /etc/config/dhcp (UCI), 或 ethers 风格文件

    # 域名排行（/api/dns）：按可注册域（eTLD+1）统计，1 小时一档，保留 24 档，
    # 最多 500 个域名。空 = 不统计。
    dns_top_dir: '/var/run/dae-dns-top'

    # daemon 内部的指标时序（仅供面板出趋势图，非 Prometheus 替代）
    metrics_history_dir: '/var/run/dae-metrics'  # 空 = 不记录
    metrics_history_step: 30s
    metrics_history_max_size_mb: 10              # 目录总预算, 超了删最旧
    # 记录全部指标（读的时候仍可用 ?names= 只取子集）
}
```

> 响应默认是紧凑 JSON；调试时加 `?pretty=1` 才会缩进输出。

> `token` 是唯一的鉴权凭据：所有 `/api/*` 都需要它，`ui_dir` 下的
> 静态文件则公开可读。dae 不再有独立的 `command_port` 文本命令口，也不再有
> `metrics_port` 指标端口——两者都并入了这个 API。

> 租约和静态 host 由 daemon 自己读：`clients_leases` 为空时依次尝试
> `/tmp/dhcp.leases`（OpenWrt）、各发行版的 `/var/lib/misc/dnsmasq.leases` 等；
> `clients_hosts` 为空时读 OpenWrt 的 `/etc/config/dhcp`，也可以指向
> ethers 风格文件（`MAC IP 名字`）。两者都没有的主机仍然可用——邻居表还能
> 给出地址与 MAC 的对应。

> `clients_file` 里每行长这样：`10.0.0.3 wg0-client` 或
> `aa:bb:cc:dd:ee:ff nas`，`#` 开头是注释。面板标注源地址的顺序是
> 名字 → MAC → 地址本身，所以没有这个文件的主机也不受影响。

> `metrics_history_*` 记录的是 `/api/metrics` 里那些 gauge 的时序：每隔
> `metrics_history_step` 采一条，列式明文写在 `metrics_history_dir` 下，
> 通过 `/api/metrics/history?window=1h&names=...` 读取。它是面板的缓存，
> 建议放 tmpfs；重启即失，不作为持久数据。

### 面板

仓库里的 `ui/` 就是这套面板：8 个 HTML 页面 + 7 个共享脚本，无需构建、没有第三方
打包。

![总览：实时数字与出口延迟行、内存/连接/出口延迟/流量趋势与连接/流量饼图](docs/dashboard-zh.webp)

把目录拷到 `ui_dir` 指向的位置即可：

```bash
cp -r ui /etc/dae/ui
```

`总览` 是实时数字（通过 `/api/realtime` 获取）+ 每个出口的实时延迟（最近一次真实连接/竞速胜出 RTT，空闲时回退到选中拨号器）+ 5m–48h
的趋势（内存、连接、出口延迟、以及对数纵轴流量，按 schema 复用增量拉取）+ 连接/流量饼图；
总览、流量、连接、拨号器与缓冲池页的卡片支持拖拽排序与调整尺寸（含一键重置布局）；
日志页支持解析视图与原始日志切换及流式跟随；连接页支持每条连接的 RTT、空格分隔 AND
关键词过滤与单条连接关闭，连接与拨号器页均有按组趋势图（拨号器页还内嵌可折叠的出口映射
卡片与就地优先级编辑）；DNS 页给出查询速率、缓存命中率、拒绝、上游份额与延迟、近 1/6/24
小时域名排行以及可折叠的静态 DNS 编辑器；缓冲池页展示含半档位的精确 class、`L1`/`L2`
缓存占用、命中率拆分与 QUIC 缓冲池；配置页支持主配置与 include 分片编辑及保格式写回。
文件清单与约定见 `ui/README.md`；`make check-ui` 会跑一致性审计（词典、主题 token、CSS
变量、动态 i18n）与行为测试，只需要 Node 与 Python 3，无依赖。

### 认证

三种等价方式，按优先级：`Authorization: Bearer <token>`、Cookie
`dae_token`、`?token=<token>`。浏览器里用 Cookie 会话更省事：

```bash
curl -X POST /api/auth/login -d '{"token":"change-me"}'   # 下发 HttpOnly Cookie
curl -X POST /api/auth/logout                              # 清除
```

Cookie 带 `HttpOnly` + `SameSite=Strict`，`Path=/api`，只能用于 API 请求；
浏览器里就不必每次请求都手动带 token。

### 状态

```bash
curl -H "Authorization: Bearer $TOKEN" http://192.168.1.1:1112/api/status
```

返回 `service`、`endpoints` 列表，以及给面板标注累计值用的 `started_at`（unix 秒）
与 `uptime_s`。另外还有 `log_level` 和 `log_events_blocked`：解析日志只记录 info
级别的连接记录，级别高于 info 时 `/api/log/events` 返回 409，面板据此把日志入口
标灰，而不是让它点进去报错。

### 实时总览

```bash
curl -H "Authorization: Bearer $TOKEN" http://192.168.1.1:1112/api/realtime
```

面向总览页每秒实时卡片的单次紧凑 JSON 快照（稳态零分配）：包含按出口与 subtag 聚合的
活动连接数、选中拨号器的实时 RTT（取自实际 TCP/UDP 连接的往返时延，无样本时回退至
连通性探测时延）、存活/故障状态、协议覆盖（`t64u64` 等）以及实时上下行速率与累计字节。

### 指标（Prometheus）

`/api/metrics` 直接输出 Prometheus exposition（同源、令牌鉴权，零分配渲染）；
`?names=a,b` 只输出指定的几个 gauge——面板轮询的就是这种窄请求（全量约 16 KB，
面板要的几个值不到 1 KB）。
不需要单独的监听端口，Prometheus 直接抓这个地址即可：

```yaml
scrape_configs:
  - job_name: dae
    metrics_path: /api/metrics
    authorization:
      credentials: change-me
    static_configs:
      - targets: ['192.168.1.1:1112']
```

主要指标（前缀 `dae_`）：

| 指标 | 含义 |
|---|---|
| `active_connections{outbound,subtag,dialer,network}` | 活动连接数（TCP 中继 + UDP 端点） |
| `traffic_up_bytes` / `traffic_down_bytes` | 累计上行/下行字节（每次抓取时刷新） |
| `rss_kb` / `heap_inuse_kb` / `heap_idle_kb` / `heap_released_kb` / `stack_inuse_kb` | 进程内存（10s 无 STW 采样） |
| `mem_limit_bytes` | Go 软内存上限（GOMEMLIMIT） |
| `check_latency` / `check_moving_latency` / `check_select_latency` / `dialer_select_index` | 连通性检查与选中状态 |
| `conn_rtt_ms{outbound,subtag,dialer,dialer_id}` | 活动代理 TCP/UDP 连接的最近一次建连后往返时延（毫秒） |
| `dns_cache_size` | 当前缓存的 DNS 条目数 |
| `dns_queries_total{qtype}` / `dns_cache_lookups_total{result}` | DNS 查询数与缓存命中分布（`hit`/`stale`/`miss`）；`qtype` 收敛至常见类型加 `OTHER` |
| `dns_rejects_total{reason}` | 本地拒绝的 DNS 查询（`routing` 规则或无 IPv6 出口时的 `aaaa`） |
| `dns_upstream_requests_total{upstream,result}` / `dns_upstream_latency_us{upstream}` | 上游查询计数（`ok`/`error`）与最近一次成功耗时（微秒） |
| `core_bitmap_count` / `traffic_bytes` | 分流与流量统计 |
| `error_count` / `datapath_events` / `routing_tuples_entries` | 转发错误与数据面事件 |

> 速率由 Prometheus 侧用 `rate()` 计算；dae 只 expose 累计值（见下文流量 API 的说明）。
> 后台 metrics janitor 会自动清理已失效的 DNS 上游、退休拨号器及已删除出口的指标序列，
> 防止热更新后标签基数无限增长。

#### 指标时序（面板趋势图）

`GET /api/metrics/history?window=1h&names=dae_rss_kb,dae_active_connections`
返回进程内记录的采样点，用的是 dae 内部的紧凑格式而不是 Prometheus 文本：
每个 series 的标识在每个文件里只写一次，每个采样点是一行数值。

```text
#dae-metrics-history v1
#schema-hash <hash>
#schema 2
dae_active_connections{outbound="us",subtag="ddo",dialer="ddo_us_any_v6",network="tcp4"}
dae_rss_kb
#samples
1795927744 3 52652
1795927774 4 52652
```

- `window` 支持 `30m`、`1h`、`6h`、`24h`、`48h`（默认 `1h`，上限 `48h`）
- `names` 按指标名筛选列；一个名字覆盖它的所有标签组合。不传则返回全部
  （全量注册表下每样本约 1 KiB）
- 磁盘上每个文件仍保持单一 schema（series 集合变化时开启新文件），而 HTTP 响应会合并
  输出**单个排序并集 `#schema` 块**（某文件缺失的列留空）。请求带上上次响应的
  `?schema=<hash>`（来自 `#schema-hash`），schema 未变化时服务端仅返回 `#schema-reuse`
  并省略重复的列名行
- 文件写在 `api.metrics_history_dir` 下，每 `metrics_history_step` 采一次，
  单文件上限 1 MiB，目录总量受 `metrics_history_max_size_mb` 约束（先删最旧）
- 只有 API 启用时才会采集

`curl` 和面板用的是同一个端点；需要长期存储时，Prometheus 仍然抓
`/api/metrics`。

### 客户端名字

面板会给源地址标上设备名。这张表由 daemon 自己拼：dnsmasq 租约
（`/tmp/dhcp.leases`）、`/etc/config/dhcp` 里的 `config host`、以及内核的
ARP/NDP 邻居表（SLAAC 的 IPv6 地址只有这里能对上 MAC）。剩下的可以在
`api.clients_file` 里手工命名；dae 不在路由器上时这些表本来就不存在，面板
退回显示地址。

```bash
curl -H "Authorization: Bearer $TOKEN" http://192.168.1.1:1112/api/clients
# {"clients":{"192.168.16.180":{"name":"Pixel-9-Pro-XL","mac":"c0:1c:6a:79:06:11","source":"lease"},
#            "10.0.0.3":{"name":"wg0-client","source":"custom"}}}
```

`name` 为空表示只认到 MAC；面板会退而显示 MAC，再退才是地址。

### 域名排行

```bash
curl -H "Authorization: Bearer $TOKEN" \
  'http://192.168.1.1:1112/api/dns?window=1h&top=20'
```

回答"谁在被查"：按**可注册域（eTLD+1）**统计，`a1.douyin.com` 和 `x9.douyin.com`
合并成 `douyin.com` 一行。反向查询（`.in-addr.arpa` / `.ip6.arpa`）不参与排名，
单独放在 `reverse` 里。1 小时一档、保留 24 档、最多 500 个域名（更少的会合并进
`evicted`，此时 `truncated` 为 true）。面板上的「域名排行」卡片读的就是它。

```json
{"window_seconds":3600,"bucket_seconds":3600,"slots":24,"max_domains":500,
 "since":1796020800,"until":1796024400,"tracked":123,"truncated":false,
 "domains":[{"name":"douyin.com","queries":1520,"rejected":0,"share":0.61}],
 "reverse":{"queries":321,"rejected":0},"evicted":{"queries":0,"rejected":0}}
```

- `window` 必须是整数小时，`1h`~`24h`（默认 `1h`）；比 1 小时短会变成"当前这个
  小时到目前为止"，所以直接拒绝
- `top` 取 1~200，默认 20
- `dropped` 是队列满时被丢弃的观测数。DNS 路径**不等**收集器：队列满就丢一个计数，
  不会增加延迟（正常查询量下始终是 0）
- 查询路径在**结果确定后**才记一次：放行的查询进 16 分片队列（共 1024 槽），被拒的进 256 槽队列。
  单个聚合协程按 256 条一批折进表里，每分钟把 `api.dns_top_dir/dns-top.tsv` 重写一次

### 连接表

```bash
# 当前连接（按 id 降序 = 最新在前）
curl -H "Authorization: Bearer $TOKEN" http://192.168.1.1:1112/api/connections
```

每行字段：`id, network(tcp|udp), src, mac, dst, outbound, dialer, dialer_retired, domain, up, down,
rtt_ms, start_unix_ms`。`rtt_ms` 为建连后往返时延（客户端首写到上游首回，TCP/UDP 均支持，
未测得前为 `0`）。`dialer_retired` 在该连接的 dialer wrapper 已退休（被替换的 wrapper，
或已删除 outbound 的 wrapper）且连接仍在排空时出现。`mac` 是数据面看到的客户端网卡，和日志行里的是同一个值——面板正是
靠它给「地址本身说明不了什么」的设备起名。`domain` 来自嗅探：blocking-sniff 连接在
注册时就有，其余在 relay 期间嗅到后回填。

**增量流**：`?stream=1` 返回 NDJSON —— 首行是完整快照，之后每秒一行只带计数
变化的行、新出现的连接、新测得的 `rtt_ms` 以及 retired 标记翻转（稳态几十字节）：

```bash
curl -N -H "Authorization: Bearer $TOKEN" \
  'http://192.168.1.1:1112/api/connections?stream=1'
# {"type":"snapshot","connections":[...]}
# {"type":"delta","added":[{...}],"changes":[{"id":12,"up":..,"down":..,"rtt_ms":42,"dialer_retired":true}],"removed":[7]}
```

`added` 携带上一拍之后新出现连接的完整行；`changes` 携带计数变化、测得时的 `rtt_ms`，且仅在
`dialer_retired` 翻转时附带该字段；`removed` 只给 id，客户端保留自己已有的行。

**关闭连接**：

```bash
# 关闭全部
curl -X DELETE -H "Authorization: Bearer $TOKEN" \
  'http://192.168.1.1:1112/api/connections?all=true'

# 按选择器 (可组合)
curl -X DELETE -H "Authorization: Bearer $TOKEN" \
  'http://192.168.1.1:1112/api/connections?network=udp&outbound=mix&src=192.168.1.20'

# 按明确的 id 列表（关闭"当前看到的这批"）
curl -X DELETE -H "Authorization: Bearer $TOKEN" \
  'http://192.168.1.1:1112/api/connections?ids=12,15,31'

# 单个
curl -X DELETE -H "Authorization: Bearer $TOKEN" \
  http://192.168.1.1:1112/api/connections/12
```

不带任何选择器会被拒绝（400），避免误删全部；`ids=` 最多 4096 个。

### 流量

```bash
curl -H "Authorization: Bearer $TOKEN" http://192.168.1.1:1112/api/traffic
# {"upTotal":487020,"downTotal":368781}
```

只给**累计值**，不给速率：速率是两次采样之差，客户端用自己的间隔去除
（`(t2-t1)/Δt`），轮询延迟或漏采样都不会算错，服务端也不必维护 1 秒采样器。
`?stream=1` 每秒推送一行同样的 JSON。

### 日志

```bash
# 原始日志尾部（纯文本；服务端按行流式输出，内存恒定）
curl -H "Authorization: Bearer $TOKEN" 'http://192.168.1.1:1112/api/log/raw?lines=2000'

# 过滤 + 分页（默认返回纯文本，?format=json 返回 JSON）
curl -H "Authorization: Bearer $TOKEN" \
  'http://192.168.1.1:1112/api/log/events?q=<->&level=warning&page=1&per_page=500'
```

`log/events` 的响应头 `X-Total-Matched` 给出匹配总数，便于客户端分页。
`lines` 上限 200000，`per_page` 上限 500。

`/api/log/raw?stream=1` 保持连接不断，用 NDJSON 每秒推送新增内容，读日志不再重复
下载整份文件：

```
{"type":"started","size":45370}         历史由客户端自己加载
{"type":"append","lines":["..."]}       上次 tick 之后新增的完整行
{"type":"reset"}                        文件变小（轮转）：请重载
```

只推送完整的行（尾部半行等到换行再发），文件轮转时发 `reset` 而不是拿旧偏移去读新
文件。

### 配置

```bash
# 读取/写入入口配置（入口也是列表里的一个文件）
curl -H "Authorization: Bearer $TOKEN" \
  'http://192.168.1.1:1112/api/config/file?name=config.dae'
curl -X PUT -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"content":"..."}' \
  'http://192.168.1.1:1112/api/config/file?name=config.dae'

# 拆分配置: 列出可编辑的文件（入口 + include 进来的分片）
curl -H "Authorization: Bearer $TOKEN" http://192.168.1.1:1112/api/config/files

# 读取/保存其中一个分片
curl -H "Authorization: Bearer $TOKEN" \
  'http://192.168.1.1:1112/api/config/file?name=config.d/dns.dae'
curl -X PUT -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"content":"..."}' \
  'http://192.168.1.1:1112/api/config/file?name=config.d/dns.dae'

# 热更新
curl -X POST -H "Authorization: Bearer $TOKEN" http://192.168.1.1:1112/api/config/reload
curl -X POST -H "Authorization: Bearer $TOKEN" http://192.168.1.1:1112/api/config/update
curl -X POST -H "Authorization: Bearer $TOKEN" http://192.168.1.1:1112/api/config/update/sub
curl -X POST -H "Authorization: Bearer $TOKEN" http://192.168.1.1:1112/api/config/update/dns
curl -X POST -H "Authorization: Bearer $TOKEN" http://192.168.1.1:1112/api/config/update/routing
curl -X POST -H "Authorization: Bearer $TOKEN" http://192.168.1.1:1112/api/config/update/global
curl -X POST -H "Authorization: Bearer $TOKEN" http://192.168.1.1:1112/api/config/update/api

# 重启服务
curl -X POST -H "Authorization: Bearer $TOKEN" http://192.168.1.1:1112/api/system/restart
```

写入都会先**校验**再落盘，并保留上一版为 `.bak`。`dae update sub` 引用的分片写错
（比如 `dns` 段语法错误）会返回 400 并把文件**回滚**到旧内容。分片单独无法
校验（一个片段没有 `global` 段），所以服务端是把候选内容装上去、再用入口配置
整体重新解析。

> 拆分配置的写法见上游文档
> [拆分配置文件](https://github.com/daeuniverse/dae/blob/main/docs/zh/configuration/separate-config.md)：
> 入口文件里写 `include { config.d/*.dae }`，相对路径按入口文件所在目录解析。

### Redirect 管理

```bash
# 列出所有 outbound 及其 redirect 目标（按配置声明顺序）
curl -H "Authorization: Bearer $TOKEN" http://192.168.1.1:1112/api/redirects

# 将某个 outbound 重定向到其他 group
curl -X PUT -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"target":"tw"}' http://192.168.1.1:1112/api/redirects/fb

# 移除 redirect（target 传空串）
curl -X PUT -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"target":""}' http://192.168.1.1:1112/api/redirects/fb
```

### Priority 管理

```bash
# 列出所有优先级（含 effective priority、add-latency 偏移、时延、网络与选中项）
curl -H "Authorization: Bearer $TOKEN" http://192.168.1.1:1112/api/dialers

# 修改特定节点的优先级
curl -X PUT -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"outbound":"hk","dialer":"香港","subtag":"sub3","priority":"0,3(,300ms)"}' \
  http://192.168.1.1:1112/api/dialers
```

返回里 `priority` 是配置里写的注解值（可编辑），`current_priority` 是按条件
规则与延迟解算后的**生效值**（只读，不要写回）；`add_latency_ms` 是该节点在
选择时叠加的延迟偏移（可正可负），`selected` 给出每种网络当前选中的 dialer。

```bash
# 列出仍在排空的 retired dialers（已不被任何 live group 选中，但仍在服务已有连接/UDP endpoint）
curl -H "Authorization: Bearer $TOKEN" http://192.168.1.1:1112/api/dialers/retired
# [{"name":"hk-01","active_connections":3}]
```

`/api/dialers/retired` 以裸数组返回仍在排空且尚未关闭的 wrapper；关闭后自然消失。
retired outbound id 只是内部保留状态，不在这里暴露——后续 `dae update sub` 在确认
没有缓存 routing 结果引用它时才会释放该 id。dialers 面板底部以只读方式显示这份列表。

> 结合 redirect 和 priority API 可以实现**手动切换节点**：将某个 group redirect 到单节点 group，或将特定节点的 priority 提升到最大值以强制流量走该节点。

### 反向 IP 查询

```bash
curl -H "Authorization: Bearer $TOKEN" http://192.168.1.1:1112/api/lookup/1.2.3.4
```

### 路由解释

```bash
curl -X POST -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"kind":"traffic","flow":{"protocol":"tcp","destination":{"ip":"1.1.1.1","port":443},"domain":"example.com"}}' \
  http://192.168.1.1:1112/api/explain
```

解释某条流量（`kind: "traffic"`）或 DNS 查询（`"dns-request"`、`"dns-response"`、
`"dns-lookup"`）命中规则的完整原因——返回命中的规则、匹配步骤与输入来源，不会实际
发起 DNS 查询。连接页与日志页点击出口/拨号器单元格弹出的路由解释即调用该接口。

### 静态 DNS 管理

在 `dns.static` 中定义的静态 DNS 条目可在运行时更新，无需重启：

```bash
# 列出所有静态条目
curl -H "Authorization: Bearer $TOKEN" http://192.168.1.1:1112/api/static

# 获取 / 更新 / 删除单个条目
curl -H "Authorization: Bearer $TOKEN" http://192.168.1.1:1112/api/static/local_nas
curl -X PUT -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"a":["192.168.16.42"],"aaaa":["fdfe::be24:11ff::1234"],"ttl":3600}' \
  http://192.168.1.1:1112/api/static/local_nas
curl -X DELETE -H "Authorization: Bearer $TOKEN" http://192.168.1.1:1112/api/static/local_nas
```

> 静态 DNS 响应**不被缓存**，因此更新即时生效。

### 缓冲池

```bash
curl -H "Authorization: Bearer $TOKEN" http://192.168.1.1:1112/api/buffer
```

按 class 给出 gets/puts/`L1_hit`/`L2_hit`/pool-hit/alloc 速率、`L1`/`L2` 缓存占用、
QUIC 报文缓冲池以及共享内存预算，用于判断中转与 QUIC 缓冲是否退化。

要查泄漏而不是看速率，可以记录每次 buffer 取/还的调用栈，再导出某个 size class：

```bash
curl -H "Authorization: Bearer $TOKEN" "http://192.168.1.1:1112/api/buffer?track=1"
curl -H "Authorization: Bearer $TOKEN" "http://192.168.1.1:1112/api/buffer?stacks=4096"
curl -H "Authorization: Bearer $TOKEN" "http://192.168.1.1:1112/api/buffer?track=0"
```

缓冲池内存预算由 cgroup 内存上限、`GOMEMLIMIT` 与物理内存三者中的最小值统一计算：
四分之一（夹在 8–64 MiB 之间）作为所有用户态 size class 的共享保留预算，其八分之一
（夹在 1–8 MiB/环）同步约束每个 `quic-go` 报文缓冲环（可用 `DAE_BUFFER_BUDGET_MB`
覆盖用户态预算并按比例缩放 QUIC 环）。用户态 size class 包含半档位（`1.5 KiB`、
`6 KiB`、`12 KiB`、`20 KiB`、`24 KiB`、`40 KiB`、`48 KiB`、`72 KiB`），避免 MTU /
QUIC / TLS 帧因 2 的幂次向上取整造成内存浪费。每个 class 在 GC-surviving L2 环前
前置固定容量的 GC-surviving L1 分片以降低多核锁竞争，并将超出最新 1/16 保护区且
超过 3 分钟 TTL 的老条目降级到 GC 清理的 `sync.Pool`；当 L2 环占用连续 3 轮 sweep
（间隔 90 秒）不超过环容量的四分之一时，L2 环减半并保留最新一半，空闲 class 会
回落到初始大小，避免峰值内存常驻。

某个 get 栈的计数明显大于对应的 put 栈，就是泄漏点：缓冲在那儿被取出、从未归还。
记录默认关闭（每次取还都抓一次栈，微秒级开销），且栈会累积到进程重启；
未开启追踪时 `stacks` 返回 503。

## DNS Enhancements

### 缓存

任意 qtype 的应答都会缓存，条目生命周期取应答区中最长的 TTL（A/AAAA、HTTPS/SVCB、TXT……），
因此 `qtype=65` 的应答同样命中缓存。条目保留期为**记录 TTL + `cache_stale_window`**——仍在有效期内的
记录不会被提前清除；记录过期后仍会以陈旧应答返回，同时后台刷新（每个上游一条 flight）：

```shell
dns {
  cache_stale_window: 1h     # 记录过期后的保留/陈旧窗口
  min_save_ttl: 15s          # 应答区最长 TTL 低于此值则不缓存
  optimistic_cache: true     # 过期时返回陈旧应答并后台刷新（默认）
  no_optimistic_cache {      # 这些域名绝不返回陈旧数据
    'suffix:lan'
    'full:dyn.example.com'
    'geosite:category-ads'
  }
}
```

`no_optimistic_cache` 的取值语法与 `qname(...)` 一致（`full`、`suffix`、`keyword`、`regex`、`geosite`）。
对命中的域名，过期条目按 miss 处理：转发查询并原样返回上游应答（上游始终不应答则 SERVFAIL）；
新鲜条目仍照常缓存。

### ECH（Encrypted Client Hello）

启用 ECH 时 TLS ClientHello 只带一个"公开名"（public_name）作外层 SNI，真实 SNI 被加密、无法嗅探。
dae 会从它转发的 HTTPS/SVCB 应答的 `ech` 参数中学习这些 public_name（这类应答一定先于客户端建连到达）；
当 ClientHello 携带 ECH 扩展**且**外层 SNI 命中这些名字时，该连接被视为"域名未知"，按 IP 规则路由，
而不是被外层伪装名误导。保留真实 SNI 的 GREASE ECH 仍可正常嗅探。

### `dns_cache_tag`（`-l` 标注）

共享相同 `-l` 标签的节点使用共享的 DNS 缓存域。当多个节点位于同一 VPS 的同一地区时，它们可以安全地共享缓存的 DNS 结果，减少上游查询：

```shell
group {
  mix {
    filter: subtag(sub1) && name(keyword:'新加坡') [dns_cache_tag: 'sg']
    filter: subtag(sub2) && name(keyword:'东京')   [dns_cache_tag: 'jp']
    policy: min_moving_avg
  }
}
```

### `ecs`（EDNS0 Client Subnet）

携带客户端 ECS 选项的 DNS 查询经代理转发时，CDN 会按客户端真实区域调度，但连接实际从代理出口 IP 发起：答案区域与连接路径错位，且客户端网段经隧道泄漏。dae 默认剥离客户端网段（`dns { ecs: 'strip' }`），并支持按节点覆盖：

```shell
group {
  mix {
    filter: subtag(sub1) [ecs: 'strip']           # 转发前移除客户端网段（默认）
    filter: subtag(sub2) [ecs: '203.0.113.0/24']  # 声明该网段，使 CDN 答案匹配指定区域
    filter: subtag(sub3) [ecs: 'pass']            # 原样透传客户端 ECS 选项
    policy: min_moving_avg
  }
}
```

应用不同 ECS 策略的节点不会共享缓存的 DNS 答案——生效策略会混入缓存键，CIDR 值的主机位会自动掩码。

### `race_tag` 与 `race_delay`（TLS、QUIC 与 DNS 竞速 / 错峰对冲）

在同一个 group 中给多个节点标注相同的 `race_tag`（及可选的 `race_delay`），即可对 TCP TLS 连接、UDP QUIC `Initial`（`udp_sniff_ports`）与 DNS 转发启用端到端竞速或错峰对冲：

```shell
group {
  sg {
    # 错峰对冲：主节点始终 0ms 立即发起，各备选节点按各自 race_delay（本例均为 250ms，相对 t=0 非累加）
    # 独立定时起跑；若主节点提前报错/空 EOF 则其所有未发起备选节点 0ms 立即接棒
    filter: subtag(sub1) && name(regex:'tui_v6') [priority: '0,1(,200ms)', dns_cache_tag: 'sg', race_tag: 'sg', race_delay: '250ms']
    filter: subtag(sub2) && name(regex:'sg')     [priority: '0,1(,200ms)', dns_cache_tag: 'sg', race_tag: 'sg', race_delay: '250ms']

    # 异构协议让步（VLESS 节点之间 0ms 立即竞速；TUIC 作为备选参战时等待 150ms）：
    # filter: subtag(sub1) && name(regex:'sg_vless') [add_latency: '-120ms', race_tag: 'sg', race_delay: '0ms']
    # filter: subtag(sub2) && name(regex:'my_tuic')  [race_tag: 'sg', race_delay: '150ms']

    # 0ms 立即全并发首包竞速：
    # filter: name(regex:'HK-1|HK-2') [race_tag: 'hk', race_delay: '0ms']
    policy: min_moving_avg
  }
}
```

工作原理与注意事项：

- **端到端首包延迟**：传统 `DialContext` 竞速在 TUIC、Hysteria2（`fast_open`）、AnyTLS 热连接池等 0-RTT/复用协议上会在本地 ~0ms 立刻返回，无法反映真实网络速度。本特性改为缓冲完整的纯 TLS `ClientHello`，并发重放给同组同 `race_tag` 下最多 **3** 个存活且支持对应协议族（`tcp4`/`tcp6`）的节点，取最先返回非空响应分片的赢家（不校验应答载荷是否为 TLS `ServerHello`）；其余输家立即取消并关闭，不记 `ErrorCount` 也不触发 `ReportUnavailable`。
- **支持 UDP QUIC `Initial` 竞速（`udp_sniff_ports`，默认 `443`）**：`udp_sniff_ports` 端口上的 UDP 流只要其初始数据报组成完整的纯 QUIC `Initial` `ClientHello`（支持 v1/v2/draft、单包/多包分片、ECH 及无 SNI Initial），同样会在同组同 `race_tag` 下最多 **3** 个存活且兼容的节点（`udp4`/`udp6`）间竞速或错峰对冲。最先返回非空应答数据报的赢家胜出（不校验 QUIC 应答头），其首回包会在继续读取后续包之前立即转发给客户端以保证包序；其余输家立即取消并关闭，不记 `ErrorCount` 也不触发 `ReportUnavailable`。非 QUIC UDP（游戏、WireGuard、WebRTC/STUN 等）以及合并了 `0-RTT` 等非 `Initial` 包的 QUIC 数据报会自动安全回退，绝不重放。
- **支持 DNS 转发竞速**：缓存未命中时，非静态 DNS 上游（`udp://`、`tcp://`、`tls://`、`https://`、`h3://`、`quic://`、`tcp+udp://`）同样会在同组同 `race_tag` 下最多 **3** 个存活且兼容的节点间竞速或错峰对冲（`AAAA` 查询自动跳过不支持 IPv6 的备选节点）。每个候选节点仍应用自身的 `ecs` 策略，并将响应严格写入该节点自身 `dns_cache_tag`（及 `ecs`）对应的缓存域，避免不同区域的缓存互相污染；缓存命中不触发竞速，`static(...)` 上游跳过竞速。对于 DNS `race(...)` 上游组，各个上游的主节点会在 `0ms` 立即并发发起，各自展开的 `race_tag` 备选节点按各自 `race_delay` 相对 `t=0` 独立调度起跑（所属主节点提前失败则立即 `0ms` 触发）。
- **作用于备选节点的 `race_delay`（默认 `200ms`）**：当次选中的主节点（`#1`）始终在 `0ms` 立即发起（忽略其自身 `race_delay`）。同组最优的最多 2 个存活备选节点（`#2`、`#3`，按优先级与有效延迟排序）各自按自身 `race_delay` 相对 `t=0` 独立定时起跑（非累加，且与备选顺序无关）。`race_delay > 0` 到点后**不会取消主节点**，若主节点先回结果仍由主节点胜出；若主节点提前报错或返回空 EOF，则其所有未发起的备选节点 `0ms` 立即起跑；单个备选节点提前失败不会提前拉起其他未到点的备选节点。该语义同时兼容同质节点对冲（所有规则配相同延迟）与异构协议让步（例如 VLESS 设 `0ms` 使同协议节点之间直接竞速，TUIC 设 `150ms` 使其作为备选参战时先让步）。`race_delay` 需与 `race_tag` 写在同一条 `filter` 中。
- **安全无损回退**：非 TLS 明文 TCP、超过 16 KiB 的分片 TCP 握手、携带应用数据的 TLS 1.3 0-RTT `early_data`、非 QUIC UDP 流量、超过 3600 字节的多包 QUIC `Initial` 握手以及合并了 `0-RTT` 或其他非 `Initial` 包的 QUIC 数据报绝不重放，自动无损回退至主节点单路转发。注意：对于服务端先发协议（如 SSH/SMTP），首包读取最多等待 `sniffing_timeout`（默认 `200ms`）。
- **支持热更新**：修改 `race_tag` / `race_delay` 后可直接通过 `dae update sub` 或 `dae update smart` 热生效，不中断已有连接。

### `dns/static`

在配置中直接定义静态 A、AAAA 和 TXT 记录，然后在 DNS 路由中通过 `static(name)` 引用：

```shell
dns {
  static {
    local_nas {
      a: 192.168.16.42
      aaaa: 'fdfe::be24:11ff:fe64:3598'
      ttl: 600
    }
  }
  routing {
    request {
      qname(suffix:mydomain.xyz) -> static(local_nas)
    }
  }
}
```

### `dns/via`

强制 DNS 上游查询使用指定的 outbound group：

```shell
qname(keyword:gemini, keyword:openai) -> proxy_dns(via: ai)
```

### `dns/race`

在 `upstream` 段定义 race 组——组内上游并发查询，使用最先返回的响应：

```shell
upstream {
    race_dns: 'race(udp://1.1.1.1:53, udp://8.8.8.8:53)'
}
```

在 routing 里按 tag 引用：

```shell
qname(geosite:gfw) -> race_dns
```

成员既可以是裸 link，也可以是其它 upstream 的 tag。组还可在引用处绑定 outbound group——所有成员经由该组出站，但仍各自在组内选择最优节点：

```shell
qname(geosite:gfw) -> race_dns(via: ai)
```

缓存应答按配置顺序挑选：第一个持有新鲜条目的成员直接应答，不发起拨号；否则以第一个过期条目作陈旧
应答兜底，同时所有持过期条目的成员各自后台刷新（每成员一条独立 flight），因此刷新同样是对整组 race。

`AAAA` 查询会跳过无法代理 IPv6 的成员，仅当所有成员都不能代理时才返回空应答。race 只覆盖转发阶段：
响应规则作用于胜者的应答，若规则再把查询交回该组，则对其成员开启新一轮。tag 必须唯一；只有一个
成员的组不成其为组——加载时 tag 直接绑定到该 upstream，与直接声明该 upstream 完全等价。

### `dns/response`

`response` 块匹配 DNS **应答**——按"应答来自哪个 upstream / 应答码 / 应答中的 IP / qtype / 客户端"——然后
accept、reject，或换一个 upstream 重新解析。典型用途是防污染：国内上游对国外域名答出了非 CN IP，
就换另一个 upstream 重查——目标也可以是 race 组，此时其成员会再次并发查询：

```shell
response {
  rcode(nxdomain) -> accept   # 不存在的名字：直接接受，不重查
  !upstream(race_dns) && !ip(geoip:private) && !ip(geoip:cn) -> race_dns
  fallback: accept
}
```

要点：

- `rcode(...)` 匹配应答码：`noerror`、`formerr`、`servfail`、`nxdomain`、`notimp`、`refused`、...
  （大小写不敏感）或数字（`rcode(3)`）。NXDOMAIN 没有任何应答 IP，`ip(...)` 永远匹配不上它——
  没有 rcode 规则时，该上游的每个 NXDOMAIN 都会触发一轮重解析。代价：被上游以 NXDOMAIN
  形式污染的域名不会再被重解析找回。
- `upstream(...)` 匹配"应答来自哪个 upstream"。裸名同时覆盖 `via:` 绑定出的影子成员：
  经 `race_dns(via: ai)` 应答的响应会被 `upstream(cf_dns)`、`upstream('cf_dns(ai)')`
  或组名整体（`upstream(race_dns)`）命中——**组名会展开为该组的所有成员**（组本身从不应答，
  应答总是归属到具体成员）。
- `ip(...)` 还会匹配 SVCB/HTTPS 应答中 `ipv4hint`/`ipv6hint` 声明的地址，因此 `ip(geoip:cn)`
  这类规则对 `qtype=65` 的应答同样生效；没有 hint 的应答（含 NODATA）不匹配任何 ip 规则。
- 必须用 `!upstream(...)` 排除重解析目标自身：否则重解析得到的应答会再次命中同一条规则，
  耗尽查找深度上限（3），查询变成 SERVFAIL。
- `!ip(geoip:private)` 把局域网/静态条目应答排除出重解析：它们本就是有意的应答，公网上游只会
  用 NXDOMAIN 覆盖它们。
- `ip(empty)` 匹配**完全没有地址记录**的应答（NODATA——例如没有部署 IPv6 的域名的 `AAAA`；
  被 reject 清空的应答解析后同样是零记录）。`ip(<cidr>)` 对空集永不命中，而 `!ip(<cidr>)`
  会同时命中"空"和"有但全非 CN"两类应答，因此 `ip(empty)` 是把"没有记录"与"有记录但全是海外"
  区分开的唯一手段。用 `!ip(empty)` 给升级规则加前置条件，可以避免对每个"没有 IPv6 的域名"的
  AAAA 查询都触发（经代理的）重解析；`!ip(empty) && !ip(geoip:cn)` 只复核真正携带可疑地址的应答。
  `ip(empty, <cidr>, ...)` 与其它 `ip(...)` 一样是并集：空应答、或地址落在这些 CIDR 里都算命中
  （相邻且同 outbound 的 `ip()` 规则被合并后正是这种形态）。
- race 组**可以**作为重解析的目标（其成员再次并发查询）；查找深度上界会跨越 race 展开，因此若不排除该组成员，规则会在 depth 上限收敛为 SERVFAIL 而不是无限递归。
- 重解析得到的应答与普通应答一样写入缓存，后续相同查询直接命中缓存，只重跑（廉价的）response 匹配。
- 支持 `!` 取反、多值（`upstream(a, b)` = a 或 b）、以及与其它匹配器（`qtype`、`rcode`、`ip`、
  `mac`、`sip`、`qname`）的 `&&` 组合。
- 未命中的应答按 `fallback:` 处理（`accept` 或 `reject`）。

### `dns/mac` + `dns/sip`

基于 MAC 地址或源 IP 的客户端级 DNS 过滤：

```shell
qtype(aaaa) && mac('11:22:33:44:55:66') -> reject
qtype(aaaa) && sip(192.168.1.100) -> reject
```

### DNS Pool 调优

控制每个 DNS 转发器的连接池行为（按 upstream + dialer + target 分组）：

```shell
dns {
  udp_pool_size: 10     # 每个转发器的 UDP 连接数
  udp_pool_ttl: 10m     # 空闲 UDP 连接回收 TTL
  tcp_pool_size: 2      # 每个转发器的 TCP 连接数
  tcp_pool_ttl: 30s     # 空闲 TCP 连接回收 TTL
}
```

## 支持的协议

| 协议 | Schemes | 备注 |
|---|---|---|
| HTTP(S) | `http`、`https` | 通用 HTTP CONNECT 代理 |
| Socks5 | `socks`、`socks5` | |
| Shadowsocks | `ss`、`shadowsocks` | AEAD、stream ciphers、SS2022（`2022-blake3-aes-*`）、simple-obfs、v2ray-plugin (WS+TLS) |
| ShadowsocksR | `ssr`、`shadowsocksr` | |
| VMess | `vmess` | AEAD, alterID=0；TCP、WS、TLS、gRPC、Meek、HTTPUpgrade |
| VLESS | `vless` | Reality、gRPC、Meek、HTTPUpgrade、mux、smux |
| Trojan | `trojan`、`trojan-go` | trojan-gfw 和 trojan-go |
| Tuic | `tuic` | v5 |
| Juicity | `juicity` | |
| Hysteria2 | `hysteria2`、`hy2` | |
| AnyTLS | `anytls` | |
| MASQUE | `masque` | HTTP/3 CONNECT 及基于 QUIC 数据报的 RFC 9298 CONNECT-UDP |
| Snell | `snell` | v4（兼容 v5 TCP）与 v6（`default` / `unshaped` / `unsafe-raw`），TCP 连接复用池（含空闲预热）、UDP-over-TCP、simple-obfs（v4/v5）、ShadowTLS（v2/v3）、多用户 `userkey` |
| Proxy chain | `->` | 静态链式支持 `->` / `next_hop`（单节点），动态组链式支持组级/filter 级 `via` |

详见 [docs/en/proxy-protocols.md](./docs/en/proxy-protocols.md)。

### VLESS Mux & SMux

VLESS 同时支持 v2ray 原生 mux 和 sing-box smux 连接多路复用。在 VLESS 节点链接中添加以下 query 参数：

| 参数 | 类型 | 默认值 | 说明 |
|---|---|---|---|
| `mux` / `multiplex` | bool | `false` | 启用 v2ray 原生 mux |
| `smux` | bool | `false` | 启用 sing-box smux |
| `mux_concurrency` | int | `8` | 每条连接的最大并发流数 |
| `mux_idle_timeout` | int | `300` | 子连接的空闲超时（秒），超时后关闭 |

> **注意：** `mux` 和 `smux` 与 `flow` 不兼容（例如 `xtls-rprx-vision`）。

示例：

```
vless://uuid@host:port?type=tcp&security=reality&smux=1&mux_concurrency=4&mux_idle_timeout=120#节点名称
```

### AnyTLS Idle Session

AnyTLS 支持维护空闲会话池，避免每次发起连接时的握手开销。通过 URL query 参数配置：

| 参数 | 类型 | 默认值 | 说明 |
|---|---|---|---|
| `minIdleSession` | int | `0` | 保持的最小空闲会话数，新增连接可直接复用 |
| `idleCheckInterval` | duration | — | 扫描过期空闲会话的间隔（如 `30s`） |
| `idleTimeout` | duration | — | 空闲会话的最大存活时间（如 `5m`），超时后回收 |

示例：

```
anytls://user@host:port?minIdleSession=2&idleCheckInterval=30s&idleTimeout=5m#节点名称
```

### Snell

Snell 支持 v4（兼容 v5 TCP）与 v6 的 TCP 及 UDP-over-TCP 转发，并支持可选的 TCP 连接复用池（后台 drain + 空闲池单飞异步预热）。使用 `snell://<psk>@<host>:<port>?...#节点名称` 配置（也支持 `?psk=...`；若 userinfo 中的 PSK 包含 `:` 需做百分号编码）：

| 参数 | 类型 | 默认值 | 说明 |
|---|---|---|---|
| `version` / `v` | int | `4` | 协议版本：`4`、`5`（v5 TCP 与 v4 线缆兼容，不支持 QUIC 模式）或 `6`（要求 12–255 字节 PSK） |
| `mode` | string | `default` | 仅 v6：`default`（流量整形）、`unshaped` 或 `unsafe-raw` |
| `userkey` / `client_id` | string | — | 可选多用户身份标识（最多 255 字节） |
| `reuse` | bool | `false` | 启用 TCP 会话复用池（含后台 drain 与池空时单飞异步预热） |
| `max_idle` | int | `10` | 复用池最大空闲连接数（`0` 使用默认值 `10`，上限 `1024`；热命中补建需 `max_idle >= 2`） |
| `obfs` | string | — | 仅 v4/v5：simple-obfs `http` 或 `tls`（可选 `obfs_host`、`obfs_uri`，与 ShadowTLS 互斥） |
| `stls` | string | — | 可选 ShadowTLS 封装（`2` 或 `3`），配合 `stlspass`、`stlsni`、`stlsstrict`、`fp`、`alpn`、`allowInsecure` |

示例：

```
snell://your-v6-psk-at-least-12-bytes@host:port?version=6&mode=default&reuse=1&max_idle=10#Snell-v6
snell://your-psk@host:port?version=5&reuse=1&obfs=tls&obfs_host=cloudfront.net#Snell-v5
```

## 快速开始

请参阅[快速开始指南](./docs/zh/README.md)了解内核要求、安装方式和最小配置。

完整示例配置见 [example_next.dae](./example_next.dae)。

## License

[AGPL-3.0 (C) daeuniverse](https://github.com/daeuniverse/dae/blob/main/LICENSE)

## 致谢

- 原始项目 [dae](https://github.com/daeuniverse/dae)（daeuniverse）
- [dae-next](https://github.com/LostAttractor/dae)（LostAttractor）
- 所有[贡献者](https://github.com/daeuniverse/dae/graphs/contributors)
