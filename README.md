# dae-ppdn

[**中文**](README.zh.md) | **English**

**_dae-ppdn_** is a personal fork of [dae-next](https://github.com/LostAttractor/dae), continuously enhanced with features and performance optimizations based on the author's real-world usage and needs.

Like upstream dae, it is a high-performance transparent proxy solution that leverages eBPF in the Linux kernel for traffic splitting — direct traffic bypasses the proxy entirely, achieving near-zero performance overhead.

## Project Lineage

```
dae (daeuniverse/dae)          — Original project
 └─ dae-next (LostAttractor/dae) — Refactored outbound interface, new config options
      └─ dae-ppdn (this repo)    — control API, DNS enhancements, extended protocol support
```

### dae-next vs dae

| Category | Change |
|---|---|
| `dial_mode` replacement | Replaced with three independent config options: `dial_target_override`, `reroute_mode`, `sniff_verify_mode` |
| Group `priority` | Nodes in a group can now define a `priority` with weight, order, and latency parameters (e.g. `priority: '0,2(,300ms)'`) |
| `min_moving_avg` EMA params | The `min_moving_avg` policy now supports configurable EMA algorithm parameters: `min_moving_avg(window, alpha)` (e.g. `min_moving_avg(10s, 0.2)`) |
| Metrics | Restructured internal metrics |
| Outbound interface | Refactored — all protocols require re-adaptation (progress tracked at [LostAttractor/dae](https://github.com/LostAttractor/dae)) |

**Config compatibility:** dae-ppdn is compatible with dae-next configs. dae-next is **not** compatible with dae configs.

### dae-ppdn vs dae-next

| Category | Additions |
|---|---|
| Control API | `api { listen / token }` fronts a token-checked HTTP API (connections, traffic, metrics, logs, config, redirects, dialers, static DNS) |
| Dashboard | Static pages under `ui/` (no build step) served through `api.ui_dir`: live counters and trend charts, log tail with follow, connections, traffic, dialers, config editor, redirects, static DNS |
| `udp_sniff_ports` | Configurable UDP port list for traffic sniffing (default: `443`) |
| DNS `dns_cache_tag` | Dialer-level DNS cache domain annotation (`-l`), allowing dialers on the same VPS/region to share DNS cache |
| DNS `ecs` | EDNS0 Client Subnet control: global `dns.ecs` default (`strip`) plus per-dialer `[ecs: ...]` annotation (`strip`/`<cidr>`/`pass`) — stops client-subnet leaks and CDN region mismatch through proxies |
| Group `race_tag` / `race_delay` | Per-filter TLS first-reply (triggered on `ClientHello`, first non-empty response chunk wins), UDP QUIC `Initial` first-reply (on `udp_sniff_ports`, first non-empty reply datagram wins), and DNS forwarding racing / hedged dialing across alive dialers sharing the same tag (up to 3 candidates; covers `udp://`, `tcp://`, `tls://`, `https://`, `h3://`, `quic://`, `tcp+udp://` DNS upstreams with per-dialer `dns_cache_tag` / `ecs` isolation, and works with 0-RTT/multiplexed protocols like TUIC/Hysteria2/AnyTLS as well as VLESS/Trojan/SS; non-TLS, TLS 1.3 0-RTT early data, non-QUIC UDP, and coalesced QUIC 0-RTT fall back safely) |
| Group `via` | Dynamic group-level proxy chaining (`via: <group>` and per-filter `[via: '<group>'\|'direct']`): landing nodes dynamically dial through an upstream group (following its selection policy and runtime `redirect`), with combined `via` + `redirect` DAG cycle validation and hot-update support via `dae update sub` |
| DNS `static` | User-defined static DNS entries with A, AAAA, TXT records — hot-reloadable via HTTP API |
| DNS `via` | Route DNS queries through a specific outbound group (e.g. `proxy_dns(via: ai)`) |
| DNS `race` | Query multiple upstreams concurrently, first response wins — define race groups in the `upstream` section |
| DNS `response` routing | Match DNS responses by answering upstream / response code / answer IPs / qtype / client and accept, reject, or re-resolve via another upstream |
| DNS `mac` + `sip` | Per-client DNS filtering by MAC address or source IP |
| DNS pool tuning | Configurable `udp_pool_size`, `udp_pool_ttl`, `tcp_pool_size`, `tcp_pool_ttl` |
| Protocols | Extended support: Trojan, SSR, SS, SS2022, VLESS, VMess, AnyTLS, Tuic (v5), Juicity, Hysteria2, MASQUE, Snell (v4/v5/v6) |
| VLESS mux | Supports both v2ray-native mux and sing-box smux |

> **Note:** Some protocol parameters may have incomplete support. Refer to the source for specifics.

Some performance optimizations are inspired by [kdae](https://github.com/olicesx/dae/tree/kdae). Notably, eBPF maps use `BPF_MAP_TYPE_HASH` instead of `BPF_MAP_TYPE_LRU_HASH` — the kernel never silently evicts entries, avoiding state inconsistency between kernel and userspace. Instead, a userspace **Janitor** (`control/bpf_map_janitor.go`) periodically scans and cleans up stale entries with explicit timeouts per map type.

## Node Priority

Each node in a group can carry a `priority` annotation in the `filter` line, controlling its relative weight in node selection:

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

The `priority` value consists of a **default priority** and optional **conditional priorities** based on observed latency:

```
priority: '<default>[,<pri>(<latency_low>,<latency_high>)[; ...]]'
```

| Part | Meaning |
|---|---|
| `<default>` | Base priority used when no latency condition matches |
| `<pri>(<low>,<high>)` | Override priority when the node's observed latency falls within `[low, high]` |

In the example above:

- `sub1` nodes default to priority 0, but jump to priority **2** when latency is below 300ms — with a `min_moving_avg` policy, higher-priority nodes are preferred, so sub1 dominates when it's fast.
- `sub2` nodes default to priority 0, jump to priority **1** when below 200ms — a tighter latency requirement with lower reward.
- `sub3` nodes have no annotation, meaning priority defaults to 0 with no conditional boost.

This mechanism allows fine-grained traffic steering: give higher-quality nodes more traffic during good periods, without permanently de-prioritizing other nodes.

## Outbound Redirect

Outbound redirect allows one group to transparently forward all traffic to another group. A redirect group has no nodes, filters, or policies of its own — it acts as a lightweight alias.

Redirect is resolved at **two levels**:

- **Config level** — declare `redirect: <target>` in a `group` block. All traffic routed to the source group is forwarded to the target group via a direct dialer.
- **Runtime level** — change redirect targets on the fly via the [HTTP API](#redirect-management), no config reload required.

```shell
group {
  # These groups forward traffic to region-specific groups
  macbook {
    redirect: tw
  }
  wg {
    redirect: hk
  }
  ai {
    redirect: sg
  }

  # Real groups with nodes and policies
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
  # Route specific devices/traffic to the redirect groups
  mac('11:22:33:44:55:66') -> macbook
  sip(10.0.0.1/24) -> wg
  domain(keyword:gemini, keyword:openai) -> ai
  fallback: hk
}
```

Redirect groups are zero-cost: they carry no nodes, skip connectivity checks, and when redirected to `direct` or `block`, traffic is short-circuited entirely in eBPF kernel space without touching userspace.

## Dynamic Proxy Chaining (Group `via`)

`via` lets a landing group (or specific `filter` lines inside it) dynamically dial through another outbound `group` as its upstream hop:

```text
local -> upstream group (selected dynamically by policy) -> landing group -> destination
```

In contrast, the existing `next_hop` works in the opposite direction and points to a single static node name (`local -> this_group -> next_hop_node`).

```shell
group {
  # Upstream dynamic selection group (may also be a redirect group, e.g. transit -> hk)
  transit {
    filter: subtag(sub1) && name(regex:'HK|SG')
    policy: min_moving_avg(10s, 0.2)
  }

  # Landing group dialing through `transit`; route traffic to `landing`
  landing {
    via: transit
    filter: subtag(landing_sub) && name(regex:'WARP|Residential')
    # Override per filter line: use a different upstream group or opt out with 'direct'
    filter: subtag(landing_sub) && name(regex:'JP-Exit') [via: 'jp']
    filter: subtag(landing_sub) && name(regex:'Direct-Exit') [via: 'direct']
    policy: min_moving_avg(10s, 0.2)
  }
}

routing {
  domain(keyword:openai, keyword:claude) -> landing
}
```

Key rules and behavior:

- **Dynamic upstream resolution**: new connections (TCP and UDP) always select the current best alive dialer from the upstream group without rebuilding downstream wrappers when upstream members change.
- **`redirect` coexistence**: pointing `via` at a redirect group (or changing the upstream group's runtime redirect via HTTP API) works dynamically and immediately; declaring both `redirect` and `via` on the **same** group in config is rejected to keep redirect semantics unambiguous. (`block` is also rejected as a `via` target.)
- **DAG cycle validation**: combined `via` + `redirect` dependency graphs are validated as a DAG at startup, on `dae update sub`, and on runtime `SetRedirect`, rejecting cycles and removal of still-referenced upstream groups before mutating live state.
- **Racing & hot-update**: outer landing-group `race_tag`/`race_delay` continues to work normally (upstream groups do not race). Changing `via` values is hot-updatable via `dae update sub` — existing connections drain gracefully on retired wrappers without disconnecting shared upstream dialers.

## Hot Config Update

`dae update` allows hot-updating specific parts of the running configuration **without a full reload**. It works by re-reading the config file and applying only the changed sections. Existing connections are preserved while their outbound ID remains in use; removing an outbound ID (for example, deleting a group) interrupts connections that use it.

```bash
dae update          # Smart update: diff the config file and apply changed hot sections
dae update sub      # Re-fetch subscriptions, refresh nodes and group topology
dae update dns      # Apply DNS config changes (upstreams, routing rules)
dae update routing  # Apply routing rule changes
dae update global   # Apply hot-updatable global settings
dae update api      # Apply api settings by restarting the control API server
```

### `dae update` (smart update)

With no subcommand, `dae update` re-reads the merged config and compares it with
the last applied config, then dispatches only the changed hot-updatable
sections in this order:

1. `global` (supported fields)
2. `group` / `node` / `subscription`
3. `dns`
4. `routing`
5. `api`

If the config changes a `global` field that cannot be hot-updated (the same
fields rejected by `dae update global`), the daemon automatically falls back to
the existing full-reload path. `dae reload` itself is unchanged and still always
performs a full reload. It remains a supported operation: it resets the userspace
control plane while retaining most kernel datapath and eBPF map state, so it is
also the recovery path for non-hot global settings and for a clean full apply.

When `global` and the dynamic sections change together, the daemon rebuilds the
final topology once with the new global option instead of applying transport
changes to the old topology first, so dialers that the topology update is about
to retire are not recreated unnecessarily.

The smart update does not re-fetch subscriptions when the dynamic config
sections are unchanged; use `dae update sub` for that. If a section update in
the sequence fails, the command returns an error and any earlier applied
sections remain applied; use `dae reload` to apply the whole config atomically.

The same operation is available as `POST /api/config/update` and in the panel's
command menu under `dae update`.

### `dae update sub`

Subscription update re-resolves all subscriptions and hot-swaps dialers. Group topology changes are also applied without a full reload; when the set of group names changes, routing and DNS references are validated against the new name→id mapping and rebuilt. If a rule still references a removed or renamed group, the update is rejected and the running configuration is left unchanged.

| Supported | Notes |
|---|---|
| Add/remove nodes via subscription; add/remove subscription blocks | Nodes and dialers are refreshed from the subscriptions |
| Add or delete a `group` block | A new group gets a free outbound ID. A deleted group's ID is retired, not reused immediately: cached routing results and established connections keep working through the old wrappers until they drain, and a later `dae update sub` releases the ID once no cached routing result names it |
| Reorder `group` blocks | Outbound IDs stay the same; only the config/display order changes |
| Modify `filter` rules/annotations, `policy`, check options, redirect target, `next_hop`, `via` | The group is rebuilt at the same outbound ID; dialer instances are reused by node property (including `via`) where possible |
| Rename a group | A name-only rename keeps the outbound ID and existing connections; update all references to that name (routing, DNS, redirect target, next-hop, `via`) in the same config |

> **Renaming a group without dropping connections:** change only the group's **name** (and every reference to that name) in one `dae update sub`. If you also want to change any other group property, do it in two separate `dae update sub` runs: rename first, then change the properties. Combining a rename with any other group property change cannot be recognized as a rename, so it is handled as delete+add: the group gets a new outbound ID, while the old ID is retired and its established connections continue on the old wrappers until they end; a later `dae update sub` releases the old ID once cached routing results stop naming it.

> **Note:** `dae update sub` only covers subscriptions and group/outbound configuration; use `dae update global`, `dae update dns`, `dae update routing` or `dae update api` for the other sections. Remaining non-hot `global` fields still require a full reload (`SIGUSR1`).

> **Note:** Only one `dae update` command can run at a time — concurrent updates are silently skipped.

#### Automatic subscription updates

Set `subscription_auto_update_interval` in the `global` section to re-run the
equivalent of `dae update sub` periodically, without any external script:

```shell
global {
  subscription_auto_update_interval: 24h # 0 (the default) disables auto-update
}
```

Each round still costs one fetch and one parse, but the resolved state is
hashed (sorted tag+node-link pairs plus the group configs) and compared
against the last applied one: when nothing changed, the dialer swap is
skipped entirely — no DialerSet rebuild, no connectivity-check churn. The
hash also covers the group configs, so `filter`/annotation edits picked up
from the config file are applied even when the node links are identical.
A failed update is retried on the next tick. The manual command and the
timer share the same update lock, so they never run concurrently.

### `dae update global`

Hot-updates the `global` fields that do not require rebinding listeners or
rebuilding the kernel datapath:

- `log_level`, `pprof_port`
- `enable_traffic_log`
- `unexpected_exit_behavior`: `bypass` lets everything through; `block` drops
  traffic other than DNS (ICMP also passes through); `respect_routing` drops flows with a recorded proxy
  verdict and new flows that would need dae, while established TCP flows with
  no routing verdict keep the historical pass-through (so WAN-forwarded TCP and
  router-local TCP services stay reachable; UDP flows without a verdict still
  follow crash routing). DNS and ICMP always pass.
- `dial_target_override`, `reroute_mode`, `sniffing_timeout`,
  `sniff_verify_mode`, `udp_sniff_ports`
- `subscription_auto_update_interval`
- `no_connectivity_behavior`, `no_connectivity_try_sniff`
- `check_interval`, `check_tolerance`, `udp_check_dns` (global defaults; group
  overrides still win, and groups with partial overrides inherit the rest).
  Dialers and selectors read these values live from the shared runtime snapshot,
  so no group or dialer wrapper is rebuilt and existing connections are not
  interrupted. The check timer reads the latest interval at each expiry; a
  changed `udp_check_dns` is used by the next probe.
- `allow_insecure`, `tls_implementation`, `utls_imitate`, `tls_fragment`,
  `tls_fragment_length`, `tls_fragment_interval`, `bandwidth_max_tx`,
  `bandwidth_max_rx`, `bandwidth_rtt`, `udphop_interval` (TLS/transport
  defaults). Only nodes whose protocol actually consumes a changed field are
  rebuilt; other wrappers and underlying dialers are kept. Group names and
  outbound IDs do not change. Replaced wrappers keep serving existing
  connections until they drain (the last relay connection or UDP endpoint
  ends); there is no forced TTL. New connections use the new transport defaults.

Other `global` changes (for example `tproxy_port`, `lan_interface`,
`wan_interface`, `mptcp`, `fallback_resolver`, `so_mark_from_dae`) are rejected
with the changed field names and require a full reload (`SIGUSR1`). `dae reload`
is not deprecated: it rebuilds the userspace control plane while retaining most
of the kernel datapath and eBPF map state.

### `dae update api`

Re-reads and validates the `api` section, then restarts only the control API
server to apply it. The proxy datapath, outbound groups, routing and DNS are
untouched. Because the control API server itself is replaced:

- active dashboard/API connections are closed; reconnect using the new
  `listen`/`token`
- validation failures (for example `api.listen` without `api.token`, or a
  history directory with a non-positive step) leave the running API server
  unchanged
- if the new listen address cannot be bound, the daemon attempts to restore the
  previous `api` configuration
- an invalid `api.ui_dir` disables `/ui/` with a warning, matching reload

The panel menu offers the same operation as `dae update api`; if its request
loses the connection during the restart, it reports that the update was sent
and the dashboard should reconnect.

### `dae update dns`

Hot-swaps the entire DNS subsystem (upstreams, routing, cache settings). The command will fail if a `via` target references a group that does not exist.

### `dae update routing`

Hot-swaps the routing rule table. The command will fail if a routing rule references a group (outbound) that does not exist.

## Control API

Every management action goes through one HTTP API. Its settings live in a
dedicated `api` section (a sibling of `global`, `dns`, ...), which may be omitted
entirely: no section means nothing listens and the metrics history is not
collected either.

```jsonc
api {
    listen: '192.168.1.1:1112'   # listen address
    token: 'change-me'           # access token, required
    ui_dir: '/etc/dae/ui'        # optional: serve static files here (no token)

    # Optional: name the devices the dashboard shows ("Pixel-9-Pro-XL" instead
    # of a 40-character IPv6 address). The daemon reads the host's DHCP leases,
    # static hosts and neighbour table by itself; this file is the fallback for
    # what it cannot identify, one "IP-or-MAC name" per line.
    clients_file: '/etc/dae/clients'
    # Optional overrides; empty probes/uses the defaults noted below.
    clients_leases: ''            # '' = /tmp/dhcp.leases, /var/lib/misc/dnsmasq.leases, ...
    clients_hosts: ''             # '' = /etc/config/dhcp (UCI), else ethers-style

    # Top domains behind /api/dns: queries counted per registrable domain in
    # one-hour slots, 24h kept, 500 domains max. Empty disables it.
    dns_top_dir: '/var/run/dae-dns-top'

    # Internal gauge time series for the dashboard's trend charts (not a
    # Prometheus replacement).
    metrics_history_dir: '/var/run/dae-metrics'  # empty disables it
    metrics_history_step: 30s
    metrics_history_max_size_mb: 10              # total budget, oldest dropped first
    # every series is recorded; the read side can still ask for a subset with ?names=
}
```

> Responses are compact JSON. Add `?pretty=1` when reading them by hand.

> `token` is the only credential: every `/api/*` route needs it, while files
> under `ui_dir` are readable without one. There is no separate `command_port`
> text server and no `metrics_port` listener any more -- both folded into this
> API.

> The daemon reads dnsmasq's lease file and the fixed host entries itself: with
> `clients_leases` empty it tries `/tmp/dhcp.leases` (OpenWrt) then the
> distributions' `/var/lib/misc/dnsmasq.leases` and friends, and with
> `clients_hosts` empty it reads OpenWrt's `/etc/config/dhcp`; an explicit path
> may point at an ethers-style file (`MAC IP name`) instead. A host that has
> neither still works -- the neighbour table still pairs addresses with MACs.

> `clients_file` lines look like `10.0.0.3 wg0-client` or
> `aa:bb:cc:dd:ee:ff nas`; `#` starts a comment. The panels label a source
> address with the name, then its MAC, then the address itself, so nothing
> breaks on a host where the file is absent.

> `metrics_history_*` records the gauges `/api/metrics` publishes: one sample per
> `metrics_history_step`, stored as compact column-oriented text under
> `metrics_history_dir` and read back through
> `/api/metrics/history?window=1h&names=...`. It is a dashboard cache -- put it on
> a tmpfs; it does not survive a reboot.

### Dashboard

`ui/` in this repository is that dashboard: eight plain HTML pages and seven
shared scripts, no build step and no vendor bundle.

![Overview: live counters, per-outbound latency, trends, connections and traffic pies](docs/dashboard-en.webp)

Install it by copying the directory to wherever `ui_dir` points:

```bash
cp -r ui /etc/dae/ui
```

`index` shows live counters (via `/api/realtime`), realtime latency per
outbound (latest real connection / race winner RTT, falling back to the selected
dialer when idle), trends over 5m-48h (memory, connections, outbound latency,
and traffic on a logarithmic axis, fetched incrementally with schema reuse), and
connections/traffic pies; cards on the overview, traffic, connections, dialers and
buffer pages can be dragged to reorder and resized (with a reset-layout button);
the log page switches between parsed events and raw log with streamed follow; the
connections page adds per-connection RTT, space-separated AND keyword filtering,
and single-connection close, and both connections and dialers plot per-group trends
(dialers also hosts the foldable redirects card and in-place priority editor); the
DNS page reports query rate, cache hit rate, rejects, upstream share and latency,
top domains over the last hour, 6 or 24 hours, and the foldable static-DNS editor;
the buffer page reports exact half-step classes with `L1`/`L2` cache occupancy,
hit-rate breakdown, and QUIC pools; the config page edits the entry file and
included fragments with format-preserving patching. See `ui/README.md` for the
file list and the conventions, and `make check-ui` to run the audits (dictionary,
theme tokens, CSS variables, dynamic i18n) and the behaviour tests -- Node and
Python 3 only, no packages.

### Authentication

Three equivalent ways, in priority order: `Authorization: Bearer <token>`, the
`dae_token` cookie, `?token=<token>`. A browser can keep the cookie session
instead of attaching the header to every request:

```bash
curl -X POST /api/auth/login -d '{"token":"change-me"}'   # sets an HttpOnly cookie
curl -X POST /api/auth/logout                              # clears it
```

The cookie is `HttpOnly`, `SameSite=Strict`, `Path=/api`.

### Status

```bash
curl -H "Authorization: Bearer $TOKEN" http://192.168.1.1:1112/api/status
```

Returns `service`, the `endpoints` list, and -- since a dashboard wants to label
cumulative numbers -- `started_at` (unix seconds) and `uptime_s`. It also carries
`log_level` and `log_events_blocked`: the parsed log is written at info, so above it
`/api/log/events` answers 409 and the dashboard marks its log entry instead of letting
it fail.

### Realtime

```bash
curl -H "Authorization: Bearer $TOKEN" http://192.168.1.1:1112/api/realtime
```

Returns a single compact JSON snapshot built for the overview's per-second live
card (allocation-free in steady state): per-outbound connection counts by subtag,
the selected dialer's realtime RTT (measured from live TCP/UDP connection round
trips, falling back to check latency), alive/broken state, network coverage
(`t64u64`, etc.), and current up/down rates and cumulative byte totals.

### Metrics (Prometheus)

`/api/metrics` renders the Prometheus exposition natively, same origin and
token-checked, with no separate listener. `?names=a,b` narrows it to the named gauges,
which is what the panels poll (the full document is ~16 KB, a panel's handful of values
under 1 KB). Point Prometheus straight at it:

```yaml
scrape_configs:
  - job_name: dae
    metrics_path: /api/metrics
    authorization:
      credentials: change-me
    static_configs:
      - targets: ['192.168.1.1:1112']
```

Key series (all prefixed `dae_`):

| Metric | Meaning |
|---|---|
| `active_connections{outbound,subtag,dialer,network}` | live connections (TCP relays + UDP endpoints) |
| `traffic_up_bytes` / `traffic_down_bytes` | cumulative bytes per direction, refreshed on every scrape |
| `rss_kb` / `heap_inuse_kb` / `heap_idle_kb` / `heap_released_kb` / `stack_inuse_kb` | process memory (10s zero-STW sampler) |
| `mem_limit_bytes` | Go soft memory limit (GOMEMLIMIT) |
| `check_latency` / `check_moving_latency` / `check_select_latency` / `dialer_select_index` | connectivity checks and selection |
| `conn_rtt_ms{outbound,subtag,dialer,dialer_id}` | latest post-dial round trip (ms) of live proxied TCP/UDP connections |
| `dns_cache_size` | DNS entries currently cached |
| `dns_queries_total{qtype}` / `dns_cache_lookups_total{result}` | DNS queries handled, split by answer (`hit`, `stale`, `miss`); `qtype` is bounded to the common types plus `OTHER` |
| `dns_rejects_total{reason}` | DNS queries answered locally (`routing` verdict, or `aaaa` when no dialer can proxy IPv6) |
| `dns_upstream_requests_total{upstream,result}` / `dns_upstream_latency_us{upstream}` | upstream exchanges (`ok`/`error`) and the last successful-attempt duration per upstream |
| `core_bitmap_count` / `traffic_bytes` | routing counters |
| `error_count` / `datapath_events` / `routing_tuples_entries` | forwarding errors and datapath events |

> Rates belong to Prometheus (`rate()`): dae exposes cumulative totals only, for
> the reason the traffic endpoint explains below. A background metrics janitor
> prunes stale DNS upstream, retired dialer, and removed outbound series so label
> cardinality stays bounded across hot updates.

#### Metrics history (dashboard trends)

`GET /api/metrics/history?window=1h&names=dae_rss_kb,dae_active_connections`
returns the samples recorded in-process, in a compact dae-internal format rather
than the Prometheus exposition: the identifier of each series is stored once per
file, and each sample is one line of values.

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

- `window` accepts `30m`, `1h`, `6h`, `24h`, `48h` (default `1h`, capped at `48h`).
- `names` filters columns by metric name; a name covers all of its label
  combinations. Omit it to get everything (about 1 KiB per sample with the full
  registry).
- Each on-disk file holds one schema (a new file starts when the set of series
  changes), while the HTTP response emits a **single sorted union `#schema` block**
  with empty fields where a file lacked a column. Passing `?schema=<hash>` from
  the previous `#schema-hash` lets the server reply with `#schema-reuse` and skip
  re-sending the schema lines when unchanged.
- Files are created under `api.metrics_history_dir` every
  `metrics_history_step`, each capped at 1 MiB, with the directory kept under
  `metrics_history_max_size_mb` (oldest files dropped first). Samples are only
  recorded while the API is enabled.

`curl` and the dashboard use the same endpoint; Prometheus still scrapes
`/api/metrics` when you want long-term storage.

### Clients

The panels label a source address with the device behind it. The daemon builds
the map itself: dnsmasq leases (`/tmp/dhcp.leases`), the `config host` blocks of
`/etc/config/dhcp`, and the kernel's ARP/NDP table (the only place a SLAAC IPv6
address is tied to a MAC). Anything left over can be named by hand in
`api.clients_file`; on a host that is not the router the tables are simply
missing and the panels show addresses.

```bash
curl -H "Authorization: Bearer $TOKEN" http://192.168.1.1:1112/api/clients
# {"clients":{"192.168.16.180":{"name":"Pixel-9-Pro-XL","mac":"c0:1c:6a:79:06:11","source":"lease"},
#            "10.0.0.3":{"name":"wg0-client","source":"custom"}}}
```

A blank `name` means the device is known only by MAC; the panels fall back to it
and then to the address.

### DNS top domains

```bash
curl -H "Authorization: Bearer $TOKEN" \
  'http://192.168.1.1:1112/api/dns?window=1h&top=20'
```

Answers "who is being looked up": queries counted per registrable domain
(eTLD+1), so `a1.douyin.com` and `x9.douyin.com` share one row. Reverse lookups
(`.in-addr.arpa` / `.ip6.arpa`) are not ranked; they are reported as `reverse`.
Hourly slots, 24 hours kept, at most 500 domains (the least queried are folded
into `evicted` and the report's `truncated` turns true). The panel's "Top
domains" card reads it.

```json
{"window_seconds":3600,"bucket_seconds":3600,"slots":24,"max_domains":500,
 "since":1796020800,"until":1796024400,"tracked":123,"truncated":false,
 "domains":[{"name":"douyin.com","queries":1520,"rejected":0,"share":0.61}],
 "reverse":{"queries":321,"rejected":0},"evicted":{"queries":0,"rejected":0}}
```

- `window` must be a whole number of hours, `1h` to `24h` (default `1h`); a
  shorter window would silently mean "this hour so far".
- `top` is 1..200, default 20.
- `dropped` counts observations the collector had to throw away because a queue
  was full. DNS never waits for the collector: a full queue loses a count instead
  of adding latency (it stays 0 at any realistic query rate).
- The query path only enqueues the name once the outcome is known: 16 sharded
  queues for answered queries (1024 slots total) and one for rejected ones (256).
  A single aggregator goroutine folds batches (256 at a time) into the table and
  rewrites `api.dns_top_dir/dns-top.tsv` once a minute. A tmpfs is a good place
  for it.

### Connections

```bash
# current table, newest first
curl -H "Authorization: Bearer $TOKEN" http://192.168.1.1:1112/api/connections
```

Each row: `id, network(tcp|udp), src, mac, dst, outbound, dialer, dialer_retired, domain, up, down,
rtt_ms, start_unix_ms`. `rtt_ms` is the post-dial round trip in milliseconds (first
client write to first upstream reply, for both TCP and UDP; `0` until measured).
`dialer_retired` is present when the connection's dialer wrapper has
been retired (a replaced wrapper, or a removed outbound's wrapper) and the connection
is still draining. `mac` is the client's NIC as the datapath saw it -- the same value the
log line carries, and what the dashboard uses to name a device when its address alone
says nothing. `domain` comes from sniffing: blocking-sniff connections carry it
at registration, the rest get it backfilled when the sniffer sees it during the
relay.

**Delta stream**: `?stream=1` returns NDJSON -- a full snapshot line first, then
one line per second carrying only the rows whose counters moved, newly added
connections, newly measured `rtt_ms`, and any retired-dialer flag flips (a few dozen bytes in steady state):

```bash
curl -N -H "Authorization: Bearer $TOKEN" \
  'http://192.168.1.1:1112/api/connections?stream=1'
# {"type":"snapshot","connections":[...]}
# {"type":"delta","added":[{...}],"changes":[{"id":12,"up":..,"down":..,"rtt_ms":42,"dialer_retired":true}],"removed":[7]}
```

`added` carries full rows for connections first seen since the previous tick;
`changes` carries the counters that moved, `rtt_ms` when measured, and
`dialer_retired` only when that flag flips; `removed` lists ids only, so a client keeps the last row it held.

**Closing**:

```bash
# everything
curl -X DELETE -H "Authorization: Bearer $TOKEN" \
  'http://192.168.1.1:1112/api/connections?all=true'

# by selector (combinable)
curl -X DELETE -H "Authorization: Bearer $TOKEN" \
  'http://192.168.1.1:1112/api/connections?network=udp&outbound=mix&src=192.168.1.20'

# by explicit id list (close "the batch currently on screen")
curl -X DELETE -H "Authorization: Bearer $TOKEN" \
  'http://192.168.1.1:1112/api/connections?ids=12,15,31'

# single
curl -X DELETE -H "Authorization: Bearer $TOKEN" \
  http://192.168.1.1:1112/api/connections/12
```

A request with no selector is rejected (400) so a typo cannot wipe the table;
`ids=` accepts at most 4096 entries.

### Traffic

```bash
curl -H "Authorization: Bearer $TOKEN" http://192.168.1.1:1112/api/traffic
# {"upTotal":487020,"downTotal":368781}
```

Cumulative totals only, no rate: a rate is the difference between two samples, so
the client divides the delta by its own elapsed time (`(t2-t1)/Δt`). That stays
correct when a poll is late or missed, and lets the server skip any one-second
sampler. `?stream=1` pushes the same JSON once per second.

### Logs

```bash
# raw tail (text; streamed line by line with constant memory)
curl -H "Authorization: Bearer $TOKEN" 'http://192.168.1.1:1112/api/log/raw?lines=2000'

# filtered + paginated (text by default, ?format=json for JSON)
curl -H "Authorization: Bearer $TOKEN" \
  'http://192.168.1.1:1112/api/log/events?q=<->&level=warning&page=1&per_page=500'
```

`log/events` returns `X-Total-Matched` so a client can paginate. `lines` caps at
200000, `per_page` at 500.

`/api/log/raw?stream=1` keeps the connection open and pushes the new bytes as
NDJSON, one message per second, so a reader never re-downloads the file:

```
{"type":"started","size":45370}          the client loads the history itself
{"type":"append","lines":["..."]}        complete lines appended since last tick
{"type":"reset"}                         the file shrank (rotation): reload
```

Only complete lines are sent (a trailing partial line waits for its newline), and
a rotation is reported instead of feeding the new file's bytes at a stale offset.

### Configuration

```bash
# read / write the entry config (it is just one of the listed files)
curl -H "Authorization: Bearer $TOKEN" \
  'http://192.168.1.1:1112/api/config/file?name=config.dae'
curl -X PUT -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"content":"..."}' \
  'http://192.168.1.1:1112/api/config/file?name=config.dae'

# split configs: list the editable files (entry + included fragments)
curl -H "Authorization: Bearer $TOKEN" http://192.168.1.1:1112/api/config/files

# read / save one fragment
curl -H "Authorization: Bearer $TOKEN" \
  'http://192.168.1.1:1112/api/config/file?name=config.d/dns.dae'
curl -X PUT -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"content":"..."}' \
  'http://192.168.1.1:1112/api/config/file?name=config.d/dns.dae'

# hot updates
curl -X POST -H "Authorization: Bearer $TOKEN" http://192.168.1.1:1112/api/config/reload
curl -X POST -H "Authorization: Bearer $TOKEN" http://192.168.1.1:1112/api/config/update
curl -X POST -H "Authorization: Bearer $TOKEN" http://192.168.1.1:1112/api/config/update/sub
curl -X POST -H "Authorization: Bearer $TOKEN" http://192.168.1.1:1112/api/config/update/dns
curl -X POST -H "Authorization: Bearer $TOKEN" http://192.168.1.1:1112/api/config/update/routing
curl -X POST -H "Authorization: Bearer $TOKEN" http://192.168.1.1:1112/api/config/update/global
curl -X POST -H "Authorization: Bearer $TOKEN" http://192.168.1.1:1112/api/config/update/api

# restart the service
curl -X POST -H "Authorization: Bearer $TOKEN" http://192.168.1.1:1112/api/system/restart
```

Every write is validated before it lands and keeps the previous version as
`.bak`. A fragment that makes the merged config unparseable is rejected with 400
and **rolled back**: a fragment cannot be validated alone (it has no `global`
section), so the candidate is installed, the entry is re-parsed as a whole, and
the file is restored if that fails.

> The layout is upstream's
> [split config](https://github.com/daeuniverse/dae/blob/main/docs/zh/configuration/separate-config.md):
> the entry file declares `include { config.d/*.dae }` and relative patterns
> resolve against the entry file's directory.

### Redirect Management

```bash
# List all outbounds with their redirect targets, in config declaration order
curl -H "Authorization: Bearer $TOKEN" http://192.168.1.1:1112/api/redirects

# Redirect an outbound to a different group
curl -X PUT -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"target":"tw"}' http://192.168.1.1:1112/api/redirects/fb

# Remove a redirect (empty target)
curl -X PUT -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"target":""}' http://192.168.1.1:1112/api/redirects/fb
```

### Priority Management

```bash
# List priorities (effective priority, add-latency offset, latency, networks,
# and the dialer selected per network)
curl -H "Authorization: Bearer $TOKEN" http://192.168.1.1:1112/api/dialers

# Change one dialer's priority
curl -X PUT -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"outbound":"hk","dialer":"hk-01","subtag":"sub3","priority":"0,3(,300ms)"}' \
  http://192.168.1.1:1112/api/dialers
```

`priority` is the annotation as written in the config (editable);
`current_priority` is the value after conditional rules and latency are resolved
(read-only -- never write it back); `add_latency_ms` is the offset added at
selection time (may be negative); `selected` reports the dialer chosen per
network type.

```bash
# Retired dialers: wrappers no live group selects any more but which still
# drain established connections / UDP endpoints
curl -H "Authorization: Bearer $TOKEN" http://192.168.1.1:1112/api/dialers/retired
# [{"name":"hk-01","active_connections":3}]
```

`/api/dialers/retired` returns only wrappers that are still open while draining,
as a bare array; closed wrappers disappear on their own. Retired outbound ids
are an internal reservation state and are not exposed here -- a later
`dae update sub` releases an id once no cached routing result names it. The
dialers panel shows this list read-only at the bottom.

> Redirects plus priorities give manual node switching: redirect a group to a
> single-node group, or raise one node's priority so traffic is forced through it.

### Reverse IP Lookup

```bash
curl -H "Authorization: Bearer $TOKEN" http://192.168.1.1:1112/api/lookup/1.2.3.4
```

### Routing Explain

```bash
curl -X POST -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"kind":"traffic","flow":{"protocol":"tcp","destination":{"ip":"1.1.1.1","port":443},"domain":"example.com"}}' \
  http://192.168.1.1:1112/api/explain
```

Explains why a traffic flow (`kind: "traffic"`) or DNS lookup (`"dns-request"`,
`"dns-response"`, `"dns-lookup"`) took its path — returning the matched rule,
trace steps, and input provenance without sending any DNS queries. Both the
connections and log panels use this endpoint behind their routing-explanation popup.

### Static DNS Entries

Entries declared under `dns.static` can be changed at runtime, no restart:

```bash
# List every entry
curl -H "Authorization: Bearer $TOKEN" http://192.168.1.1:1112/api/static

# Get / replace / delete one entry
curl -H "Authorization: Bearer $TOKEN" http://192.168.1.1:1112/api/static/local_nas
curl -X PUT -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"a":["192.168.16.42"],"aaaa":["fdfe::be24:11ff::1234"],"ttl":3600}' \
  http://192.168.1.1:1112/api/static/local_nas
curl -X DELETE -H "Authorization: Bearer $TOKEN" http://192.168.1.1:1112/api/static/local_nas
```

> Static DNS responses are **not** cached, so updates take effect immediately.

### Buffer Pools

```bash
curl -H "Authorization: Bearer $TOKEN" http://192.168.1.1:1112/api/buffer
```

Per-class gets/puts/`L1_hit`/`L2_hit`/pool-hit/alloc rates, `L1`/`L2` cache
occupancy, QUIC packet-buffer pools, and the shared memory budget, for spotting
a degraded relay or QUIC buffer.

To hunt a leak instead of measuring rates, record the caller stacks of every
buffer get and put, then dump one size class:

```bash
curl -H "Authorization: Bearer $TOKEN" "http://192.168.1.1:1112/api/buffer?track=1"
curl -H "Authorization: Bearer $TOKEN" "http://192.168.1.1:1112/api/buffer?stacks=4096"
curl -H "Authorization: Bearer $TOKEN" "http://192.168.1.1:1112/api/buffer?track=0"
```

Buffer memory budgets are computed centrally from the smallest of the cgroup
memory limit, `GOMEMLIMIT` and physical memory: a quarter (clamped to 8-64 MiB)
is shared across all userspace size classes, and an eighth of that userspace
budget (clamped to 1-8 MiB per ring) caps each `quic-go` packet-buffer ring
(`DAE_BUFFER_BUDGET_MB` overrides the userspace budget and scales the QUIC rings
proportionally). Userspace size classes include half-steps (`1.5 KiB`, `6 KiB`,
`12 KiB`, `20 KiB`, `24 KiB`, `40 KiB`, `48 KiB`, `72 KiB`) to avoid power-of-two
rounding waste on MTU/QUIC/TLS frames. Each class fronts its GC-surviving L2
ring with fixed GC-surviving L1 shards for lock-free/low-contention reuse and
demotes aged entries above the newest sixteenth (3-minute TTL) to a GC-cleared
fallback; a class whose occupancy stays at or below a quarter of its L2 ring
capacity for three consecutive sweeps (90 s apart) halves its ring, so idle
classes return to their initial size instead of holding peak memory.

A get stack whose count exceeds the matching put stack is the leak: the buffer
is acquired there and never returned. Recording is off by default (a stack
capture per buffer operation costs microseconds) and stacks accumulate until the
daemon restarts; `stacks` without tracking answers 503.

## DNS Enhancements

### Caching

A response of any qtype is cached for the longest TTL among its answer records
(A/AAAA, HTTPS/SVCB, TXT, ...), so `qtype=65` answers are served from the cache
too. An entry is retained for its record TTL **plus** `cache_stale_window`, so a
record that is still valid is never evicted early. Once its records expire the
entry is still served as a stale answer while a background refresh runs, one
flight per upstream:

```shell
dns {
  cache_stale_window: 1h     # retention/stale window past the record TTL
  min_save_ttl: 15s          # answers whose longest TTL is shorter are not cached
  optimistic_cache: true     # serve stale + refresh in the background (default)
  no_optimistic_cache {      # never answer these with stale data
    'suffix:lan'
    'full:dyn.example.com'
    'geosite:category-ads'
  }
}
```

`no_optimistic_cache` accepts the same keys as `qname(...)` (`full`, `suffix`,
`keyword`, `regex`, `geosite`). For those names an expired entry is treated as a
miss: the query is forwarded and the upstream's answer is returned as-is
(SERVFAIL if the upstream never answers). Fresh answers are still cached.

### ECH (Encrypted Client Hello)

With ECH the TLS ClientHello carries only a decoy public name and the real SNI
travels encrypted, so it cannot be sniffed. dae learns the public names from the
`ech` parameter of the HTTPS/SVCB answers it forwards (they always arrive before
the client connects); when a ClientHello carries the ECH extension **and** its
outer SNI is one of those names, the connection is treated as having no domain
and is routed by the IP rules instead of being misrouted under the decoy.
GREASE ECH, which keeps the real SNI, still sniffs normally.

### `dns_cache_tag` (`-l` annotation)

Dialers sharing the same `-l` tag use a shared DNS cache domain. This is useful when multiple dialers reside on the same VPS in the same region — they can safely share cached DNS results, reducing upstream queries:

```shell
group {
  mix {
    filter: subtag(sub1) && name(keyword:'新加坡') [dns_cache_tag: 'sg']
    filter: subtag(sub2) && name(keyword:'东京')   [dns_cache_tag: 'jp']
    policy: min_moving_avg
  }
}
```

### `ecs` (EDNS0 Client Subnet)

Queries forwarded through a proxy while carrying the client's ECS option make CDNs schedule by the client's region, yet the connection actually leaves from the exit IP: answers and connection path disagree, and the client subnet leaks through the tunnel. dae strips the client subnet by default (`dns { ecs: 'strip' }`), and allows a per-dialer override via the filter annotation:

```shell
group {
  mix {
    filter: subtag(sub1) [ecs: 'strip']           # remove the client subnet before forwarding (default)
    filter: subtag(sub2) [ecs: '203.0.113.0/24']  # announce this subnet so CDN answers match that region
    filter: subtag(sub3) [ecs: 'pass']            # forward the client's ECS option as-is
    policy: min_moving_avg
  }
}
```

Dialers applying different ECS policies never share cached DNS answers — the effective policy is mixed into the cache key, and a CIDR value has its host bits masked automatically.

### `race_tag` & `race_delay` (TLS, QUIC & DNS Racing / Hedged Dial)

Annotate dialers in the same group with a shared `race_tag` (and optional `race_delay`) to enable end-to-end TCP TLS first-reply (triggered on `ClientHello`), UDP QUIC `Initial` first-reply (on `udp_sniff_ports`), and DNS forwarding racing or hedged dialing:

```shell
group {
  sg {
    # Hedged dial: primary starts at 0ms; each backup waits its own race_delay (250ms here)
    # relative to t=0 (or launches at 0ms immediately if primary fails / returns empty EOF).
    filter: subtag(sub1) && name(regex:'tui_v6') [priority: '0,1(,200ms)', dns_cache_tag: 'sg', race_tag: 'sg', race_delay: '250ms']
    filter: subtag(sub2) && name(regex:'sg')     [priority: '0,1(,200ms)', dns_cache_tag: 'sg', race_tag: 'sg', race_delay: '250ms']

    # Heterogeneous handicap (VLESS peers race at 0ms; TUIC backup waits 150ms):
    # filter: subtag(sub1) && name(regex:'sg_vless') [add_latency: '-120ms', race_tag: 'sg', race_delay: '0ms']
    # filter: subtag(sub2) && name(regex:'my_tuic')  [race_tag: 'sg', race_delay: '150ms']

    # Immediate 0ms concurrent race:
    # filter: name(regex:'HK-1|HK-2') [race_tag: 'hk', race_delay: '0ms']
    policy: min_moving_avg
  }
}
```

How it works:

- **End-to-end first-byte latency**: Instead of racing `DialContext` (which returns locally in ~0ms on 0-RTT/multiplexed protocols like TUIC, Hysteria2 `fast_open`, and hot-pooled AnyTLS), dae buffers a complete, pure TLS `ClientHello`, replays it across up to **3** alive candidates supporting the connection's address family (`tcp4`/`tcp6`), and picks the first dialer to return a non-empty response chunk (without inspecting the reply payload for a TLS `ServerHello` header). Losers are immediately cancelled and closed without charging `ErrorCount` or `ReportUnavailable`.
- **UDP QUIC `Initial` racing (`udp_sniff_ports`, default `443`)**: Any UDP flow on `udp_sniff_ports` whose initial datagram(s) form a complete, pure QUIC `Initial` `ClientHello` (v1/v2/draft, single- or multi-packet, including ECH and SNI-less Initials) also races or hedges across up to **3** alive compatible candidates (`udp4`/`udp6`). The first candidate to return a non-empty reply datagram wins (without validating the QUIC reply header), and that datagram is forwarded to the client immediately before reading subsequent replies, preserving packet order. Losers are cancelled and closed without charging `ErrorCount` or `ReportUnavailable`. Non-QUIC UDP (games, WireGuard, WebRTC/STUN, etc.) and QUIC datagrams carrying coalesced `0-RTT` / non-`Initial` packets fall back safely without replaying bytes.
- **DNS forwarding support**: Non-static DNS upstreams (`udp://`, `tcp://`, `tls://`, `https://`, `h3://`, `quic://`, `tcp+udp://`) also race or hedge across up to **3** alive compatible dialers sharing the same `race_tag` on cache miss (AAAA queries automatically skip `NoIpv6` backups). Each candidate keeps its own `ecs` policy and saves its answer under its own `dns_cache_tag` (+ `ecs`) cache domain, so mixing different `dns_cache_tag` values under one `race_tag` never pollutes another region's cache. Cache hits stay on the fast path, `static(...)` upstreams are skipped, and DNS `race(...)` upstream groups launch all member primaries immediately at `0ms` while scheduling each member's `race_tag` backups independently at each backup's `race_delay` relative to `t=0` (or `0ms` on early primary failure).
- **Per-backup `race_delay` (default `200ms`)**: The selected primary dialer (`#1`) always launches immediately at `0ms` (its own `race_delay` is ignored for that round). Each of the up to 2 best alive backups (`#2` and `#3`, ranked by priority and effective latency) launches independently at its own `race_delay` relative to `t=0` (non-cumulative, independent of backup rank order). Primary is NOT cancelled when a backup's timer fires and can still win if it answers first. If primary fails or returns empty EOF early, all of its unlaunched backups launch immediately at `0ms`; an early backup failure does not prematurely launch sibling backups. This supports both homogeneous hedging (same `race_delay` on all filters) and heterogeneous protocol handicaps (e.g. VLESS `0ms` so same-protocol peers race immediately, TUIC `150ms` so it waits before joining as a backup). `race_delay` requires `race_tag` on the same filter line.
- **Safe fallback**: Non-TLS TCP traffic, fragmented TCP handshakes exceeding 16 KiB, TLS 1.3 0-RTT `early_data` (any trailing record after `ClientHello`), non-QUIC UDP traffic, multi-packet QUIC `Initial` handshakes exceeding 3600 bytes, and QUIC datagrams with coalesced `0-RTT` or other non-`Initial` packets are never replayed and fall back losslessly to the primary dialer. Note that reading the initial client bytes waits up to `sniffing_timeout` (default `200ms`) on server-speaks-first TCP protocols (e.g. SSH/SMTP).
- **Hot-reloadable**: Changes to `race_tag` / `race_delay` apply live via `dae update sub` and `dae update smart` without dropping existing connections.

### `dns/static`

Define static A, AAAA, and TXT records directly in the config. Then reference them in DNS routing via `static(name)`:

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

Force a DNS upstream query to use a specific outbound group:

```shell
qname(keyword:gemini, keyword:openai) -> proxy_dns(via: ai)
```

### `dns/race`

Define a race group in the `upstream` section — it queries its upstreams
concurrently and uses the first response:

```shell
upstream {
    race_dns: 'race(udp://1.1.1.1:53, udp://8.8.8.8:53)'
}
```

Reference it from routing by tag:

```shell
qname(geosite:gfw) -> race_dns
```

Members may be raw links or the tags of other upstreams. The group can also be
bound to an outbound group at the reference site — every member is then dialed
through that group while still picking the best node inside it:

```shell
qname(geosite:gfw) -> race_dns(via: ai)
```

Cached answers are picked in config order: the first member with a fresh entry
answers without dialing. Otherwise the first expired entry is served as a stale
answer while every member holding one is refreshed in the background — one
flight per member, so that refresh races the group as well.

`AAAA` queries skip members whose dialer cannot proxy IPv6 and are answered
empty only when no member can. The race covers the forwarding step: response
rules run on the winning answer, and a rule that sends the query back to the
group starts another round against its members. Tags must be unique, and a
group with a single member is not a group at all: at load time its tag binds
straight to that upstream, exactly as if it had been declared directly.

### `dns/response`

The `response` block matches a DNS **response** — by the upstream that answered
it, the response code, the IPs in the answer, the qtype, or the client — and
then accepts it, rejects it, or re-resolves the query through another upstream.
The canonical use is anti-poisoning: if a domestic upstream answers a non-CN IP
for a foreign name, re-query through another upstream — a race group is allowed
as the target, in which case its members are queried concurrently again:

```shell
response {
  rcode(nxdomain) -> accept   # names that don't exist: accept, don't re-resolve
  !upstream(race_dns) && !ip(geoip:private) && !ip(geoip:cn) -> race_dns
  fallback: accept
}
```

Notes:

- `rcode(...)` matches the response code: `noerror`, `formerr`, `servfail`,
  `nxdomain`, `notimp`, `refused`, ... (case-insensitive) or the number
  (`rcode(3)`). An NXDOMAIN carries no answer IPs, so `ip(...)` never matches
  it — without an rcode rule, every NXDOMAIN from that upstream triggers a
  re-resolution round-trip. Trade-off: a name its upstream answers with
  NXDOMAIN is no longer recovered by the re-resolution.
- `upstream(<race tag>)` matches a response answered by **any member** of that
  race group (the group itself never answers; responses are attributed to the
  member that did). A race group works as the re-resolution target too; the
  lookup-depth bound spans the expansion, so a rule that does not exclude the
  group's members converges to SERVFAIL instead of looping forever.
- `upstream(...)` matches the upstream the response came from. A bare name also
  covers the `via:`-bound shadow members: a response answered through
  `race_dns(via: ai)` matches `upstream(cf_dns)`, `upstream('cf_dns(ai)')`, or
  the group as a whole (`upstream(race_dns)`).
- `ip(...)` also matches the addresses an SVCB/HTTPS answer advertises in its
  `ipv4hint`/`ipv6hint` parameters, so IP rules such as `ip(geoip:cn)` apply to
  `qtype=65` responses as well. An answer without hints (including NODATA)
  matches no IP rule.
- Excluding the re-resolution target with `!upstream(...)` is required: it stops
  the re-resolved answer from matching the same rule again and exhausting the
  lookup-depth bound (3), which would turn the query into SERVFAIL.
- `!ip(geoip:private)` keeps LAN/static answers out of the re-resolution: they
  are intentional answers, and public upstreams would only replace them with
  NXDOMAIN.
- `ip(empty)` matches an answer with **no address records at all** (NODATA —
  e.g. the `AAAA` of a domain without IPv6; an emptied reject parses to zero
  records too). `ip(<cidr>)` never matches an empty set, and `!ip(<cidr>)` hits
  both empty and non-empty-foreign answers, so `ip(empty)` is the only way to
  tell "no records" apart from "records, all foreign". Gating the upgrade with
  `!ip(empty)` keeps the (proxied) re-resolution from firing on every AAAA
  query for a domain that simply has no IPv6; `!ip(empty) && !ip(geoip:cn)`
  upgrades only answers that actually carry a suspicious address.
  `ip(empty, <cidr>, ...)` is a plain union like any other `ip(...)`: it matches
  an empty answer or one whose address falls in the CIDRs (adjacent `ip()` rules
  with the same outbound are merged into exactly this shape).
- Re-resolved answers are cached like ordinary ones, so subsequent queries hit
  the cache and only re-run the (cheap) response matching.
- `!` negation, multiple values (`upstream(a, b)` = a OR b), and `&&` chaining
  with the other matchers (`qtype`, `rcode`, `ip`, `mac`, `sip`, `qname`) all work.
- Everything else falls back to `fallback:` (`accept` or `reject`).

### `dns/mac` + `dns/sip`

Per-client DNS filtering based on MAC address or source IP:

```shell
qtype(aaaa) && mac('11:22:33:44:55:66') -> reject
qtype(aaaa) && sip(192.168.1.100) -> reject
```

### DNS Pool Tuning

Control DNS connection pooling behavior per forwarder (keyed by upstream + dialer + target):

```shell
dns {
  udp_pool_size: 10     # UDP connections per forwarder
  udp_pool_ttl: 10m     # TTL for idle UDP connections
  tcp_pool_size: 2      # TCP connections per forwarder
  tcp_pool_ttl: 30s     # TTL for idle TCP connections
}
```

## Supported Protocols

| Protocol | Schemes | Notes |
|---|---|---|
| HTTP(S) | `http`, `https` | Generic HTTP CONNECT proxy |
| Socks5 | `socks`, `socks5` | |
| Shadowsocks | `ss`, `shadowsocks` | AEAD, stream ciphers, SS2022 (`2022-blake3-aes-*`), simple-obfs, v2ray-plugin (WS+TLS) |
| ShadowsocksR | `ssr`, `shadowsocksr` | |
| VMess | `vmess` | AEAD, alterID=0; TCP, WS, TLS, gRPC, Meek, HTTPUpgrade |
| VLESS | `vless` | Reality, gRPC, Meek, HTTPUpgrade, mux, smux |
| Trojan | `trojan`, `trojan-go` | trojan-gfw and trojan-go |
| Tuic | `tuic` | v5 |
| Juicity | `juicity` | |
| Hysteria2 | `hysteria2`, `hy2` | |
| AnyTLS | `anytls` | |
| MASQUE | `masque` | HTTP/3 CONNECT & RFC 9298 CONNECT-UDP over QUIC datagrams |
| Snell | `snell` | v4 (v5 TCP compatible) & v6 (`default` / `unshaped` / `unsafe-raw`), TCP reuse pool (with idle warm-up), UDP-over-TCP, simple-obfs (v4/v5), ShadowTLS (v2/v3), multi-user `userkey` |
| Proxy chain | `->` | Static chaining with `->` / `next_hop` (single node), plus dynamic group chaining via group/filter `via` |

See [docs/en/proxy-protocols.md](./docs/en/proxy-protocols.md) for URI schemas and details.

### VLESS Mux & SMux

VLESS supports both v2ray-native mux and sing-box smux for connection multiplexing. Add these query parameters to the VLESS node link:

| Parameter | Type | Default | Description |
|---|---|---|---|
| `mux` / `multiplex` | bool | `false` | Enable v2ray-native mux |
| `smux` | bool | `false` | Enable sing-box smux |
| `mux_concurrency` | int | `8` | Max concurrent streams per connection |
| `mux_idle_timeout` | int | `300` | Idle timeout in seconds before closing a sub-connection |

> **Note:** `mux` and `smux` are incompatible with `flow` (e.g. `xtls-rprx-vision`).

Example:

```
vless://uuid@host:port?type=tcp&security=reality&smux=1&mux_concurrency=4&mux_idle_timeout=120#NodeName
```

### AnyTLS Idle Session

AnyTLS supports maintaining a pool of idle sessions to avoid the overhead of establishing new connections. Configure via URL query parameters:

| Parameter | Type | Default | Description |
|---|---|---|---|
| `minIdleSession` | int | `0` | Minimum idle sessions kept alive for immediate use |
| `idleCheckInterval` | duration | — | How often to scan for expired idle sessions (e.g. `30s`) |
| `idleTimeout` | duration | — | Max lifetime of an idle session before recycling (e.g. `5m`) |

Example:

```
anytls://user@host:port?minIdleSession=2&idleCheckInterval=30s&idleTimeout=5m#NodeName
```

### Snell

Snell supports v4 (compatible with v5 TCP) and v6 over TCP and UDP-over-TCP, with optional TCP session reuse (background drain + async single-flight idle warm-up). Configure via `snell://<psk>@<host>:<port>?...#NodeName` (or `?psk=...`; percent-encode `:` if present in the userinfo PSK):

| Parameter | Type | Default | Description |
|---|---|---|---|
| `version` / `v` | int | `4` | Protocol version: `4`, `5` (v5 TCP wire-compatible with v4; QUIC mode unsupported), or `6` (requires 12–255 byte PSK) |
| `mode` | string | `default` | v6 only: `default` (traffic-shaped), `unshaped`, or `unsafe-raw` |
| `userkey` / `client_id` | string | — | Optional multi-user client key (up to 255 bytes) |
| `reuse` | bool | `false` | Enable TCP session reuse pool with background drain and single-flight idle warm-up |
| `max_idle` | int | `10` | Max idle sessions in the reuse pool (`0` uses default `10`; max `1024`; warm-hit replenishment requires `max_idle >= 2`) |
| `obfs` | string | — | v4/v5 only: simple-obfs `http` or `tls` (optional `obfs_host`, `obfs_uri`; mutually exclusive with ShadowTLS) |
| `stls` | string | — | Optional ShadowTLS transport (`2` or `3`) with `stlspass`, `stlsni`, `stlsstrict`, `fp`, `alpn`, `allowInsecure` |

Examples:

```
snell://your-v6-psk-at-least-12-bytes@host:port?version=6&mode=default&reuse=1&max_idle=10#Snell-v6
snell://your-psk@host:port?version=5&reuse=1&obfs=tls&obfs_host=cloudfront.net#Snell-v5
```

## Getting Started

Please refer to the [Quick Start Guide](./docs/en/README.md) for kernel requirements, installation, and minimal configuration.

A full example config is available at [example_next.dae](./example_next.dae).

## License

[AGPL-3.0 (C) daeuniverse](https://github.com/daeuniverse/dae/blob/main/LICENSE)

## Acknowledgements

- Original [dae](https://github.com/daeuniverse/dae) project by daeuniverse
- [dae-next](https://github.com/LostAttractor/dae) by LostAttractor
- All [contributors](https://github.com/daeuniverse/dae/graphs/contributors)
