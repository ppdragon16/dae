/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package config

type Desc map[string]string

var SectionSummaryDesc = Desc{
	"subscription": "Subscriptions defined here will be resolved as nodes and merged as a part of the global node pool.\nSupport to give the subscription a tag, and filter nodes from a given subscription in the group section.",
	"node":         "Nodes defined here will be merged as a part of the global node pool.",
	"dns": `DNS config. See more at https://github.com/daeuniverse/dae/blob/main/docs/en/configuration/dns.md.
ecs: Default EDNS0 Client Subnet policy for queries forwarded to upstreams. 'strip' (default) removes any client-subnet option, so answers follow the resolver's view of the exit IP and the client subnet is not leaked through the proxy. 'pass' forwards queries as-is. Per-dialer [ecs: ...] filter annotations override this default.`,
	"group": "Node group. Groups defined here can be used as outbounds in section \"routing\".",
	"routing": `Traffic follows this routing. See https://github.com/daeuniverse/dae/blob/main/docs/en/configuration/routing.md for full examples.
Notice: domain traffic split will fail if DNS traffic is not taken over by dae.
Built-in outbound: direct, must_direct, block.
Available functions: domain, sip, dip, sport, dport, ipversion, l4proto, pname, mac.
Available keys in domain function: suffix, keyword, regex, full. No key indicates suffix.
domain: Match domain.
sip: Match source IP. CIDR format is also supported.
dip: Match dest IP. CIDR format is also supported.
sport: Match source port. Range like 8000-9000 is also supported.
dport: Match dest port. Range like 8000-9000 is also supported.
ipversion: Match IP version. Available values: 4, 6.
l4proto: Match level 4 protocol. Available values: tcp, udp.
pname: Match process name. It only works on WAN mode and for localhost programs.
mac: Match source MAC address. It works on LAN mode.`,
}

var SectionDescription = map[string]Desc{
	"GlobalDesc": GlobalDesc,
	"ApiDesc":    ApiDesc,
	"DnsDesc":    DnsDesc,
	"GroupDesc":  GroupDesc,
}

var ApiDesc = Desc{
	"listen":                      "Address of the JSON control API, e.g. '127.0.0.1:1112'. Empty (default) keeps the API off; the whole section is optional.",
	"token":                       "Bearer token for the JSON control API. Required whenever listen is set.",
	"ui_dir":                      "Directory of static dashboard files served unauthenticated under /ui/. Empty keeps /ui off; paths may not escape the directory. A missing directory only disables /ui/ (the API keeps serving and logs a warning).",
	"clients_file":                "Optional file naming dashboard clients: one 'IP-or-MAC name' per line ('#' for comments). The dashboard resolves a source address through the host's DHCP leases, static hosts and neighbour table; this file is the fallback for addresses it cannot identify (a WireGuard peer on 10.0.0.3 has no lease and a zero MAC). Empty (default) disables it.",
	"clients_leases":              "Optional dnsmasq lease file the dashboard reads client names from. Empty (default) probes /tmp/dhcp.leases (OpenWrt), then /var/lib/misc/dnsmasq.leases, /var/lib/dnsmasq/dnsmasq.leases and /run/dnsmasq/dnsmasq.leases.",
	"clients_hosts":               "Optional file of fixed name/mac/ip entries: OpenWrt's UCI '/etc/config/dhcp' (the default when empty) or an ethers-style 'MAC IP name' file such as /etc/ethers.",
	"dns_top_dir":                 "Directory of the DNS 'top domains' table served by GET /api/dns: queries counted per registrable domain (eTLD+1) in one-hour slots, 24 slots kept, at most 500 domains (the least queried are folded into an '(other)' row). Empty (default) disables it. A background goroutine rewrites one file per minute; the query path never waits on disk. Put it on a tmpfs to spare the flash.",
	"metrics_history_dir":         "Directory of the internal metrics time series behind GET /api/metrics/history. Empty (default) disables the collector. Put it on a tmpfs if you want to spare the flash: the history is a dashboard cache, not durable data.",
	"metrics_history_step":        "Sampling interval, e.g. '30s'; must be positive when metrics_history_dir is set. One sample costs about 1 KiB (every series' value on one line).",
	"metrics_history_max_size_mb": "Total size budget of the history directory in MB; the oldest files are dropped first. Zero or negative falls back to 10.",
}

var GlobalDesc = Desc{
	"tproxy_port":           "tproxy port to listen on. It is NOT a HTTP/SOCKS port, and is just used by eBPF program.\nIn normal case, you do not need to use it.",
	"tproxy_port_protect":   "Set it true to protect tproxy port from unsolicited traffic. Set it false to allow users to use self-managed iptables tproxy rules.",
	"so_mark_from_dae":      "If not zero, traffic sent from dae will be set SO_MARK. It is useful to avoid traffic loop with iptables tproxy rules.",
	"log_level":             "Log level: error, warn, info, debug, trace.",
	"tcp_check_url":         "Node connectivity check.\nHost of URL should have both IPv4 and IPv6 if you have double stack in local.\nConsidering traffic consumption, it is recommended to choose a site with anycast IP and less response.",
	"tcp_check_http_method": "The HTTP request method to `tcp_check_url`. Use 'HEAD' by default because some server implementations bypass accounting for this kind of traffic.",
	"udp_check_dns":         "This DNS will be used to check UDP connectivity of nodes. And if dns_upstream below contains tcp, it also be used to check TCP DNS connectivity of nodes.\nThis DNS should have both IPv4 and IPv6 if you have double stack in local.",
	"check_interval":        "Interval of connectivity check for TCP and UDP",
	"check_tolerance":       "Group will switch node only when new_latency <= old_latency - tolerance.",
	"lan_interface":         "The LAN interface to bind. Use it if you want to proxy LAN.",
	"wan_interface":         "The WAN interface to bind. Use it if you want to proxy localhost. Use \"auto\" to auto detect.",
	"allow_insecure":        "Allow insecure TLS certificates. It is not recommended to turn it on unless you have to.",
	"dial_mode": `Optional values of dial_mode are:
1. "ip". Dial proxy using the IP from DNS directly. This allows your ipv4, ipv6 to choose the optimal path respectively, and makes the IP version requested by the application meet expectations. For example, if you use curl -4 ip.sb, you will request IPv4 via proxy and get a IPv4 echo. And curl -6 ip.sb will request IPv6. This may solve some weird full-cone problem if your are be your node support that.Sniffing will be disabled in this mode.
2. "domain". Dial proxy using the domain from sniffing. This will relieve DNS pollution problem to a great extent if have impure DNS environment. Generally, this mode brings faster proxy response time because proxy will re-resolve the domain in remote, thus get better IP result to connect. This policy does not impact routing. That is to say, domain rewrite will be after traffic split of routing and dae will not re-route it.
3. "domain+". Based on domain mode but do not check the reality of sniffed domain. It is useful for users whose DNS requests do not go through dae but want faster proxy response time. Notice that, if DNS requests do not go through dae, dae cannot split traffic by domain.
4. "domain++". Based on domain+ mode but force to re-route traffic using sniffed domain to partially recover domain based traffic split ability. It doesn't work for direct traffic and consumes more CPU resources.`,
	"disable_waiting_network":      "Disable waiting for network before pulling subscriptions.",
	"auto_config_kernel_parameter": "Automatically configure Linux kernel parameters like ip_forward and send_redirects. Check out https://github.com/daeuniverse/dae/blob/main/docs/en/user-guide/kernel-parameters.md to see what will dae do.",
	"sniffing_timeout":             "TCP-only: the budget for waiting for the peer's first data before TCP sniffing gives up, doubled for ports 80 and 443. Connections whose outbound the kernel already decided relay immediately and only classify in the background for the log; the wait applies to connections punted for control-plane routing, where the sniffed domain picks the outbound. UDP sniffing (udp_sniff_ports) works per datagram and does not use this. Set it higher is useful in high latency network.",
	"udp_sniff_ports":              "Enable QUIC sniffing on these destination ports. By default, it is 443 for HTTP/3. This is useful for sniffing protocols like SRT that run on non-standard ports.",
	"tls_implementation":           "TLS implementation. \"tls\" is to use Go's crypto/tls. \"utls\" is to use uTLS, which can imitate browser's Client Hello.",
	"utls_imitate":                 "The Client Hello ID for uTLS to imitate, e.g. chrome_auto, chrome_102, firefox_105, safari_16_0, ios_14. This takes effect only if tls_implementation is utls. It also determines the User-Agent and browser headers sent by ws/httpupgrade/grpc/REALITY so the cleartext layer matches the TLS fingerprint.",
	"ca_path":                      "Optional path to a PEM file whose root CA certificates are appended to the system pool for outbound TLS/uTLS and QUIC connections; per-node ?ca= / ?ca_path= overrides it.",
	"mptcp":                        "Enable Multipath TCP.  If is true, dae will try to use MPTCP to connect all nodes, but it will only take effects when the node supports MPTCP. It can use for load balance and failover to multiple interfaces and IPs.",
}

var DnsDesc = Desc{
	"ipversion_prefer":    "For example, if ipversion_prefer is 4 and the domain name has both type A and type AAAA records, the dae will only respond to type A queries and response empty answer to type AAAA queries.",
	"fixed_domain_ttl":    "Give a fixed ttl for domains. Zero means that dae will request to upstream every time and not cache DNS results for these domains.",
	"optimistic_cache":    "Whether an expired cached answer may be served immediately (stale) while it is refreshed in the background. Default true.",
	"cache_stale_window":  "How long past its record TTL an entry is retained, so an expired answer can still be served while refreshing. Default 1h; 0 drops the entry as soon as its records expire.",
	"no_optimistic_cache": "Domain sets whose expired answers must not be served stale: they are re-queried instead (SERVFAIL when the upstream does not answer). Same keys as qname(...): full, suffix, keyword, regex, geosite.",
	"min_save_ttl":        "Answers whose longest TTL is shorter than this are not cached. Default 15s.",
	"upstream":            "Value can be scheme://host:port, where the scheme can be tcp/udp/tcp+udp.\nIf host is a domain and has both IPv4 and IPv6 record, dae will automatically choose IPv4 or IPv6 to use according to group policy (such as min latency policy).\nPlease make sure DNS traffic will go through and be forwarded by dae, which is REQUIRED for domain routing.\nIf dial_mode is \"ip\", the upstream DNS answer SHOULD NOT be polluted, so domestic public DNS is not recommended.",
	"request": `DNS requests will follow this routing.
Built-in outbound: asis, reject.
Available functions: qname, qtype, static.
Race groups are defined in the "upstream" section, e.g. race_dns: 'race(udp://1.1.1.1:53,udp://8.8.8.8:53)', and referenced from routing by tag (-> race_dns). A race group queries its upstreams concurrently and uses the first response. Optionally bind it to an outbound at the reference site: -> race_dns(via: ai). A cached answer comes from the first member holding a fresh entry; expired entries are served stale while every member holding one is refreshed in the background. AAAA queries skip members that cannot proxy IPv6; the tag must be unique, and a single-member group is simply that upstream.`,
	"response": `DNS responses will follow this routing.
ip(empty) matches an answer with no address records at all; operands form a union, so ip(empty, <cidr>, ...) matches an empty answer or one whose address falls in the CIDRs.
Built-in outbound: accept, reject.
Available functions: qname, qtype, ip, upstream.
A race group may be the re-resolution target (its members are queried concurrently again). Keep excluding it with !upstream(<tag>) so the re-resolved answer does not match the same rule again.`,
}

var GroupDesc = Desc{
	"filter": `Filter nodes from the global node pool defined by the "subscription" and "node" sections.
Available functions: name, subtag. Not operator is supported.
Available keys in name function: keyword, regex. No key indicates full match.
Available keys in subtag function: regex. No key indicates full match.
Available annotations: priority, add_latency, dns_cache_tag, ecs, race_tag, race_delay, via.
dns_cache_tag: Group dialers sharing the same DNS cache domain. Dialers with the same non-empty tag share DNS cache entries (useful when multiple dialers are on the same VPS in the same region), while dialers with different tags are isolated. When empty, falls back to per-group caching. Syntax: [dns_cache_tag: 'my_region']
ecs: Per-dialer EDNS0 Client Subnet policy for queries forwarded through this dialer. 'strip' removes any client-subnet option before forwarding (answers then follow the resolver's view of the exit IP, and the client subnet is not leaked through the proxy). A CIDR prefix (e.g. '203.0.113.0/24', host bits are masked) injects or replaces the client-subnet option so CDN answers match that region. 'pass' forwards queries as-is, overriding the dns.ecs global default for this dialer. Absent means the dns.ecs default applies. Syntax: [ecs: 'strip'] or [ecs: '203.0.113.0/24'] or [ecs: 'pass']
race_tag: Group alive dialers within the same group for TCP TLS first-byte (ClientHello -> ServerHello), UDP QUIC Initial first-reply (on udp_sniff_ports, default 443), and non-static DNS forwarding racing / hedged dialing (up to 3 candidates per connection/upstream, covering udp://, tcp://, tls://, https://, h3://, quic://, and tcp+udp:// DNS upstreams as well as both per-connection and 0-RTT/multiplexed proxy protocols such as TUIC, Hysteria2, and AnyTLS). For DNS, each candidate uses its own ecs policy and stores its answer under its own dns_cache_tag (+ ecs) cache domain; DNS race(...) upstream groups also launch all member primaries immediately at 0ms and schedule each member's race_tag backups independently at each backup's race_delay relative to t=0 (or 0ms on early primary failure). Non-TLS TCP traffic, TLS 1.3 0-RTT early data, non-QUIC UDP traffic (games, WireGuard, WebRTC/STUN, etc.), and QUIC datagrams carrying coalesced 0-RTT or other non-Initial packets safely fall back to the primary dialer without replaying bytes; note that reading initial client bytes waits up to sniffing_timeout (default 200ms) on server-speaks-first TCP protocols (e.g. SSH/SMTP). Syntax: [race_tag: 'hk']
race_delay: Launch delay relative to t=0 (non-cumulative) when this dialer participates as a backup in a race_tag round (ignored when selected as primary, which always starts at 0ms). '0ms' launches immediately alongside the primary; omitted defaults to '200ms' (early failure/EOF of the primary launches all its unlaunched backups immediately at 0ms). Works for both homogeneous hedging (same delay on all lines) and heterogeneous protocol handicaps (e.g. VLESS '0ms' + TUIC '150ms'). Requires race_tag on the same filter line. Syntax: [race_tag: 'hk', race_delay: '150ms']
via: Override the group's via for nodes matched by this filter line. Specify an outbound group name to dynamically dial through it (e.g. [via: 'my_group']), or 'direct' to connect directly and opt out of a group-level via.
`,
	"policy": `Dialer selection policy. For each new connection, select a node as dialer from group by this policy.
Available values: random, fixed, min, min_avg10, min_moving_avg.
random: Select randomly.
fixed: Select the fixed node. Connectivity check will be disabled.
min: Select node by the latency of last check.
min_avg10: Select node by the average of latencies of last 10 checks.
min_moving_avg: Select node by the moving average of latencies of checks, which means more recent latencies have higher weight.
`,
	"next_hop":              "Specify a node name as the next hop dialer. All dialers in this group will use the specified node as their next dialer instead of direct connection.",
	"via":                   "Specify an outbound group name as the dynamic upstream hop dialer for all nodes in this group (supports dynamic policies such as min_moving_avg). Group dependencies are validated as a DAG at load and reload time. 'direct' is a no-op.",
	"tcp_check_url":         "Override global config.",
	"tcp_check_http_method": "Override global config.",
	"udp_check_dns":         "Override global config.",
	"check_interval":        "Override global config.",
	"check_tolerance":       "Override global config.",
}
