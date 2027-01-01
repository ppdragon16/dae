/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package config

import (
	"fmt"
	"reflect"
	"time"

	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/pkg/config_parser"
)

var (
	Version string
)

type Global struct {
	TproxyPort        uint16 `mapstructure:"tproxy_port" default:"12345"`
	TproxyPortProtect bool   `mapstructure:"tproxy_port_protect" default:"true"`
	// TproxyReuseport is the number of tproxy listener sockets per l4proto.
	// >1 creates a SO_REUSEPORT listener pool and spreads packets by flow
	// hash via bpf_sk_assign, improving multi-core receive scaling under
	// high pps. Requires kernel >= 6.6 for sk_assign to reuseport sockets.
	TproxyReuseport uint8  `mapstructure:"tproxy_reuseport" default:"1"`
	SoMarkFromDae   uint32 `mapstructure:"so_mark_from_dae"`
	LogLevel        string `mapstructure:"log_level" default:"info"`
	// We use DirectTcpCheckUrl to check (tcp)*(ipv4/ipv6) connectivity for direct.
	//DirectTcpCheckUrl string `mapstructure:"direct_tcp_check_url" default:"http://www.qualcomm.cn/generate_204"`
	// TcpCheckUrl                []string      `mapstructure:"tcp_check_url" default:"http://cp.cloudflare.com,1.1.1.1,2606:4700:4700::1111"`
	// TcpCheckHttpMethod         string        `mapstructure:"tcp_check_http_method" default:"HEAD"` // Use 'HEAD' because some server implementations bypass accounting for this kind of traffic.
	UdpCheckDns                    []string               `mapstructure:"udp_check_dns" default:"dns.google:53,8.8.8.8,2001:4860:4860::8888"`
	CheckInterval                  time.Duration          `mapstructure:"check_interval" default:"30s"`
	SubscriptionAutoUpdateInterval time.Duration          `mapstructure:"subscription_auto_update_interval" default:"0"`
	CheckTolerance                 time.Duration          `mapstructure:"check_tolerance" default:"0"`
	LanInterface                   []string               `mapstructure:"lan_interface"`
	WanInterface                   []string               `mapstructure:"wan_interface"`
	AllowInsecure                  bool                   `mapstructure:"allow_insecure" default:"false"`
	DialTargetOverride             bool                   `mapstructure:"dial_target_override" default:"true"`
	RerouteMode                    consts.RerouteMode     `mapstructure:"reroute_mode" default:"while_needed"`
	SniffVerifyMode                consts.SniffVerifyMode `mapstructure:"sniff_verify_mode" default:"loose"`
	SniffingTimeout                time.Duration          `mapstructure:"sniffing_timeout" default:"100ms"`
	DisableWaitingNetwork          bool                   `mapstructure:"disable_waiting_network" default:"false"`
	AutoConfigKernelParameter      bool                   `mapstructure:"auto_config_kernel_parameter" default:"false"`
	TlsImplementation              string                 `mapstructure:"tls_implementation" default:"tls"`
	UtlsImitate                    string                 `mapstructure:"utls_imitate" default:"chrome_auto"`
	TlsFragment                    bool                   `mapstructure:"tls_fragment" default:"false"`
	TlsFragmentLength              string                 `mapstructure:"tls_fragment_length" default:"50-100"`
	TlsFragmentInterval            string                 `mapstructure:"tls_fragment_interval" default:"10-20"`
	// EchDns sets the default DNS/DoH server (e.g. "https://1.1.1.1/dns-query"
	// or "1.1.1.1:53") used for outbound ECH HTTPS RR queries; per-link
	// ?ech_dns= overrides it.
	EchDns string `mapstructure:"ech_dns"`
	// CaPath appends PEM root CA certificates from this file to the system
	// root pool for outbound TLS/uTLS and QUIC connections; per-node ?ca= /
	// ?ca_path= overrides it.
	CaPath           string `mapstructure:"ca_path"`
	PprofPort        uint16 `mapstructure:"pprof_port" default:"0"`
	Mptcp            bool   `mapstructure:"mptcp" default:"false"`
	FallbackResolver string `mapstructure:"fallback_resolver" default:"8.8.8.8:53"`
	BandwidthMaxTx   string `mapstructure:"bandwidth_max_tx" default:"0"`
	BandwidthMaxRx   string `mapstructure:"bandwidth_max_rx" default:"0"`
	// BandwidthRTT is the RTT assumption used to convert bandwidth_max_rx
	// into QUIC receive-window maxima (window ~= rate * RTT). It only affects
	// QUIC outbounds (tuic/juicity/hysteria2); per-link ?rtt= overrides it.
	BandwidthRTT           time.Duration `mapstructure:"bandwidth_rtt" default:"200ms"`
	NoConnectivityTrySniff bool          `mapstructure:"no_connectivity_try_sniff" default:"true"`
	UdpSniffPorts          []string      `mapstructure:"udp_sniff_ports" default:"443"`
	NoConnectivityBehavior string        `mapstructure:"no_connectivity_behavior" default:"block"`
	// UnexpectedExitBehavior decides what the eBPF data path does when the
	// control plane dies without unwinding (panic, SIGKILL): "bypass" keeps
	// every packet flowing, "block" drops everything except DNS, and
	// "respect_routing" keeps kernel-direct flows while dropping the ones that
	// would have needed the control plane.
	UnexpectedExitBehavior string        `mapstructure:"unexpected_exit_behavior" default:"bypass"`
	UDPHopInterval         time.Duration `mapstructure:"udphop_interval" default:"30s"`
	EnableTrafficLog       bool          `mapstructure:"enable_traffic_log" default:"false"`
}

type FunctionOrString any

func FunctionOrStringToFunctionE(fs FunctionOrString) (*config_parser.Function, error) {
	switch fs := fs.(type) {
	case string:
		return &config_parser.Function{Name: fs}, nil
	case *config_parser.Function:
		if fs == nil {
			return nil, fmt.Errorf("invalid fallback: nil function")
		}
		return fs, nil
	case []*config_parser.Function:
		if len(fs) == 1 && fs[0] != nil {
			return fs[0], nil
		}
		return nil, fmt.Errorf("invalid fallback: expected a single outbound/function, got %d functions", len(fs))
	default:
		return nil, fmt.Errorf("unknown type of 'fallback': %T", fs)
	}
}

func FunctionOrStringToFunction(fs FunctionOrString) (f *config_parser.Function) {
	f, err := FunctionOrStringToFunctionE(fs)
	if err != nil {
		panic(err.Error())
	}
	return f
}

type FunctionListOrString any

func FunctionListOrStringToFunctionListE(fs FunctionListOrString) ([]*config_parser.Function, error) {
	switch fs := fs.(type) {
	case string:
		return []*config_parser.Function{{Name: fs}}, nil
	case *config_parser.Function:
		if fs == nil {
			return nil, fmt.Errorf("invalid policy: nil function")
		}
		return []*config_parser.Function{fs}, nil
	case []*config_parser.Function:
		return fs, nil
	default:
		return nil, fmt.Errorf("unknown type of 'policy' in section group: %T", fs)
	}
}

func FunctionListOrStringToFunctionList(fs FunctionListOrString) (f []*config_parser.Function) {
	f, err := FunctionListOrStringToFunctionListE(fs)
	if err != nil {
		panic(err.Error())
	}
	return f
}

type Group struct {
	Name string `mapstructure:"_"`

	Redirect         string                      `mapstructure:"redirect"`
	Filter           [][]*config_parser.Function `mapstructure:"filter" repeatable:""`
	FilterAnnotation [][]*config_parser.Param    `mapstructure:"_"`
	Policy           FunctionListOrString        `mapstructure:"policy" required:""`
	NextHop          string                      `mapstructure:"next_hop"`
	Via              string                      `mapstructure:"via"`

	// TcpCheckUrl        []string      `mapstructure:"tcp_check_url"`
	// TcpCheckHttpMethod string        `mapstructure:"tcp_check_http_method"`
	UdpCheckDns    []string      `mapstructure:"udp_check_dns"`
	CheckInterval  time.Duration `mapstructure:"check_interval"`
	CheckTolerance time.Duration `mapstructure:"check_tolerance"`
}

type DnsRequestRouting struct {
	Rules    []*config_parser.RoutingRule `mapstructure:"_"`
	Fallback FunctionOrString             `mapstructure:"fallback" required:""`
}
type DnsResponseRouting struct {
	Rules    []*config_parser.RoutingRule `mapstructure:"_"`
	Fallback FunctionOrString             `mapstructure:"fallback" required:""`
}
type DnsRouting struct {
	Request  DnsRequestRouting  `mapstructure:"request"`
	Response DnsResponseRouting `mapstructure:"response"`
}
type KeyableString string
type DnsStaticEntry struct {
	A    []string `mapstructure:"a"`
	AAAA []string `mapstructure:"aaaa"`
	TXT  []string `mapstructure:"txt"`
	TTL  uint32   `mapstructure:"ttl"`
}

type Dns struct {
	IpVersionPrefer int                       `mapstructure:"ipversion_prefer"`
	FixedDomainTtl  []KeyableString           `mapstructure:"fixed_domain_ttl"`
	Upstream        []KeyableString           `mapstructure:"upstream"`
	Static          map[string]DnsStaticEntry `mapstructure:"static"`
	Routing         DnsRouting                `mapstructure:"routing"`
	MinSniffingTtl  time.Duration             `mapstructure:"min_sniffing_ttl" default:"24h"`
	EnableCache     bool                      `mapstructure:"enable_cache" default:"true"`
	// OptimisticCache serves an expired entry immediately (stale) while it is
	// refreshed in the background. NoOptimisticCache lists domain sets that
	// must not be served stale; they accept the same keys as qname(...) in
	// dns.routing.
	OptimisticCache   bool     `mapstructure:"optimistic_cache" default:"true"`
	NoOptimisticCache []string `mapstructure:"no_optimistic_cache"`
	// CacheStaleWindow is how long past its record TTL an entry is retained so
	// an expired answer can still be served while it refreshes. Zero drops an
	// entry as soon as its records expire.
	CacheStaleWindow time.Duration `mapstructure:"cache_stale_window" default:"1h"`
	// MinSaveTtl drops answers whose longest TTL is shorter than this.
	MinSaveTtl time.Duration `mapstructure:"min_save_ttl" default:"15s"`
	// Ecs is the default EDNS0 Client Subnet policy for queries
	// forwarded to upstreams: "strip" (default) or "pass". Per-dialer
	// [ecs: ...] filter annotations override it.
	Ecs         string        `mapstructure:"ecs" default:"strip"`
	UdpPoolSize int           `mapstructure:"udp_pool_size" default:"10"`
	UdpPoolTtl  time.Duration `mapstructure:"udp_pool_ttl" default:"10m"`
	TcpPoolSize int           `mapstructure:"tcp_pool_size" default:"3"`
	TcpPoolTtl  time.Duration `mapstructure:"tcp_pool_ttl" default:"60s"`
}

type Routing struct {
	Rules    []*config_parser.RoutingRule `mapstructure:"_"`
	Fallback FunctionOrString             `mapstructure:"fallback" default:"direct"`
}

// Api configures the JSON control API and the metrics history it serves.
// The whole section is optional: without it the API stays off, and so does the
// history collector (a history without an API to read it would be dead weight).
type Api struct {
	// Listen is the address of the JSON control API, e.g. "127.0.0.1:1112".
	Listen string `mapstructure:"listen" default:""`
	// Token is required whenever Listen is set; the daemon refuses a token-less
	// listen.
	Token string `mapstructure:"token" default:""`
	// UIDir serves dashboard files statically under /ui/ without a token.
	// Empty keeps /ui off. Paths may not escape the directory.
	UIDir string `mapstructure:"ui_dir" default:""`

	// Metrics history: an internal, plain-text time series behind
	// GET /api/metrics/history, sampled every Step into Dir, keeping at most
	// MaxSizeMB in total. Names limits which metrics are recorded (a name
	// covers every label combination of that metric); empty records all of
	// them. Dir empty disables the collector.
	// ClientsFile names the dashboard's client labels: one "IP-or-MAC name"
	// per line, '#' for comments. It is a fallback for addresses the host
	// cannot identify itself -- a WireGuard peer on 10.0.0.3 has no DHCP lease
	// and a zero MAC, but the operator knows what to call it. Empty disables it.
	ClientsFile string `mapstructure:"clients_file" default:""`
	// ClientsLeases is the dnsmasq lease file the labels are read from. Empty
	// probes the usual locations: /tmp/dhcp.leases (OpenWrt), then
	// /var/lib/misc/dnsmasq.leases and friends.
	ClientsLeases string `mapstructure:"clients_leases" default:""`
	// ClientsHosts is the fixed name/mac/ip file: OpenWrt's UCI
	// /etc/config/dhcp (the default) or an ethers-style file.
	ClientsHosts string `mapstructure:"clients_hosts" default:""`

	// DnsTopDir enables the "top domains" table behind GET /api/dns: queries
	// are counted per registrable domain (eTLD+1) in one-hour slots and written
	// into this directory by a background goroutine. Empty disables it. A tmpfs
	// is a good place: the table is a dashboard cache, not durable data.
	DnsTopDir string `mapstructure:"dns_top_dir" default:""`

	MetricsHistoryDir       string        `mapstructure:"metrics_history_dir" default:""`
	MetricsHistoryStep      time.Duration `mapstructure:"metrics_history_step" default:"30s"`
	MetricsHistoryMaxSizeMB int           `mapstructure:"metrics_history_max_size_mb" default:"10"`
}

type Config struct {
	Global       Global          `mapstructure:"global" required:"" desc:"GlobalDesc"`
	Api          Api             `mapstructure:"api" desc:"ApiDesc"`
	Subscription []KeyableString `mapstructure:"subscription"`
	Node         []KeyableString `mapstructure:"node"`
	Group        []Group         `mapstructure:"group" desc:"GroupDesc"`
	Routing      Routing         `mapstructure:"routing" required:""`
	Dns          Dns             `mapstructure:"dns" desc:"DnsDesc"`
}

// New params from sections. This func assumes merging (section "include") and deduplication for section names has been executed.
func New(sections []*config_parser.Section) (conf *Config, err error) {
	// Set up name to section for further use.
	type Section struct {
		Val    *config_parser.Section
		Parsed bool
	}
	nameToSection := make(map[string]*Section)
	for _, section := range sections {
		nameToSection[section.Name] = &Section{Val: section}
	}

	conf = &Config{}
	// Use specified parser to parse corresponding section.
	_val := reflect.ValueOf(conf)
	val := _val.Elem()
	typ := val.Type()
	for i := 0; i < val.NumField(); i++ {
		field := val.Field(i)
		structField := typ.Field(i)

		// Find corresponding section from sections.
		sectionName, ok := structField.Tag.Lookup("mapstructure")
		if !ok {
			return nil, fmt.Errorf("no mapstructure is specified in field %v", structField.Name)
		}
		section, ok := nameToSection[sectionName]
		if !ok {
			if _, required := structField.Tag.Lookup("required"); required {
				return nil, fmt.Errorf("section %v is required but not provided", sectionName)
			}
			// Optional section that the user did not write. It must still be
			// decoded from an empty section, otherwise the documented
			// `default:` tags on its fields never run and the whole section
			// silently keeps its Go zero values (e.g. a missing dns section
			// left min_sniffing_ttl at zero instead of the documented
			// default). Decoding an empty section only applies defaults and
			// required-param checks; it never invents a value for a field
			// the user did provide.
			section = &Section{Val: &config_parser.Section{Name: sectionName}}
		}

		// Parse section and unmarshal to field.
		if err := SectionParser(field.Addr(), section.Val); err != nil {
			return nil, fmt.Errorf("failed to parse \"%v\": %w", sectionName, err)
		}
		section.Parsed = true
	}

	// Report unknown. Not "unused" because we assume section name deduplication has been executed before this func.
	for name, section := range nameToSection {
		if section.Val.Name == "include" {
			continue
		}
		if !section.Parsed {
			return nil, fmt.Errorf("unknown section: %v", name)
		}
	}

	// Apply config patches.
	for _, patch := range patches {
		if err = patch(conf); err != nil {
			return nil, err
		}
	}
	return conf, nil
}

// ParseGlobal parses a single global section with the same defaults and
// global-only patches as a full config load. Used by hot global updates that
// must not parse the (large) routing and DNS sections.
func ParseGlobal(section *config_parser.Section) (*Global, error) {
	if section == nil {
		return nil, fmt.Errorf("global section not found")
	}
	var g Global
	if err := SectionParser(reflect.ValueOf(&g), section); err != nil {
		return nil, err
	}
	cfg := &Config{Global: g}
	if err := patchCheckInterval(cfg); err != nil {
		return nil, err
	}
	if err := patchUnexpectedExitBehavior(cfg); err != nil {
		return nil, err
	}
	return &cfg.Global, nil
}

// GlobalTrimmed is a subset of Global containing only the fields needed
// for subscription updates (static dialer options). Live check settings are
// read from the control plane's runtime provider instead.
// It avoids retaining the full ~40-field Global struct in memory.
type GlobalTrimmed struct {
	AllowInsecure       bool
	TlsImplementation   string
	UtlsImitate         string
	TlsFragment         bool
	TlsFragmentLength   string
	TlsFragmentInterval string
	EchDns              string
	CaPath              string
	BandwidthMaxTx      string
	BandwidthMaxRx      string
	BandwidthRTT        time.Duration
	UDPHopInterval      time.Duration
}

// Trim extracts a GlobalTrimmed from the full Global.
func (g *Global) Trim() *GlobalTrimmed {
	return &GlobalTrimmed{
		AllowInsecure:       g.AllowInsecure,
		TlsImplementation:   g.TlsImplementation,
		UtlsImitate:         g.UtlsImitate,
		TlsFragment:         g.TlsFragment,
		TlsFragmentLength:   g.TlsFragmentLength,
		TlsFragmentInterval: g.TlsFragmentInterval,
		EchDns:              g.EchDns,
		CaPath:              g.CaPath,
		BandwidthMaxTx:      g.BandwidthMaxTx,
		BandwidthMaxRx:      g.BandwidthMaxRx,
		BandwidthRTT:        g.BandwidthRTT,
		UDPHopInterval:      g.UDPHopInterval,
	}
}

// ConfigTrimmed holds only the fields from Config that are needed for
// subscription updates, avoiding retention of the full Config (especially
// the large Routing and Dns sections) in memory.
type ConfigTrimmed struct {
	Global *GlobalTrimmed
	Group  []Group
	Node   []KeyableString
	Sub    []KeyableString
}

// Trim creates a ConfigTrimmed containing only the fields needed for
// subscription updates.
func (c *Config) Trim() *ConfigTrimmed {
	return &ConfigTrimmed{
		Global: c.Global.Trim(),
		Group:  c.Group,
		Node:   c.Node,
		Sub:    c.Subscription,
	}
}
