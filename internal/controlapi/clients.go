/*
 * SPDX-License-Identifier: AGPL-3.0-only
 */

package controlapi

import (
	"bufio"
	"bytes"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/vishvananda/netlink"
)

// ClientName is one address' human identity, used by the panels to label a
// source address with something readable ("Pixel-9-Pro-XL" rather than a
// 40-character IPv6 address).
type ClientName struct {
	Name   string `json:"name,omitempty"`
	MAC    string `json:"mac,omitempty"`
	Source string `json:"source,omitempty"` // static | lease | neigh | custom
}

// Address identity sources, in the order the panels would rather have them:
// an explicit static assignment beats a DHCP lease beats a guess from the
// neighbour table beats the operator's own clients file.

// Lease is one dnsmasq lease line: expiry mac ip hostname clientid.
type Lease struct {
	IP       string
	MAC      string
	Hostname string
}

// StaticHost is one UCI "config host" entry (a fixed name/mac/ip triple).
type StaticHost struct {
	Name string
	MAC  string
	IP   string
}

// Neighbour is one entry of the kernel neighbour table (ARP/NDP): the only
// place an IPv6 address is tied to a MAC (SLAAC has no lease).
type Neighbour struct {
	IP  string
	MAC string
}

// CustomClient is one line of the operator's clients file: an IP or a MAC and
// the name to show for it.
type CustomClient struct {
	Key  string // IP or MAC
	Name string
}

// ClientSources is everything the host knows about its clients.
type ClientSources struct {
	Leases  []Lease
	Statics []StaticHost
	Neighs  []Neighbour
	Custom  []CustomClient
}

// BuildClientNames joins the sources into a per-address map.
//
// Precedence per address: a static host or lease name for that exact address,
// then a name learned for its MAC (static, then lease hostname, then the
// clients file), then the clients file's name for the address itself. A name
// is why this exists; the MAC is kept as the fallback label when nothing named
// the device (the panels show name -> MAC -> address), and Source says where
// the name came from.
func BuildClientNames(src ClientSources) map[string]ClientName {
	nameByIP := make(map[string]ClientName)  // address -> named client
	nameByMAC := make(map[string]ClientName) // MAC -> named client
	out := make(map[string]ClientName)

	put := func(m map[string]ClientName, key string, c ClientName) {
		if key == "" || c.Name == "" {
			return
		}
		if _, ok := m[key]; !ok {
			m[key] = c
		}
	}
	// Leases first so a static host can override them (statics are processed
	// after and `put` keeps the first value... so fill statics into a separate
	// pass and let them win explicitly).
	for _, h := range src.Statics {
		c := ClientName{Name: h.Name, MAC: normMAC(h.MAC), Source: "static"}
		put(nameByIP, normAddr(h.IP), c)
		put(nameByMAC, normMAC(h.MAC), ClientName{Name: h.Name, MAC: normMAC(h.MAC), Source: "static"})
	}
	for _, l := range src.Leases {
		if l.Hostname == "" || l.Hostname == "*" {
			continue
		}
		put(nameByMAC, normMAC(l.MAC), ClientName{Name: l.Hostname, MAC: normMAC(l.MAC), Source: "lease"})
	}
	customByIP := make(map[string]ClientName)
	for _, c := range src.Custom {
		if c.Name == "" {
			continue
		}
		if addr, err := netip.ParseAddr(strings.TrimSpace(c.Key)); err == nil {
			customByIP[addr.String()] = ClientName{Name: c.Name, Source: "custom"}
			continue
		}
		if mac := normMAC(c.Key); mac != "" {
			put(nameByMAC, mac, ClientName{Name: c.Name, MAC: mac, Source: "custom"})
		}
	}

	// A lease names its IPv4 address directly; some devices' hostname is on
	// the lease but the neighbour entry is old (or IPv6-only), so seed those
	// addresses too.
	for _, l := range src.Leases {
		if l.Hostname == "" || l.Hostname == "*" {
			continue
		}
		put(nameByIP, normAddr(l.IP), ClientName{Name: l.Hostname, MAC: normMAC(l.MAC), Source: "lease"})
	}

	for _, n := range src.Neighs {
		ip := normAddr(n.IP)
		if ip == "" {
			continue
		}
		c := ClientName{MAC: normMAC(n.MAC)}
		if named, ok := nameByIP[ip]; ok {
			c = named
		} else if n.MAC != "" {
			if named, ok := nameByMAC[normMAC(n.MAC)]; ok {
				c = named
			}
		}
		if c.Name == "" {
			if named, ok := customByIP[ip]; ok {
				c.Name, c.Source = named.Name, named.Source
			}
		}
		if c.Name != "" || c.MAC != "" {
			out[ip] = c
		}
	}
	// Addresses the kernel does not have a neighbour entry for, but which are
	// known by name (leases, statics) or configured by hand.
	for ip, c := range nameByIP {
		if _, ok := out[ip]; !ok {
			out[ip] = c
		}
	}
	for ip := range customByIP {
		if _, ok := out[ip]; !ok {
			out[ip] = customByIP[ip]
		}
	}
	return out
}

// normAddr canonicalises an address string: brackets, a zone and a port are
// dropped, and the form matches netip's String() so the panels can key the map
// with either "1.2.3.4" or "[2408::1]:443".
func normAddr(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	if ap, err := netip.ParseAddrPort(s); err == nil {
		return ap.Addr().WithZone("").Unmap().String()
	}
	s = strings.TrimPrefix(s, "[")
	if i := strings.IndexByte(s, ']'); i >= 0 {
		s = s[:i]
	}
	if i := strings.LastIndexByte(s, '%'); i >= 0 { // zone
		s = s[:i]
	}
	if addr, err := netip.ParseAddr(s); err == nil {
		return addr.WithZone("").Unmap().String()
	}
	return ""
}

// normMAC canonicalises a MAC string, or returns "" when it is not one.
func normMAC(s string) string {
	s = strings.TrimSpace(strings.ToLower(s))
	if s == "" {
		return ""
	}
	if hw, err := net.ParseMAC(s); err == nil && len(hw) == 6 {
		return hw.String()
	}
	return ""
}

// readDHCPLeases parses dnsmasq's lease file (the default path on OpenWrt).
func readDHCPLeases(path string) []Lease {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []Lease
	sc := bufio.NewScanner(f)
	sc.Buffer(nil, 1<<20)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 4 {
			continue
		}
		out = append(out, Lease{IP: fields[2], MAC: fields[1], Hostname: fields[3]})
	}
	return out
}

// defaultLeasePaths are the dnsmasq lease files seen in the wild, tried in
// order when api.clients_leases is not set. /tmp/dhcp.leases is OpenWrt's
// patched default; the others are what the distributions compile in.
var defaultLeasePaths = []string{
	"/tmp/dhcp.leases",
	"/var/lib/misc/dnsmasq.leases",
	"/var/lib/dnsmasq/dnsmasq.leases",
	"/run/dnsmasq/dnsmasq.leases",
}

// pickLeasePath returns the first existing default lease file, or "" when the
// host has none (dnsmasq may not be what serves DHCP).
func pickLeasePath() string {
	for _, p := range defaultLeasePaths {
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p
		}
	}
	return ""
}

// readStaticHosts reads the operator's fixed name/mac/ip entries. Two formats
// are supported and told apart by their content: OpenWrt's UCI "config host"
// blocks, and the ethers style ("aa:bb:cc:dd:ee:ff 192.168.1.5 nas") that
// /etc/ethers and dnsmasq's --read-ethers use.
func readStaticHosts(path string) []StaticHost {
	data, err := os.ReadFile(path)
	if err != nil || len(data) == 0 {
		return nil
	}
	if looksLikeUCI(data) {
		return parseUCIHosts(data)
	}
	return parseEthers(data)
}

var uciConfigPrefix = []byte("config ")

func looksLikeUCI(data []byte) bool {
	for len(data) > 0 {
		var line []byte
		if i := bytes.IndexByte(data, '\n'); i >= 0 {
			line, data = data[:i], data[i+1:]
		} else {
			line, data = data, nil
		}
		if bytes.HasPrefix(bytes.TrimSpace(line), uciConfigPrefix) {
			return true
		}
	}
	return false
}

// parseEthers parses "MAC IP [name]" lines; entries without a name are useless
// here (the MAC alone already reaches the panels), so they are skipped.
func parseEthers(data []byte) []StaticHost {
	var out []StaticHost
	for len(data) > 0 {
		var raw []byte
		if i := bytes.IndexByte(data, '\n'); i >= 0 {
			raw, data = data[:i], data[i+1:]
		} else {
			raw, data = data, nil
		}
		raw = bytes.TrimSpace(raw)
		if len(raw) == 0 || raw[0] == '#' {
			continue
		}
		fields := strings.Fields(string(raw))
		if len(fields) < 2 {
			continue
		}
		mac := normMAC(fields[0])
		ip := normAddr(fields[1])
		if mac == "" || ip == "" {
			continue
		}
		name := ""
		if len(fields) > 2 {
			name = strings.Join(fields[2:], " ")
		}
		if name == "" {
			continue
		}
		out = append(out, StaticHost{Name: name, MAC: mac, IP: ip})
	}
	return out
}

// parseUCIHosts parses "config host" blocks. A tiny parser is enough and
// avoids running `uci` from the daemon: the format is one directive per line.
func parseUCIHosts(data []byte) []StaticHost {
	var out []StaticHost
	var cur StaticHost
	inHost := false
	flush := func() {
		if inHost && cur.Name != "" && (cur.MAC != "" || cur.IP != "") {
			out = append(out, cur)
		}
		cur = StaticHost{}
		inHost = false
	}
	for len(data) > 0 {
		var raw []byte
		if i := bytes.IndexByte(data, '\n'); i >= 0 {
			raw, data = data[:i], data[i+1:]
		} else {
			raw, data = data, nil
		}
		raw = bytes.TrimSpace(raw)
		if len(raw) == 0 || raw[0] == '#' {
			continue
		}
		fields := strings.Fields(string(raw))
		switch {
		// Anonymous sections are written "config host" (two fields), named ones
		// "config host 'name'" -- accept both, and close the block on any other
		// config directive.
		case len(fields) >= 2 && fields[0] == "config":
			flush()
			inHost = fields[1] == "host"
		case inHost && len(fields) >= 2 && fields[0] == "option":
			val := strings.Trim(strings.Join(fields[2:], " "), "'\"")
			switch fields[1] {
			case "name":
				cur.Name = val
			case "mac":
				cur.MAC = val
			case "ip":
				cur.IP = val
			}
		}
	}
	flush()
	return out
}

// readNeighbours lists the kernel's ARP/NDP table: the only way an IPv6
// address (SLAAC, no lease) gets tied to a MAC.
func readNeighbours() []Neighbour {
	var out []Neighbour
	for _, family := range []int{netlink.FAMILY_V4, netlink.FAMILY_V6} {
		list, err := netlink.NeighList(0, family)
		if err != nil {
			continue
		}
		for _, n := range list {
			if len(n.HardwareAddr) == 0 || n.IP == nil {
				continue
			}
			addr, ok := netip.AddrFromSlice(n.IP)
			if !ok {
				continue
			}
			addr = addr.Unmap()
			if addr.IsUnspecified() || addr.IsMulticast() || addr.IsLoopback() {
				continue
			}
			out = append(out, Neighbour{IP: addr.String(), MAC: n.HardwareAddr.String()})
		}
	}
	return out
}

// readCustomClients parses the operator's clients file: one "IP-or-MAC name"
// per line, '#' comments and blank lines ignored. This is the escape hatch for
// addresses the host cannot identify at all -- a WireGuard peer on 10.0.0.3
// has no lease and a zero MAC, but the operator knows its name.
func readCustomClients(path string) []CustomClient {
	if path == "" {
		return nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []CustomClient
	sc := bufio.NewScanner(f)
	sc.Buffer(nil, 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		// Only an address or a MAC can be a key: a typo'd line would otherwise
		// sit in the map as an address that never appears.
		if normAddr(fields[0]) == "" && normMAC(fields[0]) == "" {
			continue
		}
		out = append(out, CustomClient{Key: fields[0], Name: strings.Join(fields[1:], " ")})
	}
	return out
}

// clientsResolver rebuilds the address map from the host's tables at most once
// per interval. Missing files are not an error: a host that is not the router
// simply has fewer sources, and the panels fall back to the address.
type clientsResolver struct {
	leasesPath string // explicit api.clients_leases; "" = probe the defaults
	hostsPath  string // explicit api.clients_hosts; "" = /etc/config/dhcp
	customPath string
	neighbours func() []Neighbour
	ttl        time.Duration

	mu   sync.Mutex
	at   time.Time
	last map[string]ClientName
	// seen remembers address -> MAC across refreshes. A neighbour entry is
	// dropped once the device goes quiet (STALE then gone), but the log we are
	// labelling is full of exactly those addresses; remembering the pairing
	// keeps the MAC (and the name learned for it) available afterwards. This is
	// what makes a rotated IPv6 privacy address still resolvable.
	seen     map[string]string
	seenAt   map[string]time.Time
	seenFIFO []string
}

const (
	// Bounded: a busy LAN with rotating privacy addresses could otherwise grow
	// this forever. 2048 addresses is far more than a household sees at once.
	clientsSeenMax     = 2048
	clientsSeenTTL     = 12 * time.Hour
	clientsSeenRefresh = 100 // how many entries are touched per rebuild
)

func newClientsResolver(leasesPath, hostsPath, customPath string) *clientsResolver {
	return &clientsResolver{
		leasesPath: leasesPath,
		hostsPath:  hostsPath,
		customPath: customPath,
		neighbours: readNeighbours,
		ttl:        30 * time.Second,
		seen:       make(map[string]string),
		seenAt:     make(map[string]time.Time),
	}
}

// paths resolves the two configurable locations. An unset lease file is probed
// on every rebuild (a cheap stat each) so a file that appears later is picked
// up, and so a host without dnsmasq simply has none.
func (r *clientsResolver) paths() (leases, hosts string) {
	leases = r.leasesPath
	if leases == "" {
		leases = pickLeasePath()
	}
	hosts = r.hostsPath
	if hosts == "" {
		hosts = "/etc/config/dhcp"
	}
	return leases, hosts
}

// Names returns the current map, rebuilding it when the cache expired.
func (r *clientsResolver) Names() map[string]ClientName {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.last != nil && time.Since(r.at) < r.ttl {
		return r.last
	}
	leasesPath, hostsPath := r.paths()
	src := ClientSources{
		Leases:  readDHCPLeases(leasesPath),
		Statics: readStaticHosts(hostsPath),
		Custom:  readCustomClients(r.customPath),
	}
	if r.neighbours != nil {
		src.Neighs = r.neighbours()
	}
	src.Neighs = r.remember(src.Neighs)
	r.last = BuildClientNames(src)
	r.at = time.Now()
	return r.last
}

// remember merges fresh neighbour entries into the address -> MAC memory and
// returns the union, fresh entries first, so BuildClientNames sees every MAC
// this host has learned. Bounded by clientsSeenMax and clientsSeenTTL.
func (r *clientsResolver) remember(fresh []Neighbour) []Neighbour {
	now := time.Now()
	var unremembered []Neighbour
	for _, n := range fresh {
		ip := normAddr(n.IP)
		mac := normMAC(n.MAC)
		if ip == "" || mac == "" {
			unremembered = append(unremembered, n)
			continue
		}
		if _, ok := r.seen[ip]; !ok {
			r.seenFIFO = append(r.seenFIFO, ip)
		}
		r.seen[ip] = mac
		r.seenAt[ip] = now
	}
	if drop := len(r.seenFIFO) - clientsSeenMax; drop > 0 {
		for _, old := range r.seenFIFO[:drop] {
			delete(r.seen, old)
			delete(r.seenAt, old)
		}
		n := copy(r.seenFIFO, r.seenFIFO[drop:])
		clear(r.seenFIFO[n:])
		r.seenFIFO = r.seenFIFO[:n]
	}
	out := make([]Neighbour, 0, len(unremembered)+len(r.seen))
	out = append(out, unremembered...)
	for ip, mac := range r.seen {
		if now.Sub(r.seenAt[ip]) > clientsSeenTTL {
			continue
		}
		out = append(out, Neighbour{IP: ip, MAC: mac})
	}
	return out
}

// handlerClients serves the address -> name map the panels join their rows
// against. Small (a LAN's worth of entries) and cheap: the resolver caches it.
func (s *Server) handlerClients(w http.ResponseWriter, r *http.Request) {
	var clients map[string]ClientName
	switch {
	case s.cfg.Clients != nil: // tests inject a table
		clients = s.cfg.Clients()
	case s.clients != nil:
		clients = s.clients.Names()
	}
	if clients == nil {
		clients = map[string]ClientName{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"clients": clients})
}
