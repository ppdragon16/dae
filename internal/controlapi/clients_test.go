// SPDX-License-Identifier: AGPL-3.0-only

package controlapi

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// TestBuildClientNames pins the join: a name for the exact address wins, then a
// name learned for its MAC (the only route for SLAAC IPv6), then the operator's
// clients file; an unnamed device still keeps its MAC so the panels have
// something better than a 40-character address to show.
func TestBuildClientNames(t *testing.T) {
	src := ClientSources{
		Statics: []StaticHost{
			{Name: "npc", MAC: "40:5B:D8:83:D6:8B", IP: "192.168.16.50"},
		},
		Leases: []Lease{
			{IP: "192.168.16.180", MAC: "c0:1c:6a:79:06:11", Hostname: "Pixel-9-Pro-XL"},
			{IP: "192.168.16.157", MAC: "84:88:32:a8:67:fa", Hostname: "*"},
			{IP: "192.168.16.172", MAC: "3c:16:40:b4:4e:fd", Hostname: "uplus-haier-0501-4efd-v6-sapbz"},
		},
		Neighs: []Neighbour{
			// IPv6 for the Pixel: no lease can name it, the MAC does.
			{IP: "2408:8207:1941:4b0:1c5d:bc34:dec4:4f1a", MAC: "c0:1c:6a:79:06:11"},
			// IPv4 covered by its lease.
			{IP: "192.168.16.180", MAC: "c0:1c:6a:79:06:11"},
			// No name anywhere: MAC only.
			{IP: "192.168.16.157", MAC: "84:88:32:a8:67:fa"},
			// A WireGuard peer: zero MAC, no lease.
			{IP: "10.0.0.3", MAC: "00:00:00:00:00:00"},
			// Static host by MAC.
			{IP: "192.168.16.50", MAC: "40:5b:d8:83:d6:8b"},
		},
		Custom: []CustomClient{
			{Key: "10.0.0.3", Name: "wg0-client"},
			{Key: "aa:bb:cc:dd:ee:ff", Name: "by-mac"},
		},
	}
	got := BuildClientNames(src)

	cases := []struct {
		ip        string
		name, mac string
		source    string
	}{
		{"192.168.16.180", "Pixel-9-Pro-XL", "c0:1c:6a:79:06:11", "lease"},
		{"2408:8207:1941:4b0:1c5d:bc34:dec4:4f1a", "Pixel-9-Pro-XL", "c0:1c:6a:79:06:11", "lease"},
		{"192.168.16.50", "npc", "40:5b:d8:83:d6:8b", "static"},
		{"192.168.16.157", "", "84:88:32:a8:67:fa", ""},
		{"10.0.0.3", "wg0-client", "00:00:00:00:00:00", "custom"},
	}
	for _, c := range cases {
		got, ok := got[c.ip]
		if !ok {
			t.Errorf("%s missing", c.ip)
			continue
		}
		if got.Name != c.name || got.MAC != c.mac || got.Source != c.source {
			t.Errorf("%s = %+v, want name=%q mac=%q source=%q", c.ip, got, c.name, c.mac, c.source)
		}
	}
	// Smart-home hostnames are fine to show: the lease name is used verbatim.
	if c := got["192.168.16.172"]; c.Name != "uplus-haier-0501-4efd-v6-sapbz" {
		t.Errorf("appliance name = %q", c.Name)
	}
}

// TestNormAddr pins the normalisation both sides rely on: a panel row carries
// "[addr]:port" and the map is keyed by the bare address.
func TestNormAddr(t *testing.T) {
	cases := map[string]string{
		"[2408:8207::1]:443": "2408:8207::1",
		"2408:8207:0:0::1":   "2408:8207::1",
		"1.2.3.4:443":        "1.2.3.4",
		"1.2.3.4":            "1.2.3.4",
		"[fe80::1%eth0]:53":  "fe80::1",
		"fe80::1%eth0":       "fe80::1",
		"::ffff:1.2.3.4":     "1.2.3.4",
		"not-an-address":     "",
	}
	for in, want := range cases {
		if got := normAddr(in); got != want {
			t.Errorf("normAddr(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestCustomClientsFile covers the escape hatch for hosts that are not the
// router: an operator-written "IP-or-MAC name" file.
func TestCustomClientsFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "clients")
	body := "# my clients\n10.0.0.3 wg0-client\n00:00:00:00:00:00 wg zero-mac\n\nnot a pair\n"
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	got := readCustomClients(path)
	want := []CustomClient{
		{Key: "10.0.0.3", Name: "wg0-client"},
		{Key: "00:00:00:00:00:00", Name: "wg zero-mac"},
	}
	if len(got) != len(want) {
		t.Fatalf("parsed %+v, want %+v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("entry %d = %+v, want %+v", i, got[i], want[i])
		}
	}
}

// TestClientsEndpoint pins the JSON shape the panels read.
func TestClientsEndpoint(t *testing.T) {
	s, _, _ := newTestServerWithFiles(t, "k", NewFilesImpl("/tmp/c", "/tmp/l", nil))
	s.cfg.Clients = func() map[string]ClientName {
		return map[string]ClientName{
			"192.168.16.180": {Name: "Pixel-9-Pro-XL", MAC: "c0:1c:6a:79:06:11", Source: "lease"},
			"10.0.0.3":       {Name: "wg0-client", Source: "custom"},
		}
	}
	rec := do(t, s, "GET", "/api/clients", "k", "")
	if rec.Code != 200 {
		t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
	}
	var out struct {
		Clients map[string]ClientName `json:"clients"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out.Clients["192.168.16.180"].Name != "Pixel-9-Pro-XL" {
		t.Errorf("clients = %+v", out.Clients)
	}
	if out.Clients["10.0.0.3"].Source != "custom" {
		t.Errorf("custom entry = %+v", out.Clients["10.0.0.3"])
	}
}

// TestResolverRemembersMACs pins the memory: a neighbour entry that disappears
// (the device went quiet, or its IPv6 privacy address rotated) still resolves
// through the MAC this host learned earlier -- the log is full of exactly those
// addresses.
func TestResolverRemembersMACs(t *testing.T) {
	r := newClientsResolver("", "", "")
	r.leasesPath = t.TempDir() + "/no-leases"
	r.hostsPath = r.leasesPath
	r.ttl = 0 // rebuild every call
	neighs := []Neighbour{{IP: "2408:8207::1", MAC: "c0:1c:6a:79:06:11"}}
	r.neighbours = func() []Neighbour { return neighs }

	if got := r.Names()["2408:8207::1"]; got.MAC != "c0:1c:6a:79:06:11" {
		t.Fatalf("first pass = %+v", got)
	}
	// The entry is gone from the kernel table now.
	neighs = nil
	got := r.Names()
	if got["2408:8207::1"].MAC != "c0:1c:6a:79:06:11" {
		t.Fatalf("remembered entry lost: %+v", got["2408:8207::1"])
	}
}

// TestResolverSeenBound keeps the memory bounded.
func TestResolverSeenBound(t *testing.T) {
	r := newClientsResolver("", "", "")
	r.leasesPath = t.TempDir() + "/none"
	r.hostsPath = r.leasesPath
	r.ttl = 0
	r.neighbours = func() []Neighbour {
		var out []Neighbour
		for i := 0; i < clientsSeenMax+50; i++ {
			out = append(out, Neighbour{
				IP:  "10.1." + itoa(i/256) + "." + itoa(i%256),
				MAC: "00:00:00:00:00:01",
			})
		}
		return out
	}
	r.Names()
	if len(r.seen) > clientsSeenMax {
		t.Fatalf("seen grew to %d, want <= %d", len(r.seen), clientsSeenMax)
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [8]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

// TestStaticHostFormats pins both fixed-host formats: OpenWrt's UCI blocks and
// the ethers style other distributions use.
func TestStaticHostFormats(t *testing.T) {
	dir := t.TempDir()

	uci := filepath.Join(dir, "dhcp")
	_ = os.WriteFile(uci, []byte(`config dnsmasq
	option domain 'lan'

config host
	option name 'npc'
	option mac '40:5b:d8:83:d6:8b'
	option ip '192.168.16.50'
`), 0o600)
	if got := readStaticHosts(uci); len(got) != 1 || got[0].Name != "npc" || got[0].MAC != "40:5b:d8:83:d6:8b" {
		t.Fatalf("UCI parse = %+v", got)
	}

	ethers := filepath.Join(dir, "ethers")
	_ = os.WriteFile(ethers, []byte("# mac ip name\n40:5b:d8:83:d6:8b 192.168.16.50 npc\nbc:24:11:4f:7e:41 192.168.16.99\n"), 0o600)
	got := readStaticHosts(ethers)
	if len(got) != 1 || got[0].Name != "npc" {
		t.Fatalf("ethers parse = %+v", got)
	}

	// 不存在的文件: 空, 不报错
	if got := readStaticHosts(filepath.Join(dir, "nope")); got != nil {
		t.Fatalf("missing file = %+v", got)
	}
}

// TestPickLeasePath covers the probe order: a host without dnsmasq has no lease
// file and must not be an error.
func TestPickLeasePath(t *testing.T) {
	saved := defaultLeasePaths
	defer func() { defaultLeasePaths = saved }()

	dir := t.TempDir()
	second := filepath.Join(dir, "b.leases")
	_ = os.WriteFile(second, []byte("x\n"), 0o600)
	defaultLeasePaths = []string{filepath.Join(dir, "a.leases"), second}
	if got := pickLeasePath(); got != second {
		t.Fatalf("pickLeasePath = %q, want %q", got, second)
	}

	defaultLeasePaths = []string{filepath.Join(dir, "none1"), filepath.Join(dir, "none2")}
	if got := pickLeasePath(); got != "" {
		t.Fatalf("pickLeasePath with no file = %q", got)
	}
}

// TestResolverUsesConfiguredPaths pins that the config options win over the
// defaults (a host whose dnsmasq keeps its leases elsewhere).
func TestResolverUsesConfiguredPaths(t *testing.T) {
	dir := t.TempDir()
	leases := filepath.Join(dir, "custom.leases")
	_ = os.WriteFile(leases, []byte("9999999999 c0:1c:6a:79:06:11 192.168.16.180 Pixel-9-Pro-XL 01:c0:1c:6a:79:06:11\n"), 0o600)

	r := newClientsResolver(leases, filepath.Join(dir, "no-hosts"), "")
	r.ttl = 0
	r.neighbours = func() []Neighbour { return nil }
	if got := r.Names()["192.168.16.180"]; got.Name != "Pixel-9-Pro-XL" {
		t.Fatalf("configured leases not used: %+v", got)
	}
}
