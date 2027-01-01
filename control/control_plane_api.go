// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"fmt"
	"math"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/daeuniverse/dae/common"
	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/component/outbound"
	"github.com/daeuniverse/dae/component/outbound/dialer"
	"github.com/daeuniverse/dae/config"
	"github.com/daeuniverse/dae/internal/controlapi"
)

// The ControlPlane JSON API adapter: the same operations the legacy text
// command server exposes, behind controlapi.Plane for the new bearer-token
// JSON server. Both servers stay available; the implementations below are
// thin locks-and-copy versions of the text server's switch cases.

// Redirects returns every outbound in config order with its redirect target
// ("" = no redirect). The order is the outbound declaration order -- the same
// order the text command server prints and the config file declares -- so the
// dashboard does not shuffle rows between refreshes.
func (c *ControlPlane) Redirects() []controlapi.RedirectEntry {
	c.muOutboundRedirects.RLock()
	defer c.muOutboundRedirects.RUnlock()
	t := c.outboundTable()
	out := make([]controlapi.RedirectEntry, 0, len(t.order))
	for _, i := range t.order {
		dg := t.groups[i]
		if dg == nil {
			continue
		}
		entry := controlapi.RedirectEntry{Outbound: dg.Name}
		if to, exists := c.outboundRedirects[i]; exists && int(to) < len(t.groups) && t.groups[to] != nil {
			entry.Redirect = t.groups[to].Name
		}
		out = append(out, entry)
	}
	return out
}

// wouldCreateRedirectCycleLocked reports whether adding fromIdx -> toIdx
// would introduce a cycle across outbound redirects and via edges.
// Caller holds c.muOutboundRedirects (R or W).
func (c *ControlPlane) wouldCreateRedirectCycleLocked(fromIdx, toIdx consts.OutboundIndex, table *outboundTable) bool {
	var visited [256]bool
	var queue [256]consts.OutboundIndex
	head, tail := 0, 0
	queue[tail] = toIdx
	tail++
	visited[toIdx] = true
	for head < tail {
		cur := queue[head]
		head++
		if cur == fromIdx {
			return true
		}
		if next, ok := c.outboundRedirects[cur]; ok && !visited[next] {
			visited[next] = true
			queue[tail] = next
			tail++
		}
		if table != nil {
			for _, next := range table.viaDeps[cur] {
				if !visited[next] {
					visited[next] = true
					queue[tail] = next
					tail++
				}
			}
		}
	}
	return false
}

// ValidateRedirect checks whether SetRedirect(from, to) is valid without
// mutating runtime state (used by the Control API before persisting to disk).
func (c *ControlPlane) ValidateRedirect(from, to string) error {
	table := c.outboundTable()
	fromIdx, err := OutboundIndexByName(table.groups, from)
	if err != nil {
		return err
	}
	if fromIdx == consts.OutboundDirect || fromIdx == consts.OutboundBlock {
		return fmt.Errorf("cannot redirect from reserved outbound %q", from)
	}
	if to != "" {
		toIdx, err := OutboundIndexByName(table.groups, to)
		if err != nil {
			return err
		}
		if fromIdx == toIdx {
			return fmt.Errorf("cannot redirect outbound %q to itself", from)
		}
		c.muOutboundRedirects.RLock()
		cycle := c.wouldCreateRedirectCycleLocked(fromIdx, toIdx, table)
		c.muOutboundRedirects.RUnlock()
		if cycle {
			return fmt.Errorf("cannot redirect outbound %q to %q: redirect cycle", from, to)
		}
	}
	return nil
}

// SetRedirect points outbound -> target ("" clears), mirroring the text
// PUT /redirect semantics including the eBPF sync.
func (c *ControlPlane) SetRedirect(from, to string) error {
	// Resolve indices under outboundMetricsMu -> muOutboundRedirects (matching
	// UpdateSubscriptions' lock order) so concurrent group topology changes
	// cannot invalidate fromIdx/toIdx before the redirect map is updated.
	c.outboundMetricsMu.Lock()
	table := c.outboundTable()
	groups := table.groups
	fromIdx, err := OutboundIndexByName(groups, from)
	if err != nil {
		c.outboundMetricsMu.Unlock()
		return err
	}
	if fromIdx == consts.OutboundDirect || fromIdx == consts.OutboundBlock {
		c.outboundMetricsMu.Unlock()
		return fmt.Errorf("cannot redirect from reserved outbound %q", from)
	}
	var toIdx consts.OutboundIndex
	if to != "" {
		toIdx, err = OutboundIndexByName(groups, to)
		if err != nil {
			c.outboundMetricsMu.Unlock()
			return err
		}
		if fromIdx == toIdx {
			c.outboundMetricsMu.Unlock()
			return fmt.Errorf("cannot redirect outbound %q to itself", from)
		}
	}
	if to == "" {
		c.muOutboundRedirects.Lock()
		if c.core != nil {
			c.core.connectivityMu.Lock()
		}
		delete(c.outboundRedirects, fromIdx)
		c.publishOutboundRedirectsLocked()
		// Re-sync remaining redirects because an upstream chain ending at
		// fromIdx now terminates at a different outbound.
		syncErr := c.syncAllRedirectsToEbpfLocked()
		if c.core != nil {
			c.core.connectivityMu.Unlock()
		}
		c.muOutboundRedirects.Unlock()
		c.outboundMetricsMu.Unlock()
		c.notifyViaDependents(fromIdx)
		if err := c.syncOutboundConnectivityFromGroup(fromIdx); err != nil {
			return err
		}
		return syncErr
	}
	c.muOutboundRedirects.Lock()
	if c.wouldCreateRedirectCycleLocked(fromIdx, toIdx, table) {
		c.muOutboundRedirects.Unlock()
		c.outboundMetricsMu.Unlock()
		return fmt.Errorf("cannot redirect outbound %q to %q: redirect cycle", from, to)
	}
	if c.core != nil {
		c.core.connectivityMu.Lock()
	}
	if c.outboundRedirects == nil {
		c.outboundRedirects = make(map[consts.OutboundIndex]consts.OutboundIndex)
	}
	c.outboundRedirects[fromIdx] = toIdx
	c.publishOutboundRedirectsLocked()
	wakeID := toIdx
	if snap := c.outboundRedirectsSnap.Load(); snap != nil && snap[toIdx] >= 0 {
		wakeID = consts.OutboundIndex(snap[toIdx])
	}
	err = c.syncAllRedirectsToEbpfLocked()
	if c.core != nil {
		c.core.connectivityMu.Unlock()
	}
	c.muOutboundRedirects.Unlock()
	c.outboundMetricsMu.Unlock()
	c.notifyViaDependents(wakeID)
	return err
}

// PrioritiesSnapshot returns every group's dialer priorities.
func (c *ControlPlane) PrioritiesSnapshot() []controlapi.OutboundPriorities {
	t := c.outboundTable()
	out := make([]controlapi.OutboundPriorities, 0, len(t.order))
	for _, idx := range t.order {
		dg := t.groups[idx]
		if dg == nil {
			continue
		}
		g := controlapi.OutboundPriorities{Outbound: dg.Name, Dialers: nil}
		for _, d := range dg.DialersSnapshot() {
			anno := dg.GetAnnotation(d)
			if anno == nil {
				continue
			}
			cond := ""
			if len(anno.ConditionalPriority) > 0 {
				var sb strings.Builder
				for i, cp := range anno.ConditionalPriority {
					if i > 0 {
						sb.WriteByte('|')
					}
					sb.WriteString(cp.String())
				}
				cond = sb.String()
			}
			owner := ""
			if line, ok := dg.AnnotationLine(d); ok && line >= 0 {
				owner = fmt.Sprintf("%s#%d", dg.Name, line)
			}
			g.Dialers = append(g.Dialers, controlapi.DialerPriority{
				Owner:           owner,
				PrioritySpec:    FormatPrioritySpec(anno.Priority, anno.ConditionalPriority),
				PrioritySet:     anno.HasPriority,
				Subtag:          d.SubscriptionTag,
				Name:            d.Name,
				MetricID:        d.MetricID(),
				Priority:        anno.Priority,
				CondPriority:    cond,
				CurrentPriority: dg.CurrentPriority(d),
				AddLatencyMs:    anno.AddLatency.Milliseconds(),
				Networks:        supportedNetworks(d),
				Alive:           d.Alive(),
			})
		}
		if selected := selectedDialers(dg); len(selected) > 0 {
			g.Selected = selected
		}
		out = append(out, g)
	}
	return out
}

// RetiredDialers returns the wrappers no group selects any more but which
// still serve established connections or UDP endpoints. It is read-only and
// deliberately separate from PrioritiesSnapshot, which stays live-only so the
// editable dialers view does not have to filter it.
func (c *ControlPlane) RetiredDialers() []controlapi.RetiredDialer {
	out := make([]controlapi.RetiredDialer, 0)
	c.retiredDialers.Range(func(key, _ any) bool {
		d, ok := key.(*dialer.Dialer)
		if !ok || d == nil || d.Closed() {
			return true
		}
		out = append(out, controlapi.RetiredDialer{
			Name:              d.Name,
			ActiveConnections: d.ActiveConnCount(),
		})
		return true
	})
	slices.SortFunc(out, func(a, b controlapi.RetiredDialer) int {
		if n := strings.Compare(a.Name, b.Name); n != 0 {
			return n
		}
		return b.ActiveConnections - a.ActiveConnections
	})
	return out
}

// ValidatePriority checks whether SetPriority parameters are valid without
// mutating runtime state (used by the Control API before persisting to disk).
func (c *ControlPlane) ValidatePriority(outboundName, _, _, priority string) error {
	var found bool
	for _, dg := range c.outboundGroups() {
		if dg != nil && dg.Name == outboundName {
			found = true
			break
		}
	}
	if !found {
		return fmt.Errorf("outbound '%s' not found", outboundName)
	}
	if strings.TrimSpace(priority) != "" {
		if _, _, err := dialer.ParsePriority(priority); err != nil {
			return fmt.Errorf("failed to parse priority %q: %w", priority, err)
		}
	}
	return nil
}

// SetPriority mirrors the text PUT /priority semantics: dialerName is a
// substring match, subtag exact; it returns how many dialers matched.
func (c *ControlPlane) SetPriority(outboundName, dialerName, subtag, priority string) (int, error) {
	var group *outbound.DialerGroup
	for _, dg := range c.outboundGroups() {
		if dg != nil && dg.Name == outboundName {
			group = dg
			break
		}
	}
	if group == nil {
		return 0, fmt.Errorf("outbound '%s' not found", outboundName)
	}
	// "" means "no priority": clear the annotation and fall back to the default.
	clearing := strings.TrimSpace(priority) == ""
	var (
		pri      int
		condPris []*dialer.Priority
		err      error
	)
	if !clearing {
		pri, condPris, err = dialer.ParsePriority(priority)
		if err != nil {
			return 0, fmt.Errorf("failed to parse priority %q: %w", priority, err)
		}
	}
	matched := group.UpdatePriorities(func(d *dialer.Dialer) bool {
		return (dialerName == "" || strings.Contains(d.Name, dialerName)) &&
			(subtag == "" || d.SubscriptionTag == subtag)
	}, pri, condPris, !clearing)
	if matched > 0 {
		group.NotifyStatusChange(nil)
	}
	return matched, nil
}

// FormatPrioritySpec renders a priority and its conditional rules in the syntax
// the config file uses: "0", "0,2(,300ms)", "1,2(0s,200ms),3(201ms,)".
// An empty bound means "no bound" (0 for low, MaxInt64 for high).
func FormatPrioritySpec(pri int, conds []*dialer.Priority) string {
	var sb strings.Builder
	sb.WriteString(strconv.Itoa(pri))
	for _, c := range conds {
		low := ""
		if c.Low > 0 {
			low = c.Low.String()
		}
		high := ""
		if c.High != math.MaxInt64 {
			high = c.High.String()
		}
		fmt.Fprintf(&sb, ",%d(%s,%s)", c.Pri, low, high)
	}
	return sb.String()
}

// ResolvePriorityOwner reports which config filter line owns a dialer's
// priority annotation, how many dialers of that group share it, and the current
// spec of that line.
func (c *ControlPlane) ResolvePriorityOwner(outboundName, dialerName, subtag string) (lineIndex, dialersOnLine int, spec string, err error) {
	var group *outbound.DialerGroup
	for _, dg := range c.outboundGroups() {
		if dg != nil && dg.Name == outboundName {
			group = dg
			break
		}
	}
	if group == nil {
		return 0, 0, "", fmt.Errorf("outbound '%s' not found", outboundName)
	}
	dialers := group.DialersSnapshot()
	lineIndex = -1
	for _, d := range dialers {
		// Same matching rules as SetPriority: substring on the name, exact on
		// the subscription tag.
		if dialerName != "" && !strings.Contains(d.Name, dialerName) {
			continue
		}
		if subtag != "" && d.SubscriptionTag != subtag {
			continue
		}
		line, ok := group.AnnotationLine(d)
		if !ok || line < 0 {
			continue
		}
		if lineIndex < 0 {
			anno := group.GetAnnotation(d)
			if anno == nil {
				continue
			}
			lineIndex = line
			spec = FormatPrioritySpec(anno.Priority, anno.ConditionalPriority)
		}
	}
	if lineIndex < 0 {
		return 0, 0, "", fmt.Errorf("no config filter line owns dialer %q in outbound %q", dialerName, outboundName)
	}
	for _, d := range dialers {
		if line, ok := group.AnnotationLine(d); ok && line == lineIndex {
			dialersOnLine++
		}
	}
	return lineIndex, dialersOnLine, spec, nil
}

// LookupDomainsByIP answers which domains the DNS cache maps to an IP.
func (c *ControlPlane) LookupDomainsByIP(ipStr string) ([]controlapi.LookupResult, error) {
	addr, err := netip.ParseAddr(ipStr)
	if err != nil {
		return nil, fmt.Errorf("invalid IP %q: %w", ipStr, err)
	}
	dc := c.dnsController.Load()
	if dc == nil {
		return nil, nil
	}
	infos := dc.LookupDomainsByIP(addr)
	out := make([]controlapi.LookupResult, 0, len(infos))
	for _, info := range infos {
		out = append(out, controlapi.LookupResult{
			QName: info.QName,
			TTL:   fmt.Sprintf("%d", info.TTL),
		})
	}
	return out, nil
}

// StaticEntries returns the DNS static entries.
func (c *ControlPlane) StaticEntries() map[string]controlapi.StaticEntry {
	dc := c.dnsController.Load()
	if dc == nil {
		return map[string]controlapi.StaticEntry{}
	}
	entries := dc.GetStaticEntries()
	out := make(map[string]controlapi.StaticEntry, len(entries))
	for name, e := range entries {
		out[name] = staticEntryToAPI(e)
	}
	return out
}

// StaticEntry returns one DNS static entry.
func (c *ControlPlane) StaticEntry(name string) (controlapi.StaticEntry, bool) {
	dc := c.dnsController.Load()
	if dc == nil {
		return controlapi.StaticEntry{}, false
	}
	e, ok := dc.GetStaticEntry(name)
	if !ok {
		return controlapi.StaticEntry{}, false
	}
	return staticEntryToAPI(e), true
}

// PutStaticEntry upserts (or deletes, when all lists are empty) a static
// entry, mirroring the text server's PUT and DELETE.
func (c *ControlPlane) PutStaticEntry(name string, entry controlapi.StaticEntry) error {
	e := &config.DnsStaticEntry{
		A:    entry.A,
		AAAA: entry.AAAA,
		TXT:  entry.TXT,
		TTL:  entry.TTL,
	}
	dc := c.dnsController.Load()
	if dc == nil {
		return fmt.Errorf("DNS controller is not initialized")
	}
	return dc.UpdateStaticEntry(name, e)
}

// Connections lists live proxied flows: TCP relays and UDP endpoints, both
// registered by the data path.
func (c *ControlPlane) Connections() []controlapi.ConnectionEntry {
	return connectionEntries(connectionsSnapshot())
}

// TrafficSnapshot reports the last second's bytes per direction and the
// running totals for GET /api/traffic.
func (c *ControlPlane) TrafficSnapshot() controlapi.TrafficSample {
	return TrafficSnapshot()
}

// NewConnectionDiffer starts a streaming view of the connection table.
func (c *ControlPlane) NewConnectionDiffer() controlapi.ConnectionDiffer {
	return NewConnectionDiffer()
}

// CloseConnections closes every connection matching the filter.
func (c *ControlPlane) CloseConnections(filter controlapi.ConnectionCloseFilter) (closed, failed int) {
	return closeConnections(filter)
}

// CloseConnection closes one live proxied connection by API id.
func (c *ControlPlane) CloseConnection(id uint64) (controlapi.CloseStatus, error) {
	return closeConnection(id)
}

func staticEntryToAPI(e *config.DnsStaticEntry) controlapi.StaticEntry {
	if e == nil {
		return controlapi.StaticEntry{}
	}
	return controlapi.StaticEntry{A: e.A, AAAA: e.AAAA, TXT: e.TXT, TTL: e.TTL}
}

// supportedNetworks renders the dialer's connectivity-check support mask as
// compact letters in tcp4, tcp6, udp4, udp6 order ("t46u4"). The initial check
// establishes this matrix once; the steady-state check then uses a single
// network type per dialer, so this is a capability view, not per-network
// latency.
func supportedNetworks(d *dialer.Dialer) string {
	var mask uint32
	for i := range 4 {
		if d.Supported(i) {
			mask |= 1 << uint(i)
		}
	}
	return formatNetworkMask(mask)
}

// formatNetworkMask renders the support mask as compact letters in the order
// createCheckOptions probes: tcp6, tcp4, udp6, udp4. Bit i is network type i
// (tcp4, tcp6, udp4, udp6), so 0b1111 -> "t64u64", 0b0101 -> "t4u4", 0 -> ""
// (a group's prefix is written once, before its first supported version).
func formatNetworkMask(mask uint32) string {
	var sb strings.Builder
	prefixes := [2]byte{'t', 'u'} // tcp group, udp group
	for group := range 2 {
		wrotePrefix := false
		for _, j := range [2]int{1, 0} { // ipv6 first, matching the probe order
			i := group*2 + j
			if mask&(1<<uint(i)) == 0 {
				continue
			}
			if !wrotePrefix {
				sb.WriteByte(prefixes[group])
				wrotePrefix = true
			}
			if j == 1 {
				sb.WriteByte('6')
			} else {
				sb.WriteByte('4')
			}
		}
	}
	return sb.String()
}

// selectedDialers reports which dialer the group picks per network type.
func selectedDialers(dg *outbound.DialerGroup) map[string]string {
	selected := make(map[string]string, 4)
	for i := range 4 {
		networkType := common.IndexToNetworkType(i)
		if d := dg.Selected(networkType); d != nil {
			selected[networkType.String()] = d.Name
		}
	}
	return selected
}
