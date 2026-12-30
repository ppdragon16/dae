// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"cmp"
	"io"
	"slices"
	"strconv"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/daeuniverse/dae/common"
	"github.com/daeuniverse/dae/component/outbound"
	"github.com/daeuniverse/dae/component/outbound/dialer"
)

// realtimeScratch is the reusable state for one /api/realtime response: the
// output buffer and the aggregation slices. The overview polls this once a
// second, so a pooled scratch keeps the steady state allocation-free.
type realtimeScratch struct {
	buf   []byte
	conns []realtimeConn // (outbound, subtag) -> connections, sorted & merged
	rtts  []realtimeRTT  // (outbound, dialer, dialer_id) -> ms
}

type realtimeConn struct {
	out, sub string
	n        int64
}

type realtimeRTT struct {
	out, dialer, id string
	ms              int64
}

var realtimeScratchPool = sync.Pool{New: func() any { return new(realtimeScratch) }}

// realtimeConnRTTMaxAge bounds how long an outbound's latest real proxied
// connection RTT (including race winners) overrides the selected dialer's
// ConnRTTMs in /api/realtime before falling back while idle.
var realtimeConnRTTMaxAge = 60 * time.Second

// realtimeSlotOrder is the overview's outbound selection order: tcp6 -> tcp4 ->
// udp6 -> udp4.
var realtimeSlotOrder = [4]int{1, 0, 3, 2}

// appendJSONString appends s as a JSON string, matching encoding/json's default
// escaping: each invalid UTF-8 byte becomes U+FFFD, control/quote/backslash and
// the HTML-sensitive characters (<, >, &) are escaped, U+2028 and U+2029 are
// escaped. Only ASCII characters can require escaping; UTF-8 passes through.
func appendJSONString(b []byte, s string) []byte {
	b = append(b, '"')
	for i := 0; i < len(s); {
		if c := s[i]; c < utf8.RuneSelf {
			if c >= 0x20 && c != '"' && c != '\\' && c != '<' && c != '>' && c != '&' {
				b = append(b, c)
				i++
				continue
			}
			switch c {
			case '\\', '"':
				b = append(b, '\\', c)
			case '\b':
				b = append(b, '\\', 'b')
			case '\f':
				b = append(b, '\\', 'f')
			case '\n':
				b = append(b, '\\', 'n')
			case '\r':
				b = append(b, '\\', 'r')
			case '\t':
				b = append(b, '\\', 't')
			default:
				b = append(b, '\\', 'u', '0', '0', hexDigit(c>>4), hexDigit(c&0xf))
			}
			i++
			continue
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			// Invalid UTF-8 byte: replace it with U+FFFD, like encoding/json.
			b = append(b, 0xef, 0xbf, 0xbd)
			i++
			continue
		}
		if r == '\u2028' || r == '\u2029' {
			b = append(b, '\\', 'u', '2', '0', '2', hexDigit(byte(r&0xf)))
			i += size
			continue
		}
		b = append(b, s[i:i+size]...)
		i += size
	}
	return append(b, '"')
}

func hexDigit(v byte) byte {
	if v < 10 {
		return '0' + v
	}
	return 'a' + v - 10
}

// WriteRealtime writes the per-second overview payload as JSON, one row per
// outbound:
//
//	memory:   {rss_kb, heap_inuse_kb, mem_limit_bytes}
//	outbound: [{outbound, connection, rtt, dialer, network, cover, alive,
//	            broken, dialers, subtags}]
//	traffic:  {down, up}
//
// connection is the live connection count of the outbound, subtags its
// outbound|subtag breakdown (the connection pie), rtt the outbound's latest
// real proxied connection RTT (including race_tag winners) within
// realtimeConnRTTMaxAge — falling back to the currently selected dialer's
// ConnRTTMs when idle (tcp6 -> tcp4 -> udp6 -> udp4, the same slot order the
// overview's row uses) — and dialer/network/cover/alive describe that selection.
// An outbound with no selection whose dialers are all dead is reported broken
// (with the dialer names for the tooltip); first-probe and built-in-only
// outbounds, redirect sources and direct/block selections are left out. The
// top-level traffic rate is the bytes/s since the previous call over both
// directions (shared by every caller; see trafficRates).
//
// The JSON is appended by hand into a pooled buffer and written straight to w:
// the overview polls this every second, so the steady state allocates nothing
// besides the response writer's own buffering.
func (c *ControlPlane) WriteRealtime(w io.Writer) error {
	sc := realtimeScratchPool.Get().(*realtimeScratch)

	// Connections per outbound|subtag, merged from the per-dialer series.
	sc.conns = sc.conns[:0]
	common.Metrics.ActiveConnections.Visit(func(labels [5]string, v int64) {
		sc.conns = append(sc.conns, realtimeConn{out: labels[0], sub: labels[1], n: v})
	})
	slices.SortFunc(sc.conns, func(a, b realtimeConn) int {
		if a.out != b.out {
			return cmp.Compare(a.out, b.out)
		}
		return cmp.Compare(a.sub, b.sub)
	})
	sc.conns = mergeConns(sc.conns)

	// ConnRTTMs samples are loaded lazily only when at least one outbound has no
	// recent real connection RTT and falls back to its selected dialer.
	rttsLoaded := false

	upRate, downRate, totUp, totDown := trafficRates()

	now := time.Now()

	sc.buf = sc.buf[:0]
	sc.buf = append(sc.buf, `{"time":`...)
	sc.buf = strconv.AppendInt(sc.buf, now.UnixMilli(), 10)
	sc.buf = append(sc.buf, `,"memory":{"rss_kb":`...)
	sc.buf = strconv.AppendInt(sc.buf, common.Metrics.RssKb.Value(), 10)
	sc.buf = append(sc.buf, `,"heap_inuse_kb":`...)
	sc.buf = strconv.AppendInt(sc.buf, common.Metrics.HeapInuse.Value(), 10)
	sc.buf = append(sc.buf, `,"mem_limit_bytes":`...)
	sc.buf = strconv.AppendInt(sc.buf, common.Metrics.MemLimit.Value(), 10)
	sc.buf = append(sc.buf, `},"outbound":[`...)

	redirects := c.outboundRedirectsSnap.Load()
	written := 0
	if t := c.outboundTable(); t != nil {
		for _, idx := range t.order {
			dg := t.groups[idx]
			if dg == nil {
				continue
			}
			// Redirect sources (their traffic goes to the redirect target) are
			// not proxied outbounds the overview lists.
			if redirects != nil && redirects[idx] >= 0 {
				continue
			}
			// Selected dialer: the same tcp6 -> tcp4 -> udp6 -> udp4 slot order
			// the overview's outbound row uses.
			var sel *dialer.Dialer
			selNet := ""
			for _, ni := range realtimeSlotOrder { // tcp6, tcp4, udp6, udp4
				if d := dg.Selected(common.IndexToNetworkType(ni)); d != nil {
					sel, selNet = d, common.IndexToNetworkType(ni).String()
					break
				}
			}
			if sel != nil && (sel.Name == "direct" || sel.Name == "block" || sel.Name == "") {
				continue
			}
			broken := false
			var brokenNames []string
			if sel == nil {
				dialers := dg.DialersSnapshot()
				allBuiltin := len(dialers) > 0
				anyAlive := false
				for _, d := range dialers {
					if d.Name != "direct" && d.Name != "block" {
						allBuiltin = false
					}
					if d.Alive() {
						anyAlive = true
					}
				}
				if allBuiltin || anyAlive {
					continue
				}
				broken = true
				brokenNames = make([]string, 0, len(dialers))
				for _, d := range dialers {
					brokenNames = append(brokenNames, d.Name)
				}
			}

			// Connection count + subtag breakdown from the merged slice.
			var conns int64
			firstConn := -1
			for i := range sc.conns {
				if sc.conns[i].out != dg.Name {
					continue
				}
				if firstConn < 0 {
					firstConn = i
				}
				conns += sc.conns[i].n
			}

			if written > 0 {
				sc.buf = append(sc.buf, ',')
			}
			written++
			sc.buf = append(sc.buf, `{"outbound":`...)
			sc.buf = appendJSONString(sc.buf, dg.Name)
			sc.buf = append(sc.buf, `,"connection":`...)
			sc.buf = strconv.AppendInt(sc.buf, conns, 10)
			if !broken {
				rtt := dg.LastConnRTT(realtimeConnRTTMaxAge)
				if rtt == 0 {
					if !rttsLoaded {
						sc.rtts = sc.rtts[:0]
						common.Metrics.ConnRTTMs.Visit(func(labels [5]string, v int64) {
							sc.rtts = append(sc.rtts, realtimeRTT{out: labels[0], dialer: labels[2], id: labels[3], ms: v})
						})
						rttsLoaded = true
					}
					for i := range sc.rtts {
						r := &sc.rtts[i]
						if r.out == dg.Name && r.dialer == sel.Name && r.id == sel.MetricID() {
							rtt = r.ms
							break
						}
					}
				}
				if rtt > 0 {
					sc.buf = append(sc.buf, `,"rtt":`...)
					sc.buf = strconv.AppendInt(sc.buf, rtt, 10)
				}
				sc.buf = append(sc.buf, `,"dialer":`...)
				sc.buf = appendJSONString(sc.buf, sel.Name)
				sc.buf = append(sc.buf, `,"network":`...)
				sc.buf = appendJSONString(sc.buf, selNet)
				// cover is omitted when empty (the struct's omitempty).
				coverStart := len(sc.buf)
				sc.buf = append(sc.buf, `,"cover":"`...)
				coverVal := len(sc.buf)
				sc.buf = appendCoverage(sc.buf, dg)
				if len(sc.buf) == coverVal {
					sc.buf = sc.buf[:coverStart]
				} else {
					sc.buf = append(sc.buf, '"')
				}
			}
			sc.buf = append(sc.buf, `,"alive":`...)
			if sel != nil && sel.Alive() {
				sc.buf = append(sc.buf, "true"...)
			} else {
				sc.buf = append(sc.buf, "false"...)
			}
			if broken {
				sc.buf = append(sc.buf, `,"broken":true,"dialers":[`...)
				for i, name := range brokenNames {
					if i > 0 {
						sc.buf = append(sc.buf, ',')
					}
					sc.buf = appendJSONString(sc.buf, name)
				}
				sc.buf = append(sc.buf, ']')
			}
			if firstConn >= 0 {
				sc.buf = append(sc.buf, `,"subtags":[`...)
				first := true
				for i := firstConn; i < len(sc.conns) && sc.conns[i].out == dg.Name; i++ {
					if !first {
						sc.buf = append(sc.buf, ',')
					}
					first = false
					sc.buf = append(sc.buf, `{"subtag":`...)
					sc.buf = appendJSONString(sc.buf, sc.conns[i].sub)
					sc.buf = append(sc.buf, `,"connection":`...)
					sc.buf = strconv.AppendInt(sc.buf, sc.conns[i].n, 10)
					sc.buf = append(sc.buf, '}')
				}
				sc.buf = append(sc.buf, ']')
			}
			sc.buf = append(sc.buf, '}')
		}
	}
	var totalConns int64
	for i := range sc.conns {
		totalConns += sc.conns[i].n
	}
	sc.buf = append(sc.buf, `],"total_connections":`...)
	sc.buf = strconv.AppendInt(sc.buf, totalConns, 10)
	sc.buf = append(sc.buf, `,"traffic":{"down":`...)
	sc.buf = strconv.AppendInt(sc.buf, downRate, 10)
	sc.buf = append(sc.buf, `,"up":`...)
	sc.buf = strconv.AppendInt(sc.buf, upRate, 10)
	sc.buf = append(sc.buf, `,"down_total":`...)
	sc.buf = strconv.AppendInt(sc.buf, totDown, 10)
	sc.buf = append(sc.buf, `,"up_total":`...)
	sc.buf = strconv.AppendInt(sc.buf, totUp, 10)
	sc.buf = append(sc.buf, "}}"...)
	n, err := w.Write(sc.buf)
	if err == nil && n < len(sc.buf) {
		err = io.ErrShortWrite
	}
	sc.buf = sc.buf[:0]
	sc.conns = sc.conns[:0]
	sc.rtts = sc.rtts[:0]
	realtimeScratchPool.Put(sc)
	return err
}

// mergeConns merges adjacent (outbound, subtag) entries of a sorted slice.
func mergeConns(in []realtimeConn) []realtimeConn {
	out := in[:0]
	for _, c := range in {
		if n := len(out); n > 0 && out[n-1].out == c.out && out[n-1].sub == c.sub {
			out[n-1].n += c.n
			continue
		}
		out = append(out, c)
	}
	return out
}

// traffic state: the previous call's totals and time, so the rate is a delta
// over the actual elapsed time.
var (
	trafficRateMu   sync.Mutex
	trafficRatePrev struct {
		up, down int64
		at       time.Time
	}
)

// rateOf converts a byte delta over dt seconds to bytes/s (negative deltas —
// counter resets — count as 0).
func rateOf(delta int64, dt float64) int64 {
	if delta < 0 {
		return 0
	}
	return int64(float64(delta) / dt)
}

// trafficRates returns the bytes/s since the previous call for both directions
// (one shared sampler: all callers report the delta over the interval since the
// previous /api/realtime call by any caller). The sample (time and totals) is
// taken under the lock, so concurrent callers are serialized and cannot reorder
// the baselines: a caller never observes a negative interval or rolls the
// baseline back. The first call reports zeros.
func trafficRates() (up, down, totUp, totDown int64) {
	trafficRateMu.Lock()
	defer trafficRateMu.Unlock()
	now := time.Now()
	totUp, totDown = TrafficTotals()
	prev := trafficRatePrev
	trafficRatePrev.up, trafficRatePrev.down, trafficRatePrev.at = totUp, totDown, now
	dt := now.Sub(prev.at).Seconds()
	if prev.at.IsZero() || dt <= 0 {
		return 0, 0, totUp, totDown
	}
	return rateOf(totUp-prev.up, dt), rateOf(totDown-prev.down, dt), totUp, totDown
}

// appendCoverage appends the coverage string of the selected slots in the
// overview's t6/t4/u6/u4 order: "t64u64", "t4", "u4", ... It only emits
// t/u/6/4, so no JSON escaping is needed.
func appendCoverage(b []byte, dg *outbound.DialerGroup) []byte {
	tcp6 := dg.Selected(common.IndexToNetworkType(1)) != nil
	tcp4 := dg.Selected(common.IndexToNetworkType(0)) != nil
	udp6 := dg.Selected(common.IndexToNetworkType(3)) != nil
	udp4 := dg.Selected(common.IndexToNetworkType(2)) != nil
	if tcp6 || tcp4 {
		b = append(b, 't')
		if tcp6 {
			b = append(b, '6')
		}
		if tcp4 {
			b = append(b, '4')
		}
	}
	if udp6 || udp4 {
		b = append(b, 'u')
		if udp6 {
			b = append(b, '6')
		}
		if udp4 {
			b = append(b, '4')
		}
	}
	return b
}
