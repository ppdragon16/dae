package common

import (
	"fmt"
	"hash/maphash"
	"io"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
)

var (
	// globalRegistry 存储所有已创建的指标
	globalRegistry []*Gauge
	registryMu     sync.RWMutex

	// 预分配一个小的栈缓冲区池，供 Gather 使用
	// 这样即便并发抓取，也不产生堆分配
	lineBufPool = sync.Pool{
		New: func() any {
			b := make([]byte, 1024) // 1KB 足够格式化单行指标
			return &b
		},
	}
)

// Series 存储预格式化的标签前缀和原子数值，独立缓存行避免跨指标伪共享
type Series struct {
	prefix []byte // 预生成的 "metric_name{label1="v1",...} "
	// ident is prefix without the trailing space: the column name the metrics
	// history stores once per file. Computed at creation so a sample (every 30s)
	// does not copy a string per series.
	ident  string
	labels [5]string    // all label values; labels[0] also prunes stale labeled series
	value  atomic.Int64 // 原子操作，确保高频更新无锁
	_      [16]byte
}

// Gauge 核心结构
type Gauge struct {
	name      string
	labelKeys []string
	// Immutable copy-on-write snapshot map: zero allocations on With0/1/2/4
	// lookups (unlike sync.Map.Load(uint64) which boxes uint64 on every call).
	mu     sync.Mutex
	series atomic.Pointer[map[uint64]*Series]
}

var metricSeed = maphash.MakeSeed()

// LabelDialerID identifies one dialer wrapper instance. A dialer name can be
// reused after update-sub; the ID keeps the retired wrapper's cumulative
// series separate from the replacement until the retired wrapper's metrics are
// deleted at Close.
const LabelDialerID = "dialer_id"

// NewGauge 构造函数：预锁定定制标签键名
func NewGauge(name string, labelKeys ...string) *Gauge {
	registryMu.Lock()
	defer registryMu.Unlock()

	for _, existing := range globalRegistry {
		if existing.name == name {
			return existing
		}
	}

	g := &Gauge{
		name:      name,
		labelKeys: labelKeys,
	}
	globalRegistry = append(globalRegistry, g)
	return g
}

// --- 强类型 With 接口：彻底规避 ...string 产生的切片逃逸 ---

func (g *Gauge) lookup(key uint64) (*Series, bool) {
	if m := g.series.Load(); m != nil {
		s, ok := (*m)[key]
		return s, ok
	}
	return nil, false
}

func (g *Gauge) With0() *Series {
	if s, ok := g.lookup(0); ok {
		return s
	}
	return g.createSlow(0, [5]string{})
}

func (g *Gauge) With1(v1 string) *Series {
	var h maphash.Hash
	h.SetSeed(metricSeed)
	h.WriteString(v1)
	key := h.Sum64()

	if s, ok := g.lookup(key); ok {
		return s
	}
	return g.createSlow(key, [5]string{v1})
}

func (g *Gauge) With2(v [2]string) *Series {
	var h maphash.Hash
	h.SetSeed(metricSeed)
	h.WriteString(v[0])
	_ = h.WriteByte(0)
	h.WriteString(v[1])
	key := h.Sum64()

	if s, ok := g.lookup(key); ok {
		return s
	}
	return g.createSlow(key, [5]string{v[0], v[1]})
}

func (g *Gauge) With3(v [3]string) *Series {
	var h maphash.Hash
	h.SetSeed(metricSeed)
	h.WriteString(v[0])
	_ = h.WriteByte(0)
	h.WriteString(v[1])
	_ = h.WriteByte(0)
	h.WriteString(v[2])
	key := h.Sum64()

	if s, ok := g.lookup(key); ok {
		return s
	}
	return g.createSlow(key, [5]string{v[0], v[1], v[2]})
}

func (g *Gauge) With4(v [4]string) *Series {
	var h maphash.Hash
	h.SetSeed(metricSeed)
	h.WriteString(v[0])
	_ = h.WriteByte(0)
	h.WriteString(v[1])
	_ = h.WriteByte(0)
	h.WriteString(v[2])
	_ = h.WriteByte(0)
	h.WriteString(v[3])
	key := h.Sum64()

	if s, ok := g.lookup(key); ok {
		return s
	}
	return g.createSlow(key, [5]string{v[0], v[1], v[2], v[3]})
}

func (g *Gauge) With5(v [5]string) *Series {
	var h maphash.Hash
	h.SetSeed(metricSeed)
	for i, s := range v {
		if i > 0 {
			_ = h.WriteByte(0)
		}
		h.WriteString(s)
	}
	key := h.Sum64()

	if s, ok := g.lookup(key); ok {
		return s
	}
	return g.createSlow(key, v)
}

// Delete4 removes the series with the given labels and reports whether it
// existed. Deleting (instead of writing 0) keeps a gauge from reporting a stale
// value after the thing it measured is gone — e.g. a network type that lost
// support would otherwise sit at the last written sample forever.
func (g *Gauge) Delete4(v [4]string) bool {
	var h maphash.Hash
	h.SetSeed(metricSeed)
	h.WriteString(v[0])
	_ = h.WriteByte(0)
	h.WriteString(v[1])
	_ = h.WriteByte(0)
	h.WriteString(v[2])
	_ = h.WriteByte(0)
	h.WriteString(v[3])
	key := h.Sum64()

	g.mu.Lock()
	defer g.mu.Unlock()
	cur := g.series.Load()
	if cur == nil {
		return false
	}
	if _, existed := (*cur)[key]; !existed {
		return false
	}
	next := make(map[uint64]*Series, len(*cur)-1)
	for k, s := range *cur {
		if k != key {
			next[k] = s
		}
	}
	g.series.Store(&next)
	return true
}

// Delete5 removes the series with the given labels and reports whether it
// existed.
func (g *Gauge) Delete5(v [5]string) bool {
	var h maphash.Hash
	h.SetSeed(metricSeed)
	for i, s := range v {
		if i > 0 {
			_ = h.WriteByte(0)
		}
		h.WriteString(s)
	}
	key := h.Sum64()

	g.mu.Lock()
	defer g.mu.Unlock()
	cur := g.series.Load()
	if cur == nil {
		return false
	}
	if _, existed := (*cur)[key]; !existed {
		return false
	}
	next := make(map[uint64]*Series, len(*cur)-1)
	for k, s := range *cur {
		if k != key {
			next[k] = s
		}
	}
	g.series.Store(&next)
	return true
}

// Walk visits every series of the gauge with its label values (the gauge's
// label keys in order) and current value. It is meant for endpoints that need
// the raw numbers instead of the Prometheus text (/api/realtime).
func (g *Gauge) Walk(fn func(labels []string, value int64)) {
	m := g.series.Load()
	if m == nil {
		return
	}
	n := len(g.labelKeys)
	for _, s := range *m {
		fn(s.labels[:n], s.value.Load())
	}
}

// Value returns the current value of the label-less (With0) series, or 0 when
// it has never been set.
func (g *Gauge) Value() int64 {
	if m := g.series.Load(); m != nil {
		if s, ok := (*m)[0]; ok {
			return s.value.Load()
		}
	}
	return 0
}

// Reset 清空所有 Series，用于重建前清除残余指标
func (g *Gauge) Reset() {
	g.mu.Lock()
	g.series.Store(nil)
	g.mu.Unlock()
}

// DeleteLabelNotIn removes every series whose label at labelIndex is not in
// keep. It is used by the DNS metrics janitor to drop series for upstreams
// that are no longer present in the active configuration.
func (g *Gauge) DeleteLabelNotIn(labelIndex int, keep map[string]struct{}) int {
	if labelIndex < 0 || labelIndex >= len(g.labelKeys) || labelIndex >= 5 {
		return 0
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	cur := g.series.Load()
	if cur == nil {
		return 0
	}
	removed := 0
	for _, s := range *cur {
		if _, ok := keep[s.labels[labelIndex]]; ok {
			continue
		}
		removed++
	}
	if removed == 0 {
		return 0
	}
	next := make(map[uint64]*Series, len(*cur)-removed)
	for k, s := range *cur {
		if _, ok := keep[s.labels[labelIndex]]; ok {
			next[k] = s
		}
	}
	if len(next) == 0 {
		g.series.Store(nil)
	} else {
		g.series.Store(&next)
	}
	return removed
}

// DeleteLabelValue removes every series whose given label equals value. It is
// used to drop all metrics of a retired dialer ID after its last connection
// has drained. The label key is resolved once, so callers do not need to know
// the metric's label order.
func (g *Gauge) DeleteLabelValue(labelKey, value string) int {
	idx := g.LabelIndex(labelKey)
	if idx < 0 || idx >= 5 {
		return 0
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	cur := g.series.Load()
	if cur == nil {
		return 0
	}
	removed := 0
	for _, s := range *cur {
		if s.labels[idx] == value {
			removed++
		}
	}
	if removed == 0 {
		return 0
	}
	next := make(map[uint64]*Series, len(*cur)-removed)
	for k, s := range *cur {
		if s.labels[idx] != value {
			next[k] = s
		}
	}
	if len(next) == 0 {
		g.series.Store(nil)
	} else {
		g.series.Store(&next)
	}
	return removed
}

// LabelIndex returns the position of labelKey in this Gauge's label order, or
// -1 when the Gauge does not have that label.
func (g *Gauge) LabelIndex(labelKey string) int {
	for i, key := range g.labelKeys {
		if key == labelKey {
			return i
		}
	}
	return -1
}

// Visit calls fn for every current series while the Gauge is locked. The
// callback receives label values in label-key order and the current value. It
// must not call back into the same Gauge (the lock is not reentrant); the
// metrics janitor uses it to inspect outbound usage without parsing series
// identifiers.
func (g *Gauge) Visit(fn func(labels [5]string, value int64)) {
	if g == nil || fn == nil {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	cur := g.series.Load()
	if cur == nil {
		return
	}
	for _, s := range *cur {
		fn(s.labels, s.value.Load())
	}
}

// getOrCreate 核心逻辑：显式参数传递，彻底规避切片逃逸
func (g *Gauge) createSlow(key uint64, vals [5]string) *Series {
	g.mu.Lock()
	defer g.mu.Unlock()

	var cur map[uint64]*Series
	if p := g.series.Load(); p != nil {
		cur = *p
		if s, ok := cur[key]; ok {
			return s
		}
	}

	// 2. 慢路径：创建新 Series (仅在每个标签组合第一次出现时运行)
	// 预估容量：指标名 + 4对标签键值 + 标点符号，128字节通常足够
	buf := make([]byte, 0, 128)
	buf = append(buf, g.name...)

	numKeys := min(len(g.labelKeys), 5)
	if numKeys > 0 {
		buf = append(buf, '{')

		for i := 0; i < numKeys; i++ {
			buf = append(buf, g.labelKeys[i]...)
			buf = append(buf, '=', '"')
			for j := 0; j < len(vals[i]); j++ {
				switch vals[i][j] {
				case '\\':
					buf = append(buf, '\\', '\\')
				case '"':
					buf = append(buf, '\\', '"')
				case '\n':
					buf = append(buf, '\\', 'n')
				default:
					buf = append(buf, vals[i][j])
				}
			}
			buf = append(buf, '"')
			if i < numKeys-1 {
				buf = append(buf, ',')
			}
		}
		buf = append(buf, '}')
	}

	// 标准 Prometheus 格式：指标名与数值之间必须有一个空格
	buf = append(buf, ' ')

	newS := &Series{
		prefix: buf,
		ident:  strings.TrimSuffix(string(buf), " "),
		labels: vals,
	}

	next := make(map[uint64]*Series, len(cur)+1)
	for k, s := range cur {
		next[k] = s
	}
	next[key] = newS
	g.series.Store(&next)
	return newS
}

// --- Series 数值操作：绝对无锁 ---

func (s *Series) Set(val int64) { s.value.Store(val) }
func (s *Series) Add(val int64) { s.value.Add(val) }

// Load reports the series' current value. The control API reads the runtime
// gauges (heap/stack) through it instead of calling runtime.ReadMemStats per
// request: those gauges are refreshed by the daemon's 10s sampler, and
// ReadMemStats stops the world.
func (s *Series) Load() int64 { return s.value.Load() }
func (s *Series) Inc()        { s.value.Add(1) }
func (s *Series) Dec()        { s.value.Add(-1) }

// SeriesSlot lazily caches a single-label *Series for a Gauge so high-QPS hot
// paths pay a single atomic pointer load instead of maphash + sync.Map lookup,
// while preserving lazy registration (unused labels never appear in GatherAll
// or Snapshot).
type SeriesSlot struct {
	s atomic.Pointer[Series]
}

// Inc increments (g, label), lazily resolving and caching *Series on first use.
func (slot *SeriesSlot) Inc(g *Gauge, label string) {
	if s := slot.s.Load(); s != nil {
		s.Inc()
		return
	}
	s := g.With1(label)
	slot.s.Store(s)
	s.Inc()
}

// --- 流式输出：彻底解决 Gather 时的内存积压 ---

// GatherTo 将所有 Series 的数据直接写入 io.Writer
// 你需要传入一个预分配好的 lineBuf（建议 1KB 以上）来复用内存
func (g *Gauge) GatherTo(w io.Writer, lineBuf []byte) error {
	// 写入 Metadata
	temp := lineBuf[:0]
	temp = append(temp, "# HELP "...)
	temp = append(temp, g.name...)
	temp = append(temp, "\n# TYPE "...)
	temp = append(temp, g.name...)
	temp = append(temp, " gauge\n"...)
	if _, err := w.Write(temp); err != nil {
		return err
	}

	if m := g.series.Load(); m != nil {
		for _, s := range *m {
			// 复用传入的 lineBuf
			l := lineBuf[:0]
			l = append(l, s.prefix...)
			l = strconv.AppendInt(l, s.value.Load(), 10)
			l = append(l, '\n')

			if _, err := w.Write(l); err != nil {
				return err
			}
		}
	}

	return nil
}

// GatherAll 将所有注册的指标流式写入目标 Writer
// GatherAll writes every registered gauge, or only the ones named in only
// (nil means all). A dashboard polls a handful of values every few seconds, and
// the full exposition is ~16 KB on the router while those values are under 1 KB.
func GatherAll(w io.Writer, only map[string]struct{}) error {
	pBuf := lineBufPool.Get().(*[]byte)
	defer lineBufPool.Put(pBuf)
	lineBuf := *pBuf

	// 读锁保护注册表遍历
	registryMu.RLock()
	defer registryMu.RUnlock()

	for _, g := range globalRegistry {
		if only != nil {
			if _, ok := only[g.name]; !ok {
				continue
			}
		}
		if err := g.GatherTo(w, lineBuf); err != nil {
			return err
		}
	}
	return nil
}

// Snapshot returns every series' identifier ("name{labels}", without the value)
// and its value, in identifier order. GatherAll streams the Prometheus format;
// this is the column-oriented view the metrics history writes, where the
// identifier is stored once and samples are just values.
func Snapshot() (idents []string, values []int64) {
	registryMu.RLock()
	snapshotPairsMu.Lock()
	pairs := snapshotPairs[:0]
	for _, g := range globalRegistry {
		if m := g.series.Load(); m != nil {
			for _, s := range *m {
				pairs = append(pairs, snapshotPair{id: s.ident, v: s.value.Load()})
			}
		}
	}
	registryMu.RUnlock()

	slices.SortFunc(pairs, func(a, b snapshotPair) int { return strings.Compare(a.id, b.id) })
	idents = make([]string, len(pairs))
	values = make([]int64, len(pairs))
	for i, p := range pairs {
		idents[i], values[i] = p.id, p.v
	}
	// Keep the grown array for the next sample: it is process-wide, unlike a
	// sync.Pool entry it survives GC instead of being re-allocated (the pool
	// was losing a 24 KiB slice to every GC cycle). The strings it points to
	// are the series' own idents, so this retains nothing per-sample.
	snapshotPairs = pairs
	snapshotPairsMu.Unlock()
	return idents, values
}

// snapshotPair is one (ident, value) pair during a Snapshot; the slice is
// pooled because every sample builds the same fleet-sized list.
type snapshotPair struct {
	id string
	v  int64
}

var (
	snapshotPairsMu sync.Mutex
	snapshotPairs   []snapshotPair
)

// parseMetricsNames turns "a,b" into a set, or nil for "everything" (no filter).
func parseMetricsNames(csv string) map[string]struct{} {
	if csv == "" {
		return nil
	}
	names := make(map[string]struct{}, 8)
	for _, part := range strings.Split(csv, ",") {
		if name := strings.TrimSpace(part); name != "" {
			names[name] = struct{}{}
		}
	}
	if len(names) == 0 {
		return nil
	}
	return names
}

// Markers of the column format GatherColumns writes (the dashboard's compact
// /api/metrics?format=columns view).
const (
	columnsHeader     = "#dae-metrics v1"
	columnsSchemaHash = "#schema-hash "
	columnsSchema     = "#schema "
	columnsReuse      = "#schema-reuse"
	columnsValues     = "#values"
)

// columnsHash returns the 16-character hex FNV-1a of the identifier list (which
// must already be sorted by identifier): the schema hash a client hands back to
// skip the identifier lines.
func columnsHash(pairs []snapshotPair) [16]byte {
	const (
		offset64 = 14695981039346656037
		prime64  = 1099511628211
	)
	h := uint64(offset64)
	for i := range pairs {
		id := pairs[i].id
		for j := 0; j < len(id); j++ {
			h ^= uint64(id[j])
			h *= prime64
		}
		h ^= '\n'
		h *= prime64
	}
	const digits = "0123456789abcdef"
	var out [16]byte
	for i := range 16 {
		out[15-i] = digits[h&0xf]
		h >>= 4
	}
	return out
}

// hashMatchesString reports whether s is the 16-character hex form of hash.
func hashMatchesString(hash [16]byte, s string) bool {
	if len(s) != len(hash) {
		return false
	}
	for i := 0; i < len(hash); i++ {
		if s[i] != hash[i] {
			return false
		}
	}
	return true
}

// columnsBufPool reuses the output buffer of GatherColumns: a full response is
// ~16 KB of identifiers for the dialer latencies, a reused one a few hundred
// bytes.
var columnsBufPool = sync.Pool{New: func() any { b := make([]byte, 0, 1024); return &b }}

// GatherColumns writes the current values of the requested gauges in the
// compact column format: each identifier once, then one line with the values in
// the same order. The schema hash lets a caller that already has the identifiers
// ask for the values only:
//
//	#dae-metrics v1
//	#schema-hash 9a1c2f...
//	#schema 3
//	dae_check_latency{...}
//	...
//	#values
//	120 130 ...
//
// When schemaHint matches this response's identifier set the identifier lines
// are omitted and the header says "#schema-reuse" instead. The identifiers are
// sorted, so the hash is deterministic; the values are the same ones GatherAll
// writes (a snapshot of the gauges). Unlike the Prometheus exposition this does
// not repeat every identifier on every line.
// columnsPairsPool reuses the (ident, value) list GatherColumns sorts: the
// dialer latency gauges alone are a hundred-plus series and the endpoint is
// polled by the dashboards every 15s.
var columnsPairsPool = sync.Pool{New: func() any {
	p := make([]snapshotPair, 0, 128)
	return &p
}}

// GatherColumns writes the current values of the requested gauges in the
// compact column format: each identifier once, then one line with the values in
// the same order. The schema hash lets a caller that already has the identifiers
// ask for the values only:
//
//	#dae-metrics v1
//	#schema-hash 9a1c2f...
//	#schema 3
//	dae_check_latency{...}
//	...
//	#values
//	120 130 ...
//
// When schemaHint matches this response's identifier set the identifier lines
// are omitted and the header says "#schema-reuse" instead. The identifiers are
// sorted, so the hash is deterministic; the values are the same ones GatherAll
// writes (a snapshot of the gauges). Unlike the Prometheus exposition this does
// not repeat every identifier on every line.
//
// Both the sorted (ident, value) list and the output buffer come from pools —
// the same idea as the metrics history writer — so a steady-state response
// allocates nothing.
func GatherColumns(w io.Writer, only map[string]struct{}, schemaHint string) error {
	pBuf := columnsPairsPool.Get().(*[]snapshotPair)
	pairs := (*pBuf)[:0]
	registryMu.RLock()
	for _, g := range globalRegistry {
		if only != nil {
			if _, ok := only[g.name]; !ok {
				continue
			}
		}
		if m := g.series.Load(); m != nil {
			for _, s := range *m {
				pairs = append(pairs, snapshotPair{id: s.ident, v: s.value.Load()})
			}
		}
	}
	registryMu.RUnlock()
	slices.SortFunc(pairs, func(a, b snapshotPair) int { return strings.Compare(a.id, b.id) })

	hash := columnsHash(pairs)
	reuse := schemaHint != "" && hashMatchesString(hash, schemaHint)

	bBuf := columnsBufPool.Get().(*[]byte)
	buf := (*bBuf)[:0]
	buf = append(buf, columnsHeader...)
	buf = append(buf, '\n')
	if reuse {
		buf = append(buf, columnsReuse...)
		buf = append(buf, '\n')
	} else {
		buf = append(buf, columnsSchemaHash...)
		buf = append(buf, hash[:]...)
		buf = append(buf, '\n')
		buf = append(buf, columnsSchema...)
		buf = strconv.AppendInt(buf, int64(len(pairs)), 10)
		buf = append(buf, '\n')
		for i := range pairs {
			buf = append(buf, pairs[i].id...)
			buf = append(buf, '\n')
		}
	}
	buf = append(buf, columnsValues...)
	buf = append(buf, '\n')
	for i := range pairs {
		if i > 0 {
			buf = append(buf, ' ')
		}
		buf = strconv.AppendInt(buf, pairs[i].v, 10)
	}
	buf = append(buf, '\n')
	_, err := w.Write(buf)
	*bBuf = buf[:0]
	columnsBufPool.Put(bBuf)
	*pBuf = pairs[:0]
	columnsPairsPool.Put(pBuf)
	return err
}

func MetricsHandler(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	names := parseMetricsNames(q.Get("names"))
	// ?format=columns: 面板用的紧凑列格式 (ident 只出现一次, 值一行; 带 schema hash
	// 复用), 见 GatherColumns. 不带这个参数时仍是 Prometheus 文本, 抓取照旧。
	if q.Get("format") == "columns" {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_ = GatherColumns(w, names, q.Get("schema"))
		return
	}

	// 1. 设置标准 Prometheus 响应头
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.WriteHeader(http.StatusOK)

	// 2. 直接流式写入，不产生任何大块内存分配; ?names=a,b 只输出这几个指标
	if err := GatherAll(w, names); err != nil {
		// 这里不需要返回错误给客户端，因为 Header 已经发送
		// 可以记录到 dae 的日志中
		return
	}
}

var Metrics = struct {
	ActiveConnections  *Gauge
	CoreIpDomainBitmap *Gauge
	CoreBitmapCount    *Gauge
	DnsCacheSize       *Gauge
	// DNS pipeline. The query rate by qtype and cache outcome is what a DNS
	// panel charts; rejects and upstream failures explain a drop in it. All are
	// cumulative (the panel turns them into rates via metrics history).
	DnsQueries      *Gauge // qtype
	DnsCacheLookups *Gauge // result: hit|stale|miss
	DnsRejects      *Gauge // reason: routing|aaaa
	// One counter per (upstream, result): every exchange is either ok or error, so
	// a single family answers both "how many were sent" and "how many failed"
	// (same shape as http_requests_total{code}).
	DnsUpstreamReqs    *Gauge // upstream, result=ok|error
	DnsUpstreamUs      *Gauge // upstream; last exchange duration in microseconds
	CheckLatency       *Gauge
	CheckMovingLatency *Gauge
	CheckSelectLatency *Gauge
	DialerSelectIndex  *Gauge
	DialerHandshakeMs  *Gauge
	ConnRTTMs          *Gauge
	ErrorCount         *Gauge
	TrafficBytes       *Gauge
	StackInuse         *Gauge
	HeapInuse          *Gauge
	HeapIdle           *Gauge
	HeapReleased       *Gauge
	// Process-level gauges reported alongside the runtime ones so a dashboard
	// can render memory and traffic totals from a single /api/metrics fetch.
	RssKb            *Gauge
	MemLimit         *Gauge
	TrafficUpBytes   *Gauge
	TrafficDownBytes *Gauge
	// Datapath event pipeline: exact (never throttled) failure counts per
	// event type and site, the last error code seen, and how full the routing
	// tuple map is. See control/datapath_events.go.
	DatapathEvents         *Gauge
	DatapathEventLastErrno *Gauge
	RoutingTuplesEntries   *Gauge
}{}

var initMetricsOnce sync.Once

func InitMetrics() {
	initMetricsOnce.Do(func() {
		Metrics.ActiveConnections = NewGauge("dae_active_connections", "outbound", "subtag", "dialer", "network", LabelDialerID)
		Metrics.CoreIpDomainBitmap = NewGauge("dae_ip_domain_bitmap")
		Metrics.CoreBitmapCount = NewGauge("dae_core_bitmap_count")
		Metrics.DnsCacheSize = NewGauge("dae_dns_cache_size")
		Metrics.DnsQueries = NewGauge("dae_dns_queries_total", "qtype")
		Metrics.DnsCacheLookups = NewGauge("dae_dns_cache_lookups_total", "result")
		Metrics.DnsRejects = NewGauge("dae_dns_rejects_total", "reason")
		Metrics.DnsUpstreamReqs = NewGauge("dae_dns_upstream_requests_total", "upstream", "result")
		// Microseconds, not milliseconds: a LAN resolver answers in well under 1ms and
		// an int64 gauge in ms would collapse those to zero.
		Metrics.DnsUpstreamUs = NewGauge("dae_dns_upstream_latency_us", "upstream")
		Metrics.CheckLatency = NewGauge("dae_check_latency", "outbound", "subtag", "dialer", "network", LabelDialerID)
		Metrics.CheckMovingLatency = NewGauge("dae_check_moving_latency", "outbound", "subtag", "dialer", "network", LabelDialerID)
		Metrics.CheckSelectLatency = NewGauge("dae_check_select_latency", "outbound", "subtag", "dialer", "network", LabelDialerID)
		Metrics.DialerSelectIndex = NewGauge("dae_dialer_select_index", "outbound", "subtag", "dialer", "network", LabelDialerID)
		// DialerHandshakeMs is the measured time to establish a new proxy session
		// through a dialer (connect + TLS/QUIC handshake, plus the auth frame where
		// the protocol sends one), in milliseconds. Unlike dae_check_latency (the
		// periodic DNS probe) it comes from real sessions, so the dashboard can show
		// the dialer's live latency.
		Metrics.DialerHandshakeMs = NewGauge("dae_dialer_handshake_ms", "dialer", LabelDialerID)
		// ConnRTTMs is the latest post-dial round trip of a real proxied TCP
		// connection: from the first client payload written to the proxy stream to
		// the first upstream bytes read back. Unlike dae_check_latency (which
		// includes the dial and a DNS round trip through the proxy) it measures
		// only the data round trip, so it reads slightly lower for the same target.
		// No network label: tcp4 and tcp6 connections report into the same series,
		// the value is the latest sample from either family. The connectivity check
		// writes its measured latency here too, so an outbound whose selected dialer
		// sees no new TCP connections still refreshes (the check value includes the
		// dial and a DNS round trip through the proxy).
		Metrics.ConnRTTMs = NewGauge("dae_conn_rtt_ms", "outbound", "subtag", "dialer", LabelDialerID)
		// dae_error_count counts the forwarding failures that reach the client and
		// its log line. A failure a DNS race absorbs is deliberately not counted:
		// a sibling answered, so the client never saw it (the drop point in
		// control/dns_control.go mirrors it at debug level instead).
		Metrics.ErrorCount = NewGauge("dae_error_count", "outbound", "subtag", "dialer", "network", LabelDialerID)
		Metrics.TrafficBytes = NewGauge("dae_traffic_bytes", "outbound", "subtag", "dialer", "network", LabelDialerID)
		Metrics.StackInuse = NewGauge("dae_stack_inuse_kb")
		Metrics.HeapInuse = NewGauge("dae_heap_inuse_kb")
		Metrics.HeapIdle = NewGauge("dae_heap_idle_kb")
		Metrics.HeapReleased = NewGauge("dae_heap_released_kb")
		Metrics.RssKb = NewGauge("dae_rss_kb")
		Metrics.MemLimit = NewGauge("dae_mem_limit_bytes")
		Metrics.TrafficUpBytes = NewGauge("dae_traffic_up_bytes")
		Metrics.TrafficDownBytes = NewGauge("dae_traffic_down_bytes")
		Metrics.DatapathEvents = NewGauge("dae_datapath_events_total", "event", "site")
		Metrics.DatapathEventLastErrno = NewGauge("dae_datapath_event_last_errno", "event", "site")
		Metrics.RoutingTuplesEntries = NewGauge("dae_routing_tuples_entries")
	})
}

// DeleteDialerMetrics drops every metric series belonging to one dialer
// wrapper ID. It is called after the retired wrapper's last relay or UDP
// endpoint has gone away, so the new wrapper (which may reuse the same dialer
// name) cannot inherit the old cumulative counters.
func DeleteDialerMetrics(dialerID string) {
	if dialerID == "" {
		return
	}
	for _, g := range []*Gauge{
		Metrics.ActiveConnections,
		Metrics.TrafficBytes,
		Metrics.ErrorCount,
		Metrics.ConnRTTMs,
		Metrics.CheckLatency,
		Metrics.CheckMovingLatency,
		Metrics.CheckSelectLatency,
		Metrics.DialerSelectIndex,
		Metrics.DialerHandshakeMs,
	} {
		if g != nil {
			g.DeleteLabelValue(LabelDialerID, dialerID)
		}
	}
}

// DeleteDialerCheckMetrics drops the connectivity-check and selection metrics
// for one wrapper. They describe the wrapper's current check state, so they
// should disappear as soon as the wrapper stops checking, well before its
// draining connections finish.
func DeleteDialerCheckMetrics(dialerID string) {
	if dialerID == "" {
		return
	}
	for _, g := range []*Gauge{
		Metrics.CheckLatency,
		Metrics.CheckMovingLatency,
		Metrics.CheckSelectLatency,
		Metrics.DialerSelectIndex,
	} {
		if g != nil {
			g.DeleteLabelValue(LabelDialerID, dialerID)
		}
	}
}

// ReadRSSKb reports the process' resident set size in KB, read from
// /proc/self/status. One small file read costs far less than runtime.ReadMemStats
// and yields the number operators compare against a memory budget.
func ReadRSSKb() (int64, error) {
	b, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return 0, err
	}
	for _, line := range strings.Split(string(b), "\n") {
		if !strings.HasPrefix(line, "VmRSS:") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			break
		}
		return strconv.ParseInt(fields[1], 10, 64)
	}
	return 0, fmt.Errorf("VmRSS not found in /proc/self/status")
}
