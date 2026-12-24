package outbound

import (
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/daeuniverse/dae/common"
	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/component/outbound/dialer"
	log "github.com/sirupsen/logrus"
)

type LatencyBasedSelector struct {
	BaseSelector
	checkOptionsProvider dialer.CheckOptionsProvider

	dialerToAlive   map[*dialer.Dialer]bool
	dialerToLatency map[*dialer.Dialer]time.Duration

	networkIndexToDialer [4]atomic.Pointer[dialer.Dialer]
	mu                   sync.RWMutex
}

func NewLatencyBasedSelector(dialerGroup *DialerGroup, checkOptionsProvider dialer.CheckOptionsProvider, aliveChangeCallback func(alive bool, networkType *common.NetworkType)) Selector {
	return &LatencyBasedSelector{
		BaseSelector: BaseSelector{
			dialerGroup:         dialerGroup,
			aliveChangeCallback: aliveChangeCallback,
		},
		checkOptionsProvider: checkOptionsProvider,
		dialerToAlive:        make(map[*dialer.Dialer]bool),
		dialerToLatency:      make(map[*dialer.Dialer]time.Duration),
	}
}

// RemoveDialers drops the per-dialer maps and stale selection pointers for
// dialers that left the group, so update-sub does not retain removed
// instances through this selector.
func (s *LatencyBasedSelector) RemoveDialers(removed []*dialer.Dialer) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, d := range removed {
		delete(s.dialerToAlive, d)
		delete(s.dialerToLatency, d)
		for i := range s.networkIndexToDialer {
			if s.networkIndexToDialer[i].Load() == d {
				s.networkIndexToDialer[i].Store(nil)
			}
		}
	}
}

func (s *LatencyBasedSelector) ForEachAliveState(fn func(alive bool, networkType *common.NetworkType) error) error {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.forEachAliveStateLocked(fn)
}

func (s *LatencyBasedSelector) checkTolerance() time.Duration {
	if s.checkOptionsProvider == nil {
		return 0
	}
	return s.checkOptionsProvider.CheckOptions().CheckTolerance
}

func (s *LatencyBasedSelector) Select(networkType *common.NetworkType) *dialer.Dialer {
	index := common.NetworkTypeToIndex(networkType)
	return s.networkIndexToDialer[index].Load()
}

func (s *LatencyBasedSelector) getSortingLatency(d *dialer.Dialer) time.Duration {
	return s.dialerToLatency[d] + s.dialerGroup.GetAddLatency(d)
}

var dialerSlicePool = sync.Pool{
	New: func() any {
		return make([]*dialer.Dialer, 0, 10)
	},
}

func (s *LatencyBasedSelector) getSortedAliveDialers(networkType *common.NetworkType, buf []*dialer.Dialer) (aliveDialers []*dialer.Dialer) {
	allDialers := s.dialerGroup.dialersSnapshot()
	aliveDialers = buf[:0]
	for _, d := range allDialers {
		if isDialerAlive(d, networkType) {
			aliveDialers = append(aliveDialers, d)
		}
	}

	slices.SortStableFunc(aliveDialers, func(dI, dJ *dialer.Dialer) int {
		latencyI, latencyJ := s.getSortingLatency(dI), s.getSortingLatency(dJ)
		priorityI, priorityJ := s.dialerGroup.GetPriority(dI, latencyI), s.dialerGroup.GetPriority(dJ, latencyJ)
		if priorityI == priorityJ {
			if latencyI < latencyJ {
				return -1
			}
			if latencyI > latencyJ {
				return 1
			}
			return 0
		}
		return priorityJ - priorityI
	})
	return aliveDialers
}

func isDialerAlive(dialer *dialer.Dialer, networkType *common.NetworkType) bool {
	if !dialer.Alive() {
		return false
	}
	if networkType != nil && !dialer.Supported(common.NetworkTypeToIndex(networkType)) {
		return false
	}
	return true
}

func (s *LatencyBasedSelector) PrintLatencies(networkType *common.NetworkType, logfn func(args ...any)) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	dialersBuf := dialerSlicePool.Get().([]*dialer.Dialer)
	aliveDialers := s.getSortedAliveDialers(networkType, dialersBuf)
	s.printLatencies(aliveDialers, networkType, logfn)
	clear(aliveDialers)
	dialerSlicePool.Put(aliveDialers[:0])
}

func (s *LatencyBasedSelector) printLatencies(aliveDialers []*dialer.Dialer, networkType *common.NetworkType, logfn func(args ...any)) {
	// Note: the first aliveDialer may not be the selected one due to tolerance.
	var selected *dialer.Dialer
	if networkType != nil {
		selected = s.networkIndexToDialer[common.NetworkTypeToIndex(networkType)].Load()
	}

	var builder strings.Builder
	if networkType != nil {
		fmt.Fprintf(&builder, "Group '%v' [%v]:\n", s.dialerGroup.Name, networkType.String())
	} else {
		fmt.Fprintf(&builder, "Group '%v':\n", s.dialerGroup.Name)
	}

	if len(aliveDialers) == 0 {
		builder.WriteString("\t<Empty>\n")
	} else {
		for i, dialer := range aliveDialers {
			tagStr := ""
			if dialer.SubscriptionTag != "" {
				tagStr = fmt.Sprintf(" [%v]", dialer.SubscriptionTag)
			}
			latencyStr := common.LatencyString(s.dialerToLatency[dialer], s.dialerGroup.GetAddLatency(dialer))
			if !dialer.NeedAliveState() {
				latencyStr = fmt.Sprintf("Always Alive (%v)", latencyStr)
			}
			pointer := "  "
			if dialer == selected {
				pointer = "* "
			}
			fmt.Fprintf(&builder, "%s%4d.%v %v: %v%s\n", pointer, i+1, tagStr, dialer.Name, latencyStr, fmt.Sprintf(" (priority: %d)", s.dialerGroup.GetPriority(dialer, s.getSortingLatency(dialer))))
		}
	}
	logfn(strings.TrimSuffix(builder.String(), "\n"))
}

func (s *LatencyBasedSelector) getLatencyData(dialer *dialer.Dialer) (latency time.Duration, hasLatency bool) {
	switch s.dialerGroup.selectionPolicy.Policy {
	case consts.DialerSelectionPolicy_MinLastLatency:
		latency, hasLatency = dialer.LastLatency(s.dialerGroup)
	case consts.DialerSelectionPolicy_MinAverage10Latencies:
		latency, hasLatency = dialer.AvgLatency(s.dialerGroup)
	case consts.DialerSelectionPolicy_MinMovingAverageLatencies:
		latency = dialer.MovingAverageLatency(s.dialerGroup)
		hasLatency = latency > 0
	}
	return
}

func (s *LatencyBasedSelector) updateDialerAliveState(dialer *dialer.Dialer, alive bool) {
	if s.dialerToAlive[dialer] == alive {
		return
	}
	if alive {
		log.WithFields(log.Fields{
			"dialer": dialer.Name,
			"group":  s.dialerGroup.Name,
		}).Warnf("[NOT ALIVE --> ALIVE]")
	} else {
		log.WithFields(log.Fields{
			"dialer": dialer.Name,
			"group":  s.dialerGroup.Name,
		}).Infof("[ALIVE --> NOT ALIVE]")
	}
	s.dialerToAlive[dialer] = alive
}

func (s *LatencyBasedSelector) logDialerSelection(oldBestDialer *dialer.Dialer, newBestDialer *dialer.Dialer, networkType *common.NetworkType) {
	var logLevel log.Level
	if oldBestDialer == nil {
		logLevel = log.WarnLevel
	} else {
		logLevel = log.InfoLevel
	}
	if !log.IsLevelEnabled(logLevel) {
		return
	}

	var re string
	var oldDialerName, newDialerName string

	if oldBestDialer == nil {
		oldDialerName = "<nil>"
	} else {
		re = "re-"
		oldDialerName = oldBestDialer.Name
	}

	if newBestDialer == nil {
		newDialerName = "<nil>"
	} else {
		newDialerName = newBestDialer.Name
	}

	logFields := log.Fields{
		"_new_dialer": newDialerName,
		"_old_dialer": oldDialerName,
		"group":       s.dialerGroup.Name,
		"network":     networkType.String(),
	}
	if newBestDialer != nil {
		logFields[string(s.dialerGroup.selectionPolicy.Policy)] = common.LatencyString(s.dialerToLatency[newBestDialer], s.dialerGroup.GetAddLatency(newBestDialer))
	}
	if oldBestDialer == nil {
		log.WithFields(logFields).Warnf("Group %vselects dialer", re)
	} else {
		log.WithFields(logFields).Infof("Group %vselects dialer", re)
	}
}

func (s *LatencyBasedSelector) logCheckLatency(aliveDialers []*dialer.Dialer, dialer *dialer.Dialer, networkType *common.NetworkType) {
	if dialer.Retired() || dialer.Closed() {
		// The check loop may already be mid-probe when Retire() clears the
		// series. Do not resurrect a retired wrapper's check/selection gauges.
		return
	}
	labels := [...]string{
		s.dialerGroup.Name,
		dialer.Property.SubscriptionTag,
		dialer.Name,
		networkType.String(),
		dialer.MetricID(),
	}
	if !dialer.Supported(common.NetworkTypeToIndex(networkType)) {
		// The type lost support (a discovery round probed it down). Delete the
		// gauges instead of keeping them: the last value written before it died
		// is usually a timeout-penalty sample that would otherwise sit there
		// forever as a stale reading — observed as a udp4 gauge stuck at 5s
		// while the healthy types kept updating.
		common.Metrics.CheckLatency.Delete5(labels)
		common.Metrics.CheckMovingLatency.Delete5(labels)
		common.Metrics.CheckSelectLatency.Delete5(labels)
		return
	}

	lastLatency, ok := dialer.LastLatency(s.dialerGroup)
	if !ok {
		return
	}
	common.Metrics.CheckLatency.With5(labels).Set(int64(lastLatency.Milliseconds()))
	// Keep the dashboard's realtime outbound latency fresh even when the
	// outbound's selected dialer sees no new TCP connections for a while: the
	// connectivity check's DNS exchange round trip (the dial excluded, measured
	// in netutils.DnsCheck) goes into the same per-dialer series as the
	// connection round trip (no network label).
	if rtt := dialer.CheckRTT(); rtt > 0 {
		ms := rtt.Milliseconds()
		if ms < 1 {
			ms = 1
		}
		common.Metrics.ConnRTTMs.With4([4]string{labels[0], labels[1], labels[2], dialer.MetricID()}).Set(ms)
	}

	movingLatency := dialer.MovingAverageLatency(s.dialerGroup)
	if movingLatency > 0 {
		common.Metrics.CheckMovingLatency.With5(labels).Set(int64(movingLatency.Milliseconds()))
	}

	selectLatency := s.getSortingLatency(dialer)
	if selectLatency > 0 {
		common.Metrics.CheckSelectLatency.With5(labels).Set(int64(selectLatency.Milliseconds()))
	}

	found := false
	for i, d := range aliveDialers {
		if d == dialer {
			found = true
		}
		lab := [...]string{s.dialerGroup.Name, d.Property.SubscriptionTag, d.Name, networkType.String(), d.MetricID()}
		common.Metrics.DialerSelectIndex.With5(lab).Set(int64(i))
	}
	if !found {
		common.Metrics.DialerSelectIndex.With5(labels).Set(999)
	}
}

func (s *LatencyBasedSelector) NotifyStatusChange(d *dialer.Dialer) {
	s.mu.Lock()
	defer s.mu.Unlock()

	var hasLatency bool
	if d != nil {
		s.updateDialerAliveState(d, d.Alive())

		var latency time.Duration
		latency, hasLatency = s.getLatencyData(d)
		if hasLatency {
			s.dialerToLatency[d] = latency
		}
	}
	var oncePrintLatencies sync.Once
	dialersBuf := dialerSlicePool.Get().([]*dialer.Dialer)
	defer func() {
		clear(dialersBuf)
		dialerSlicePool.Put(dialersBuf[:0])
	}()

	for i := range 4 {
		networkType := common.IndexToNetworkType(i)
		aliveDialers := s.getSortedAliveDialers(networkType, dialersBuf)
		dialersBuf = aliveDialers
		oldDialer := s.networkIndexToDialer[i].Load()
		var newDialer *dialer.Dialer
		if len(aliveDialers) > 0 {
			newDialer = aliveDialers[0]
		}
		if d != nil {
			s.logCheckLatency(aliveDialers, d, networkType)
		}
		if oldDialer != newDialer {
			oldInGroup := s.dialerGroup.HasDialer(oldDialer)
			switch {
			case oldDialer == nil,
				newDialer == nil,
				!oldInGroup,
				!s.dialerToAlive[oldDialer],
				!isDialerAlive(oldDialer, networkType):
				s.networkIndexToDialer[i].Store(newDialer)
				s.logDialerSelection(oldDialer, newDialer, networkType)
				if log.IsLevelEnabled(log.WarnLevel) {
					oncePrintLatencies.Do(func() {
						s.printLatencies(aliveDialers, networkType, log.Warnln)
					})
				}
			default:
				oldLatency := s.getSortingLatency(oldDialer)
				newLatency := s.getSortingLatency(newDialer)
				oldPriority := s.dialerGroup.GetPriority(oldDialer, oldLatency)
				newPriority := s.dialerGroup.GetPriority(newDialer, newLatency)
				allowLatencySwitch := hasLatency || (d == nil && s.dialerToLatency[newDialer] > 0)
				switch {
				case newPriority > oldPriority,
					newPriority == oldPriority && allowLatencySwitch && newLatency < oldLatency-s.checkTolerance():
					s.networkIndexToDialer[i].Store(newDialer)
					s.logDialerSelection(oldDialer, newDialer, networkType)
					if log.IsLevelEnabled(log.WarnLevel) {
						oncePrintLatencies.Do(func() {
							s.printLatencies(aliveDialers, networkType, log.Warnln)
						})
					}
				}
			}
		}
		s.handleAliveStateChange(newDialer != nil, networkType)
	}
}
