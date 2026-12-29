package outbound

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/daeuniverse/dae/common"
	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/component/outbound/dialer"
	log "github.com/daeuniverse/dae/pkg/logger"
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
		s := make([]*dialer.Dialer, 0, 10)
		return &s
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
			return cmp.Compare(latencyI, latencyJ)
		}
		return cmp.Compare(priorityJ, priorityI)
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

	bufPtr := dialerSlicePool.Get().(*[]*dialer.Dialer)
	aliveDialers := s.getSortedAliveDialers(networkType, *bufPtr)
	s.printLatencies(aliveDialers, networkType, logfn)
	clear(aliveDialers)
	*bufPtr = aliveDialers[:0]
	dialerSlicePool.Put(bufPtr)
}

func (s *LatencyBasedSelector) printLatencies(aliveDialers []*dialer.Dialer, networkType *common.NetworkType, logfn func(args ...any)) {
	// Note: the first aliveDialer may not be the selected one due to tolerance.
	var selected *dialer.Dialer
	if networkType != nil {
		selected = s.networkIndexToDialer[common.NetworkTypeToIndex(networkType)].Load()
	}

	var builder strings.Builder
	s.writeGroupHeader(&builder, networkType)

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
			fmt.Fprintf(&builder, "%s%4d.%v %v: %v (priority: %d)\n", pointer, i+1, tagStr, dialer.Name, latencyStr, s.dialerGroup.GetPriority(dialer, s.getSortingLatency(dialer)))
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
	s.logDialerAliveTransition(dialer, alive)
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

func (s *LatencyBasedSelector) NotifyStatusChange(d *dialer.Dialer) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if d != nil && !s.dialerGroup.HasDialer(d) {
		return
	}

	var hasLatency bool
	if d != nil {
		s.updateDialerAliveState(d, d.Alive())

		var latency time.Duration
		latency, hasLatency = s.getLatencyData(d)
		if hasLatency {
			s.dialerToLatency[d] = latency
		}
	}
	type dialerSortKey struct {
		d        *dialer.Dialer
		priority int
		latency  time.Duration
	}
	allDialers := s.dialerGroup.dialersSnapshot()
	var sortKeysBuf [16]dialerSortKey
	var sortKeys []dialerSortKey
	if len(allDialers) <= len(sortKeysBuf) {
		sortKeys = sortKeysBuf[:0]
	} else {
		sortKeys = make([]dialerSortKey, 0, len(allDialers))
	}
	for _, x := range allDialers {
		if !x.Alive() {
			continue
		}
		lat := s.getSortingLatency(x)
		sortKeys = append(sortKeys, dialerSortKey{
			d:        x,
			priority: s.dialerGroup.GetPriority(x, lat),
			latency:  lat,
		})
	}
	slices.SortStableFunc(sortKeys, func(a, b dialerSortKey) int {
		if a.priority == b.priority {
			return cmp.Compare(a.latency, b.latency)
		}
		return cmp.Compare(b.priority, a.priority)
	})
	if d != nil {
		updateConnRTTMetric(s.dialerGroup, d)
	}
	var selectLatency time.Duration
	if d != nil {
		selectLatency = s.getSortingLatency(d)
	}

	var oncePrintLatencies sync.Once
	bufPtr := dialerSlicePool.Get().(*[]*dialer.Dialer)
	dialersBuf := *bufPtr
	defer func() {
		clear(dialersBuf)
		*bufPtr = dialersBuf[:0]
		dialerSlicePool.Put(bufPtr)
	}()

	for i := range 4 {
		networkType := common.IndexToNetworkType(i)
		aliveDialers := dialersBuf[:0]
		for _, k := range sortKeys {
			if k.d.Supported(i) {
				aliveDialers = append(aliveDialers, k.d)
			}
		}
		dialersBuf = aliveDialers
		oldDialer := s.networkIndexToDialer[i].Load()
		var newDialer *dialer.Dialer
		if len(aliveDialers) > 0 {
			newDialer = aliveDialers[0]
		}
		if d != nil {
			logCheckMetrics(s.dialerGroup, d, networkType, selectLatency, aliveDialers)
		}
		if oldDialer != newDialer {
			shouldSwitch := oldDialer == nil ||
				newDialer == nil ||
				!s.dialerGroup.HasDialer(oldDialer) ||
				!s.dialerToAlive[oldDialer] ||
				!isDialerAlive(oldDialer, networkType)
			if !shouldSwitch {
				oldLatency := s.getSortingLatency(oldDialer)
				newLatency := s.getSortingLatency(newDialer)
				oldPriority := s.dialerGroup.GetPriority(oldDialer, oldLatency)
				newPriority := s.dialerGroup.GetPriority(newDialer, newLatency)
				allowLatencySwitch := hasLatency || (d == nil && s.dialerToLatency[newDialer] > 0)
				shouldSwitch = newPriority > oldPriority ||
					(newPriority == oldPriority && allowLatencySwitch && newLatency < oldLatency-s.checkTolerance())
			}
			if shouldSwitch {
				s.networkIndexToDialer[i].Store(newDialer)
				s.logDialerSelection(oldDialer, newDialer, networkType)
				if log.IsLevelEnabled(log.WarnLevel) {
					oncePrintLatencies.Do(func() {
						s.printLatencies(aliveDialers, networkType, log.Warnln)
					})
				}
			}
		}
		s.handleAliveStateChange(newDialer != nil, networkType)
	}
}
