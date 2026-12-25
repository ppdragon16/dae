package outbound

import (
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/daeuniverse/dae/common"
	"github.com/daeuniverse/dae/component/outbound/dialer"
	log "github.com/sirupsen/logrus"
)

type FixedSelector struct {
	BaseSelector
	mu      sync.Mutex
	alive   bool
	latency time.Duration
}

func NewFixedSelector(dialerGroup *DialerGroup, aliveChangeCallback func(alive bool, networkType *common.NetworkType)) Selector {
	return &FixedSelector{
		BaseSelector: BaseSelector{
			dialerGroup:         dialerGroup,
			aliveChangeCallback: aliveChangeCallback,
		},
	}
}

// RemoveDialers is a no-op: FixedSelector keeps no per-dialer state.
func (s *FixedSelector) RemoveDialers([]*dialer.Dialer) {}

func (s *FixedSelector) ForEachAliveState(fn func(alive bool, networkType *common.NetworkType) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.forEachAliveStateLocked(fn)
}

func (s *FixedSelector) Select(networkType *common.NetworkType) (dialer *dialer.Dialer) {
	dialers := s.dialerGroup.dialersSnapshot()
	if s.dialerGroup.selectionPolicy.FixedIndex >= len(dialers) {
		return nil
	}
	dialer = dialers[s.dialerGroup.selectionPolicy.FixedIndex]
	if !dialer.Alive() {
		return nil
	}
	if dialer.NeedAliveState() && networkType != nil && !dialer.Supported(common.NetworkTypeToIndex(networkType)) {
		return nil
	}
	return dialer
}

func (s *FixedSelector) updateAliveState(dialer *dialer.Dialer, alive bool) {
	if s.alive == alive {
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
	s.alive = alive
}

func (s *FixedSelector) NotifyStatusChange(d *dialer.Dialer) {
	dialers := s.dialerGroup.dialersSnapshot()
	if s.dialerGroup.selectionPolicy.FixedIndex >= len(dialers) {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.alive = false
		s.latency = 0
		for i := range 4 {
			networkType := common.IndexToNetworkType(i)
			s.handleAliveStateChange(false, networkType)
		}
		return
	}
	target := dialers[s.dialerGroup.selectionPolicy.FixedIndex]
	if d == nil || d == target {
		s.mu.Lock()
		defer s.mu.Unlock()
		alive := target.Alive()
		if lat, ok := target.LastLatency(s.dialerGroup); ok {
			s.latency = lat
		}
		s.updateAliveState(target, alive)
		for i := range 4 {
			networkType := common.IndexToNetworkType(i)
			s.handleAliveStateChange(alive && target.Supported(i), networkType)
		}
	}
	if d != nil {
		// 选路是 fixed 的, 但每个 dialer 的检查时延/移动平均仍要发布 (面板的
		// current/moving 列、实时 RTT 都读它们). 排名列表里只有选中且存活的
		// target (rank 0), 其余 dialer 记 999: 出口时延折线只画 target.
		alive := target.Alive()
		var one [1]*dialer.Dialer
		for i := range 4 {
			networkType := common.IndexToNetworkType(i)
			var ranks []*dialer.Dialer
			if alive && target.Supported(i) {
				one[0] = target
				ranks = one[:]
			}
			logCheckMetrics(s.dialerGroup, d, networkType, 0, ranks)
		}
	}
}

func (s *FixedSelector) PrintLatencies(networkType *common.NetworkType, logfn func(args ...any)) {
	var builder strings.Builder
	if networkType != nil {
		builder.WriteString(fmt.Sprintf("Group '%v' [%v]:\n", s.dialerGroup.Name, networkType.String()))
	} else {
		builder.WriteString(fmt.Sprintf("Group '%v':\n", s.dialerGroup.Name))
	}

	dialers := s.dialerGroup.dialersSnapshot()
	if s.dialerGroup.selectionPolicy.FixedIndex >= len(dialers) {
		builder.WriteString("\t<Index Out Of Range>\n")
	} else {
		dialer := dialers[s.dialerGroup.selectionPolicy.FixedIndex]
		if dialer.Alive() {
			tagStr := ""
			if dialer.SubscriptionTag != "" {
				tagStr = fmt.Sprintf(" [%v]", dialer.SubscriptionTag)
			}
			var latencyStr string
			if dialer.NeedAliveState() {
				s.mu.Lock()
				lat := s.latency
				s.mu.Unlock()
				latencyStr = common.ShowDuration(lat)
			} else {
				latencyStr = "Always Alive"
			}
			builder.WriteString(fmt.Sprintf("%4d.%v %v: %v\n", 1, tagStr, dialer.Name, latencyStr))
		} else {
			builder.WriteString("\t<Not Alive>\n")
		}
	}
	logfn(strings.TrimSuffix(builder.String(), "\n"))
}
