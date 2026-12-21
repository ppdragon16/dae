package outbound

import (
	"fmt"
	"math"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/daeuniverse/dae/common"
	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/component/outbound/dialer"
	"github.com/daeuniverse/outbound/pkg/fastrand"
	log "github.com/sirupsen/logrus"
)

type RandomSelector struct {
	BaseSelector
	dialerToAlive   map[*dialer.Dialer]bool
	dialerToLatency map[*dialer.Dialer]time.Duration

	networkIndexToDialers [4]atomic.Pointer[[]*dialer.Dialer]
	mu                    sync.RWMutex
}

func NewRandomSelector(dialerGroup *DialerGroup, aliveChangeCallback func(alive bool, networkType *common.NetworkType)) Selector {
	return &RandomSelector{
		BaseSelector: BaseSelector{
			dialerGroup:         dialerGroup,
			aliveChangeCallback: aliveChangeCallback,
		},
		dialerToAlive:   make(map[*dialer.Dialer]bool),
		dialerToLatency: make(map[*dialer.Dialer]time.Duration),
	}
}

// RemoveDialers drops per-dialer state and selected candidates for dialers
// that left the group.
func (s *RandomSelector) RemoveDialers(removed []*dialer.Dialer) {
	if len(removed) == 0 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	gone := make(map[*dialer.Dialer]struct{}, len(removed))
	for _, d := range removed {
		delete(s.dialerToAlive, d)
		delete(s.dialerToLatency, d)
		gone[d] = struct{}{}
	}
	for i := range s.networkIndexToDialers {
		curPtr := s.networkIndexToDialers[i].Load()
		if curPtr == nil || len(*curPtr) == 0 {
			continue
		}
		cur := *curPtr
		dst := make([]*dialer.Dialer, 0, len(cur))
		for _, d := range cur {
			if _, remove := gone[d]; !remove {
				dst = append(dst, d)
			}
		}
		s.networkIndexToDialers[i].Store(&dst)
	}
}

func (s *RandomSelector) Select(networkType *common.NetworkType) (dialer *dialer.Dialer) {
	index := common.NetworkTypeToIndex(networkType)
	ptr := s.networkIndexToDialers[index].Load()
	if ptr == nil || len(*ptr) == 0 {
		return nil
	}
	dialers := *ptr
	return dialers[fastrand.Intn(len(dialers))]
}

func (s *RandomSelector) updateDialerAliveState(dialer *dialer.Dialer, alive bool) {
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

func (s *RandomSelector) getLatencyData(dialer *dialer.Dialer) (latency time.Duration, hasLatency bool) {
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

func (s *RandomSelector) getSortedHighestPriorityAliveDialers(networkType *common.NetworkType) (aliveDialers []*dialer.Dialer) {
	dialers := s.dialerGroup.dialersSnapshot()
	highestPriority := math.MinInt
	for _, d := range dialers {
		if !isDialerAlive(d, networkType) {
			continue
		}
		if anno := s.dialerGroup.GetAnnotation(d); anno != nil && anno.Priority > highestPriority {
			highestPriority = anno.Priority
		}
	}
	for _, d := range dialers {
		if !isDialerAlive(d, networkType) {
			continue
		}
		if anno := s.dialerGroup.GetAnnotation(d); anno != nil && anno.Priority == highestPriority {
			aliveDialers = append(aliveDialers, d)
		}
	}
	return aliveDialers
}

func (s *RandomSelector) NotifyStatusChange(dialer *dialer.Dialer) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if dialer != nil {
		s.updateDialerAliveState(dialer, dialer.Alive())

		latency, hasLatency := s.getLatencyData(dialer)
		if hasLatency {
			s.dialerToLatency[dialer] = latency
		}
	}

	for i := range 4 {
		networkType := common.IndexToNetworkType(i)
		alive := s.getSortedHighestPriorityAliveDialers(networkType)
		s.networkIndexToDialers[i].Store(&alive)
		s.handleAliveStateChange(len(alive) > 0, networkType)
	}
}

func (s *RandomSelector) PrintLatencies(networkType *common.NetworkType, logfn func(args ...any)) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	var builder strings.Builder
	if networkType != nil {
		builder.WriteString(fmt.Sprintf("Group '%v' [%v]:\n", s.dialerGroup.Name, networkType.String()))
	} else {
		builder.WriteString(fmt.Sprintf("Group '%v':\n", s.dialerGroup.Name))
	}

	aliveDialers := s.getSortedHighestPriorityAliveDialers(networkType)

	if len(aliveDialers) == 0 {
		builder.WriteString("\t<Empty>\n")
	} else {
		for i, dialer := range aliveDialers {
			tagStr := ""
			if dialer.SubscriptionTag != "" {
				tagStr = fmt.Sprintf(" [%v]", dialer.SubscriptionTag)
			}
			var latencyStr string
			if dialer.NeedAliveState() {
				latencyStr = common.ShowDuration(s.dialerToLatency[dialer])
			} else {
				latencyStr = "Always Alive"
			}
			builder.WriteString(fmt.Sprintf("%4d.%v %v: %v\n", i+1, tagStr, dialer.Name, latencyStr))
		}
	}
	logfn(strings.TrimSuffix(builder.String(), "\n"))
}
