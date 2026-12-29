package outbound

import (
	"fmt"
	"strings"

	"github.com/daeuniverse/dae/common"
	"github.com/daeuniverse/dae/component/outbound/dialer"
	log "github.com/daeuniverse/dae/pkg/logger"
)

type Selector interface {
	Select(networkType *common.NetworkType) (dialer *dialer.Dialer)
	NotifyStatusChange(dialer *dialer.Dialer)
	// RemoveDialers drops per-dialer state for instances that left the group.
	// The selector maps are keyed by *dialer.Dialer and are not rebuilt by
	// ReplaceDialers, so without this they pin removed dialers for the
	// lifetime of the group.
	RemoveDialers(dialers []*dialer.Dialer)
	// ForEachAliveState invokes fn under the selector lock for each network
	// type whose alive state has been initialized.
	ForEachAliveState(fn func(alive bool, networkType *common.NetworkType) error) error
	PrintLatencies(networkType *common.NetworkType, logfn func(args ...any))
}

type BaseSelector struct {
	dialerGroup         *DialerGroup
	aliveChangeCallback func(alive bool, networkType *common.NetworkType)
	networkIndexToAlive [4]*bool
}

func (s *BaseSelector) handleAliveStateChange(alive bool, networkType *common.NetworkType) {
	if s.dialerGroup != nil && s.dialerGroup.IsClosed() {
		return
	}
	index := common.NetworkTypeToIndex(networkType)
	if s.networkIndexToAlive[index] != nil && *s.networkIndexToAlive[index] == alive {
		return
	}

	if alive {
		log.WithFields(log.Fields{
			"group":   s.dialerGroup.Name,
			"network": networkType.String(),
		}).Infof("Group is alive")
	} else {
		log.WithFields(log.Fields{
			"group":   s.dialerGroup.Name,
			"network": networkType.String(),
		}).Infof("Group has no dialer alive")
	}
	s.networkIndexToAlive[index] = &alive
	if s.aliveChangeCallback != nil {
		s.aliveChangeCallback(alive, networkType)
	}
}

func (s *BaseSelector) forEachAliveStateLocked(fn func(alive bool, networkType *common.NetworkType) error) error {
	for i := range 4 {
		if s.networkIndexToAlive[i] != nil {
			if err := fn(*s.networkIndexToAlive[i], common.IndexToNetworkType(i)); err != nil {
				return err
			}
		}
	}
	return nil
}

func (s *BaseSelector) logDialerAliveTransition(d *dialer.Dialer, alive bool) {
	fields := log.Fields{
		"dialer": d.Name,
		"group":  s.dialerGroup.Name,
	}
	if alive {
		log.WithFields(fields).Warnf("[NOT ALIVE --> ALIVE]")
	} else {
		log.WithFields(fields).Infof("[ALIVE --> NOT ALIVE]")
	}
}

func (s *BaseSelector) writeGroupHeader(b *strings.Builder, networkType *common.NetworkType) {
	if networkType != nil {
		fmt.Fprintf(b, "Group '%v' [%v]:\n", s.dialerGroup.Name, networkType.String())
	} else {
		fmt.Fprintf(b, "Group '%v':\n", s.dialerGroup.Name)
	}
}
