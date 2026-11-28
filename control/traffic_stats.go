// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"sync"
	"sync/atomic"
	"time"

	"github.com/daeuniverse/dae/internal/controlapi"
)

// Traffic accounting for the control API's /api/traffic endpoint.
//
// The Prometheus metric (common.Metrics.TrafficBytes) already counts bytes per
// outbound/subtag/dialer/network, but it adds both directions into one series
// and keeps no global total, so it cannot answer the clash-shaped question
// "how many bytes went up and down in the last second". These atomics are the
// entire hot-path cost: one add per relayed chunk, next to the metric update
// that already happens there.
var (
	trafficUpTemp    atomic.Int64 // bytes since the last sampler tick
	trafficDownTemp  atomic.Int64
	trafficUpTotal   atomic.Int64 // bytes since process start
	trafficDownTotal atomic.Int64
	trafficUpRate    atomic.Int64 // bytes in the last sampler second
	trafficDownRate  atomic.Int64
)

// recordTraffic accounts one relayed chunk. It runs on the copy hot path, so it
// does nothing but atomic adds -- no locks, no allocations, no time calls.
func recordTraffic(up bool, n int64) {
	if n <= 0 {
		return
	}
	if up {
		trafficUpTemp.Add(n)
		trafficUpTotal.Add(n)
		return
	}
	trafficDownTemp.Add(n)
	trafficDownTotal.Add(n)
}

// TrafficSnapshot returns the last full second's bytes per direction plus the
// running totals, in the shape clash's /traffic uses.
func TrafficSnapshot() controlapi.TrafficSample {
	return controlapi.TrafficSample{
		Up:        trafficUpRate.Load(),
		Down:      trafficDownRate.Load(),
		UpTotal:   trafficUpTotal.Load(),
		DownTotal: trafficDownTotal.Load(),
	}
}

// The sampler turns the per-chunk counters into a rate the way clash does: swap
// the accumulated bytes out once a second. One wakeup per second is the whole
// background cost; totals are untouched, so they survive API restarts and
// reloads (the counters live in package state, not in the control plane).
var trafficSampler struct {
	sync.Mutex
	stop chan struct{}
	done chan struct{}
}

// StartTrafficSampler begins the one-second rate sampler. It is idempotent.
func StartTrafficSampler() {
	trafficSampler.Lock()
	defer trafficSampler.Unlock()
	if trafficSampler.stop != nil {
		return
	}
	stop, done := make(chan struct{}), make(chan struct{})
	trafficSampler.stop, trafficSampler.done = stop, done
	go func() {
		defer close(done)
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
				trafficUpRate.Store(trafficUpTemp.Swap(0))
				trafficDownRate.Store(trafficDownTemp.Swap(0))
			}
		}
	}()
}

// StopTrafficSampler ends the sampler and waits for its goroutine, so a reload
// never leaves two samplers draining the same counters.
func StopTrafficSampler() {
	trafficSampler.Lock()
	stop, done := trafficSampler.stop, trafficSampler.done
	trafficSampler.stop, trafficSampler.done = nil, nil
	trafficSampler.Unlock()
	if stop == nil {
		return
	}
	close(stop)
	<-done
}
