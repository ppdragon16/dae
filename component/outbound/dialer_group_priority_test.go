// SPDX-License-Identifier: AGPL-3.0-only

package outbound

import (
	"testing"
	"time"

	"github.com/daeuniverse/dae/component/outbound/dialer"
)

// TestCurrentPriorityResolvesConditionalRules pins what the control API reports
// as "the priority": the annotation's fixed value is only the fallback, the
// effective one depends on the observed latency plus add_latency.
func TestCurrentPriorityResolvesConditionalRules(t *testing.T) {
	dg := &DialerGroup{
		dialerToAnnotation: map[*dialer.Dialer]*dialer.Annotation{},
	}
	d := &dialer.Dialer{}
	anno := &dialer.Annotation{
		Priority: 5,
		ConditionalPriority: []*dialer.Priority{
			{Pri: 2, Low: 0, High: 100 * time.Millisecond},
			{Pri: 1, Low: 101 * time.Millisecond, High: 300 * time.Millisecond},
		},
		AddLatency: -50 * time.Millisecond,
	}
	dg.dialerToAnnotation[d] = anno

	// The offset participates in the range check: 120ms observed - 50ms offset
	// lands in the 0-100ms band, so the conditional rule (pri 2) applies.
	if got := dg.GetPriority(d, 70*time.Millisecond); got != 2 {
		t.Fatalf("priority at 70ms = %d, want the 0-100ms rule (2)", got)
	}
	if got := dg.GetPriority(d, 200*time.Millisecond); got != 1 {
		t.Fatalf("priority at 200ms = %d, want the 101-300ms rule (1)", got)
	}
	if got := dg.GetPriority(d, time.Second); got != 5 {
		t.Fatalf("priority above every band = %d, want the fallback (5)", got)
	}
}
