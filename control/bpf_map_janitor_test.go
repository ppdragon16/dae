// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"context"
	"testing"
)

// TestJanitorStopIsIdempotent pins the crash seen on the router: a plane closed
// by a reload and again by the deferred shutdown panicked with "close of closed
// channel" inside Stop, which aborted the rest of the shutdown cleanup.
func TestJanitorStopIsIdempotent(t *testing.T) {
	j := newBpfMapJanitor(func() *bpfObjects { return nil })
	j.Start(context.Background())
	j.Stop()
	j.Stop() // must not panic
	j.Stop()
}
