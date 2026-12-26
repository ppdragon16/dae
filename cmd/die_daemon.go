/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package cmd

import (
	"context"
	"os"
	"sync"

	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/config"
	"github.com/daeuniverse/dae/control"
	log "github.com/sirupsen/logrus"
)

// dieDaemon performs a deliberate shutdown. Userspace resources and active
// connections are released normally, while the eBPF datapath is either removed
// (bypass, where direct traffic is the configured outcome) or left attached for
// block/respect_routing to keep enforcing the crash policy after exit.
func dieDaemon(c *control.ControlPlane, conf *config.Config, confMu *sync.RWMutex, cancelPlaneCtx context.CancelFunc, asyncUpdateWg *sync.WaitGroup) {
	log.Warnln("[Die] Received die request; shutting down gracefully")
	_ = os.WriteFile(SignalProgressFilePath, []byte{consts.DieProcessing}, 0644)

	confMu.RLock()
	behavior := conf.Global.UnexpectedExitBehavior
	confMu.RUnlock()
	mode, err := consts.ParseCrashBehavior(behavior)
	if err != nil {
		log.WithError(err).Errorln("[Die] Invalid unexpected_exit_behavior")
		_ = os.WriteFile(SignalProgressFilePath, append([]byte{consts.DieError}, []byte("\n"+err.Error())...), 0644)
		return
	}
	if cancelPlaneCtx != nil {
		cancelPlaneCtx()
	}
	if asyncUpdateWg != nil {
		asyncUpdateWg.Wait()
	}
	keepDatapath := mode != consts.CrashBehavior_Bypass
	if err := c.MarkDatapathExited(); err != nil {
		log.WithError(err).Warnln("[Die] Failed to mark datapath exited; the process-exit tracepoint will apply the policy")
	}
	log.Warnf("[Die] unexpected_exit_behavior=%v; keep eBPF datapath=%v", mode, keepDatapath)

	stopControlAPIServer()
	cleanupDaemon(c, keepDatapath)

	_ = os.WriteFile(SignalProgressFilePath, append([]byte{consts.DieDone}, []byte("\nOK")...), 0644)
	log.Warnln("[Die] Finished")
	os.Exit(0)
}
