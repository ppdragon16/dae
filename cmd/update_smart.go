/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package cmd

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"time"

	"github.com/daeuniverse/dae/config"
	"github.com/daeuniverse/dae/control"
	"github.com/daeuniverse/dae/pkg/logger"
	log "github.com/sirupsen/logrus"
)

// errSmartFallback asks the signal loop to hand this request to the canonical
// SIGUSR1 full-reload path instead of reporting a smart-update terminal code.
var errSmartFallback = errors.New("smart update requires a full reload")

type configDiff struct {
	Global  bool
	Api     bool
	Dynamic bool
	Dns     bool
	Routing bool
}

func (d configDiff) any() bool {
	return d.Global || d.Api || d.Dynamic || d.Dns || d.Routing
}

// diffConfig compares the applied config (conf, kept by the cmd layer) with a
// freshly parsed config file.
func diffConfig(old, new *config.Config) configDiff {
	return configDiff{
		Global: !reflect.DeepEqual(old.Global, new.Global),
		Api:    !reflect.DeepEqual(old.Api, new.Api),
		Dynamic: !reflect.DeepEqual(old.Group, new.Group) ||
			!reflect.DeepEqual(old.Node, new.Node) ||
			!reflect.DeepEqual(old.Subscription, new.Subscription),
		Dns:     !reflect.DeepEqual(old.Dns, new.Dns),
		Routing: !reflect.DeepEqual(old.Routing, new.Routing),
	}
}

func syncAppliedDynamic(c *control.ControlPlane, conf *config.Config, confMu *sync.RWMutex) {
	if c == nil || conf == nil {
		return
	}
	groups, nodes, subs := c.AppliedDynamicSections()
	confMu.Lock()
	conf.Group, conf.Node, conf.Subscription = groups, nodes, subs
	confMu.Unlock()
}

func syncAppliedDns(c *control.ControlPlane, conf *config.Config, confMu *sync.RWMutex) {
	if c == nil || conf == nil {
		return
	}
	applied := c.AppliedDnsConfig()
	if applied == nil {
		return
	}
	confMu.Lock()
	conf.Dns = *applied
	confMu.Unlock()
}

func syncAppliedRouting(c *control.ControlPlane, conf *config.Config, confMu *sync.RWMutex) {
	if c == nil || conf == nil {
		return
	}
	applied := c.AppliedRoutingConfig()
	if applied == nil {
		return
	}
	confMu.Lock()
	conf.Routing = *applied
	confMu.Unlock()
}

func syncAppliedSubscriptionState(c *control.ControlPlane, conf *config.Config, confMu *sync.RWMutex) {
	syncAppliedDynamic(c, conf, confMu)
	// A group topology change also recompiles routing/DNS. If those updates
	// used the prepared candidates, keep the diff snapshot in sync with them.
	syncAppliedDns(c, conf, confMu)
	syncAppliedRouting(c, conf, confMu)
}

func dnsAlreadyApplied(c *control.ControlPlane, dnsCfg config.Dns) bool {
	applied := c.AppliedDnsConfig()
	return applied != nil && reflect.DeepEqual(*applied, dnsCfg)
}

func routingAlreadyApplied(c *control.ControlPlane, routingCfg config.Routing) bool {
	applied := c.AppliedRoutingConfig()
	return applied != nil && reflect.DeepEqual(*applied, routingCfg)
}

// applyCommandGlobalUpdate mirrors the cmd-side effects of the update-global
// signal: logger, API log level, pprof listener, and the applied-conf snapshot.
func applyCommandGlobalUpdate(conf *config.Config, confMu *sync.RWMutex, newGlobal *config.Global) {
	logger.SetLogger(newGlobal.LogLevel, disableTimestamp, nil)
	setControlAPILogLevel(newGlobal.LogLevel)
	confMu.Lock()
	oldPprofPort := conf.Global.PprofPort
	conf.Global = *newGlobal
	confMu.Unlock()
	if oldPprofPort != newGlobal.PprofPort {
		startPprofServer(newGlobal.PprofPort)
	}
}

// smartUpdate compares the config file with the applied snapshot and dispatches
// only the changed hot-updatable sections. Unsupported global changes fall back
// to the existing reload path; a partial hot-update failure is returned to the
// caller and must be repaired with a full reload.
func smartUpdate(c *control.ControlPlane, conf *config.Config, confMu *sync.RWMutex, cfgFile, subscriptionDir string) error {
	return smartUpdateWithPostAction(context.Background(), c, conf, confMu, cfgFile, subscriptionDir, nil)
}

func smartUpdateWithPostAction(ctx context.Context, c *control.ControlPlane, conf *config.Config, confMu *sync.RWMutex, cfgFile, subscriptionDir string, afterDone *func()) error {
	if c == nil || conf == nil {
		return errors.New("smart update is not initialized")
	}
	if c.UpdatingSub.Load() || c.UpdatingDns.Load() || c.UpdatingRouting.Load() ||
		c.UpdatingGlobal.Load() || c.UpdatingApi.Load() {
		return errors.New("another update is in progress")
	}
	log.Warnln("[update-smart] Starting smart update; comparing config with applied state")
	newConf, _, err := readConfig(cfgFile)
	if err != nil {
		return fmt.Errorf("re-reading config failed: %w", err)
	}
	confMu.RLock()
	oldConf := *conf
	confMu.RUnlock()

	if unsupported := control.UnsupportedGlobalChanges(&oldConf.Global, &newConf.Global); len(unsupported) > 0 {
		log.Warnf("[update-smart] Config changes require a full reload: %v", unsupported)
		return errSmartFallback
	}
	diff := diffConfig(&oldConf, newConf)
	if !diff.any() {
		log.Warnln("[update-smart] No configuration changes; nothing to update")
		return nil
	}
	var changed []string
	if diff.Global {
		changed = append(changed, "global")
	}
	if diff.Api {
		changed = append(changed, "api")
	}
	if diff.Dynamic {
		changed = append(changed, "group/node/subscription")
	}
	if diff.Dns {
		changed = append(changed, "dns")
	}
	if diff.Routing {
		changed = append(changed, "routing")
	}
	log.Warnf("[update-smart] Applying configuration changes: %s", strings.Join(changed, ", "))
	if diff.Api {
		if err := validateApiConfig(newConf); err != nil {
			return err
		}
	}

	// When both global and dynamic sections change, rebuild the final topology
	// once with the new global option. Applying global transport changes to the
	// old topology first would recreate wrappers that the dynamic update is
	// about to retire or replace.
	if diff.Global && diff.Dynamic {
		newGlobal, err := c.UpdateGlobalWithSubscriptions(&newConf.Global)
		if err != nil {
			return err
		}
		applyCommandGlobalUpdate(conf, confMu, newGlobal)
		syncAppliedSubscriptionState(c, conf, confMu)
	} else {
		if diff.Global {
			newGlobal, err := c.UpdateGlobal()
			if err != nil {
				return err
			}
			applyCommandGlobalUpdate(conf, confMu, newGlobal)
		}
		if diff.Dynamic {
			if err := c.UpdateSubscriptions(); err != nil {
				return err
			}
			syncAppliedSubscriptionState(c, conf, confMu)
		}
	}
	if diff.Dns {
		if dnsAlreadyApplied(c, newConf.Dns) {
			syncAppliedDns(c, conf, confMu)
		} else {
			if err := c.UpdateDns(); err != nil {
				return err
			}
			syncAppliedDns(c, conf, confMu)
		}
	}
	if diff.Routing {
		if routingAlreadyApplied(c, newConf.Routing) {
			syncAppliedRouting(c, conf, confMu)
		} else {
			if err := c.UpdateRouting(); err != nil {
				return err
			}
			syncAppliedRouting(c, conf, confMu)
		}
	}
	if diff.Api {
		if afterDone != nil && hasRunningControlAPIServer() {
			// Restarting an already-running Control API synchronously before
			// UpdateSmartDone is written deadlocks against an HTTP caller of
			// POST /api/config/update waiting for UpdateSmartDone. Defer the
			// restart until after UpdateSmartDone is published.
			newApi := newConf.Api
			*afterDone = func() {
				asyncUpdateWg.Add(1)
				go func() {
					defer asyncUpdateWg.Done()
					timer := time.NewTimer(250 * time.Millisecond)
					defer timer.Stop()
					select {
					case <-ctx.Done():
						return
					case <-timer.C:
					}
					if ctx.Err() != nil {
						return
					}
					if !c.UpdatingApi.CompareAndSwap(false, true) {
						log.Warnln("[update-smart] API update already in progress; skipping deferred API restart")
						return
					}
					defer c.UpdatingApi.Store(false)
					confMu.RLock()
					oldApi := conf.Api
					logLevel := conf.Global.LogLevel
					confMu.RUnlock()
					if err := updateControlAPIServer(cfgFile, subscriptionDir, c, oldApi, newApi, logLevel, logFile); err != nil {
						log.WithError(err).Errorln("[update-smart] Failed to restart Control API")
						return
					}
					confMu.Lock()
					conf.Api = newApi
					confMu.Unlock()
				}()
			}
		} else {
			confMu.RLock()
			oldApi := conf.Api
			logLevel := conf.Global.LogLevel
			confMu.RUnlock()
			if err := updateControlAPIServer(cfgFile, subscriptionDir, c, oldApi, newConf.Api, logLevel, logFile); err != nil {
				return err
			}
			confMu.Lock()
			conf.Api = newConf.Api
			confMu.Unlock()
		}
	}
	log.Warnln("[update-smart] Smart update completed successfully")
	return nil
}
