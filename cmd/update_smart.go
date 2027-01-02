/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package cmd

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"reflect"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/daeuniverse/dae/common/assets"
	"github.com/daeuniverse/dae/component/dns"
	"github.com/daeuniverse/dae/config"
	"github.com/daeuniverse/dae/control"
	"github.com/daeuniverse/dae/pkg/config_parser"
	log "github.com/daeuniverse/dae/pkg/logger"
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

type geoFileStamp struct {
	path      string
	size      int64
	modTime   int64
	dev       uint64
	ino       uint64
	ctimeSec  int64
	ctimeNsec int64
}

type geoAssetSnapshot struct {
	dns     map[string]geoFileStamp
	routing map[string]geoFileStamp
}

func collectParamGeoFiles(files map[string]struct{}, params []*config_parser.Param) {
	for _, p := range params {
		if p == nil {
			continue
		}
		switch p.Key {
		case "geosite":
			files["geosite.dat"] = struct{}{}
		case "geoip":
			files["geoip.dat"] = struct{}{}
		case "mmdb":
			files["geoip.mmdb"] = struct{}{}
		case "ext":
			file, _, ok := strings.Cut(p.Val, ":")
			if ok && file != "" {
				if !strings.HasSuffix(file, ".dat") {
					file += ".dat"
				}
				files[file] = struct{}{}
			}
		}
	}
}

func collectRuleGeoFiles(files map[string]struct{}, rules []*config_parser.RoutingRule) {
	for _, r := range rules {
		if r == nil {
			continue
		}
		for _, f := range r.AndFunctions {
			if f == nil {
				continue
			}
			collectParamGeoFiles(files, f.Params)
		}
	}
}

func snapshotGeoFiles(files map[string]struct{}, externDirs []string) map[string]geoFileStamp {
	if len(files) == 0 {
		return nil
	}
	finder := assets.NewLocationFinder(externDirs)
	out := make(map[string]geoFileStamp, len(files))
	for name := range files {
		path, err := finder.GetLocationAsset(name)
		if err != nil {
			out[name] = geoFileStamp{}
			continue
		}
		info, err := os.Stat(path)
		if err != nil {
			out[name] = geoFileStamp{}
			continue
		}
		stamp := geoFileStamp{
			path:    path,
			size:    info.Size(),
			modTime: info.ModTime().UnixNano(),
		}
		if st, ok := info.Sys().(*syscall.Stat_t); ok && st != nil {
			stamp.dev = uint64(st.Dev)
			stamp.ino = uint64(st.Ino)
			stamp.ctimeSec = int64(st.Ctim.Sec)
			stamp.ctimeNsec = int64(st.Ctim.Nsec)
		}
		out[name] = stamp
	}
	return out
}

func snapshotDnsGeoAssets(dnsCfg *config.Dns, externDirs []string) map[string]geoFileStamp {
	if dnsCfg == nil {
		return nil
	}
	files := make(map[string]struct{})
	collectRuleGeoFiles(files, dnsCfg.Routing.Request.Rules)
	collectRuleGeoFiles(files, dnsCfg.Routing.Response.Rules)
	if len(dnsCfg.NoOptimisticCache) > 0 {
		if params, err := dns.ParseNoOptimisticCache(dnsCfg.NoOptimisticCache); err == nil {
			collectParamGeoFiles(files, params)
		}
	}
	return snapshotGeoFiles(files, externDirs)
}

func snapshotRoutingGeoAssets(routingCfg *config.Routing, externDirs []string) map[string]geoFileStamp {
	if routingCfg == nil {
		return nil
	}
	files := make(map[string]struct{})
	collectRuleGeoFiles(files, routingCfg.Rules)
	return snapshotGeoFiles(files, externDirs)
}

func snapshotGeoAssets(conf *config.Config, externDirs []string) geoAssetSnapshot {
	if conf == nil {
		return geoAssetSnapshot{}
	}
	return geoAssetSnapshot{
		dns:     snapshotDnsGeoAssets(&conf.Dns, externDirs),
		routing: snapshotRoutingGeoAssets(&conf.Routing, externDirs),
	}
}

// applyCommandGlobalUpdate mirrors the cmd-side effects of a global hot update:
// logger, API log level, pprof listener, and the applied-conf snapshot.
func applyCommandGlobalUpdate(conf *config.Config, confMu *sync.RWMutex, newGlobal *config.Global) {
	log.SetLogger(newGlobal.LogLevel, disableTimestamp, nil)
	setControlAPILogLevel(newGlobal.LogLevel)
	confMu.Lock()
	oldPprofPort := conf.Global.PprofPort
	conf.Global = *newGlobal
	confMu.Unlock()
	if oldPprofPort != newGlobal.PprofPort {
		startPprofServer(newGlobal.PprofPort)
	}
}

func commitDnsGeoSnapshot(appliedGeo *geoAssetSnapshot, confMu *sync.RWMutex, snap map[string]geoFileStamp) {
	if appliedGeo == nil {
		return
	}
	confMu.Lock()
	appliedGeo.dns = snap
	confMu.Unlock()
}

func commitRoutingGeoSnapshot(appliedGeo *geoAssetSnapshot, confMu *sync.RWMutex, snap map[string]geoFileStamp) {
	if appliedGeo == nil {
		return
	}
	confMu.Lock()
	appliedGeo.routing = snap
	confMu.Unlock()
}

// updateGeo forces a DNS + routing reload so updated geo data assets
// (geoip.dat/geosite.dat/geoip.mmdb/ext:*.dat) take effect without touching
// subscriptions or unrelated sections.
func updateGeo(c *control.ControlPlane, conf *config.Config, appliedGeo *geoAssetSnapshot, confMu *sync.RWMutex, cfgFile string, externGeoDataDirs []string) error {
	if c == nil || conf == nil {
		return errors.New("geo update is not initialized")
	}
	if c.UpdatingApi.Load() {
		return errors.New("another update is in progress")
	}
	log.Warnln("[update-geo] Starting geo update (DNS + routing)")
	newConf, _, err := readConfig(cfgFile)
	if err != nil {
		return fmt.Errorf("re-reading config failed: %w", err)
	}
	newGeo := snapshotGeoAssets(newConf, externGeoDataDirs)
	if err := c.UpdateDns(); err != nil {
		return err
	}
	syncAppliedDns(c, conf, confMu)
	commitDnsGeoSnapshot(appliedGeo, confMu, newGeo.dns)
	if err := c.UpdateRouting(); err != nil {
		return err
	}
	syncAppliedRouting(c, conf, confMu)
	commitRoutingGeoSnapshot(appliedGeo, confMu, newGeo.routing)
	log.Warnln("[update-geo] Geo update completed successfully")
	return nil
}

// smartUpdate compares the config file and referenced geo assets with the
// applied snapshot and dispatches only the changed hot-updatable sections.
// Unsupported global changes fall back to the existing reload path; a partial
// hot-update failure is returned to the caller and must be repaired with a full
// reload.
func smartUpdate(c *control.ControlPlane, conf *config.Config, confMu *sync.RWMutex, cfgFile string) error {
	return runConfigUpdate(context.Background(), c, conf, nil, confMu, cfgFile, nil, false, nil)
}

func smartUpdateWithPostAction(ctx context.Context, c *control.ControlPlane, conf *config.Config, appliedGeo *geoAssetSnapshot, confMu *sync.RWMutex, cfgFile string, externGeoDataDirs []string, afterDone *func()) error {
	return runConfigUpdate(ctx, c, conf, appliedGeo, confMu, cfgFile, externGeoDataDirs, false, afterDone)
}

func allUpdateWithPostAction(ctx context.Context, c *control.ControlPlane, conf *config.Config, appliedGeo *geoAssetSnapshot, confMu *sync.RWMutex, cfgFile string, externGeoDataDirs []string, afterDone *func()) error {
	return runConfigUpdate(ctx, c, conf, appliedGeo, confMu, cfgFile, externGeoDataDirs, true, afterDone)
}

func runConfigUpdate(
	ctx context.Context,
	c *control.ControlPlane,
	conf *config.Config,
	appliedGeo *geoAssetSnapshot,
	confMu *sync.RWMutex,
	cfgFile string,
	externGeoDataDirs []string,
	forceAll bool,
	afterDone *func(),
) error {
	tag := "[update-smart]"
	if forceAll {
		tag = "[update-all]"
	}
	if c == nil || conf == nil {
		return fmt.Errorf("%s is not initialized", strings.Trim(tag, "[]"))
	}
	if c.UpdatingApi.Load() {
		return errors.New("another update is in progress")
	}
	if forceAll {
		log.Warnf("%s Starting full hot update (sub + geo + config diff)", tag)
	} else {
		log.Warnf("%s Starting smart update; comparing config and geo assets with applied state", tag)
	}
	newConf, _, err := readConfig(cfgFile)
	if err != nil {
		return fmt.Errorf("re-reading config failed: %w", err)
	}
	confMu.RLock()
	oldConf := *conf
	var oldGeo geoAssetSnapshot
	if appliedGeo != nil {
		oldGeo = *appliedGeo
	}
	confMu.RUnlock()

	if unsupported := control.UnsupportedGlobalChanges(&oldConf.Global, &newConf.Global); len(unsupported) > 0 {
		log.Warnf("%s Config changes require a full reload: %v", tag, unsupported)
		return errSmartFallback
	}
	diff := diffConfig(&oldConf, newConf)
	newGeo := snapshotGeoAssets(newConf, externGeoDataDirs)
	geoDnsChanged := !maps.Equal(oldGeo.dns, newGeo.dns)
	geoRoutingChanged := !maps.Equal(oldGeo.routing, newGeo.routing)

	runGlobal := diff.Global
	runDynamic := forceAll || diff.Dynamic
	runDns := forceAll || diff.Dns || geoDnsChanged
	runRouting := forceAll || diff.Routing || geoRoutingChanged
	runApi := diff.Api

	if !runGlobal && !runDynamic && !runDns && !runRouting && !runApi {
		log.Warnf("%s No configuration or geo asset changes; nothing to update", tag)
		return nil
	}
	var actions []string
	if runGlobal {
		actions = append(actions, "global")
	}
	if runApi {
		actions = append(actions, "api")
	}
	if runDynamic {
		actions = append(actions, "group/node/subscription")
	}
	if runDns {
		if geoDnsChanged && !diff.Dns && !forceAll {
			actions = append(actions, "dns(geo)")
		} else {
			actions = append(actions, "dns")
		}
	}
	if runRouting {
		if geoRoutingChanged && !diff.Routing && !forceAll {
			actions = append(actions, "routing(geo)")
		} else {
			actions = append(actions, "routing")
		}
	}
	log.Warnf("%s Applying configuration changes: %s", tag, strings.Join(actions, ", "))
	if runApi {
		if err := validateApiConfig(newConf); err != nil {
			return err
		}
	}

	var subRes control.SubscriptionUpdateResult

	// When both global and dynamic sections change, rebuild the final topology
	// once with the new global option. Applying global transport changes to the
	// old topology first would recreate wrappers that the dynamic update is
	// about to retire or replace.
	if runGlobal && runDynamic {
		newGlobal, res, err := c.UpdateGlobalWithSubscriptionsWithResult(&newConf.Global)
		if err != nil {
			return err
		}
		subRes = res
		applyCommandGlobalUpdate(conf, confMu, newGlobal)
		syncAppliedSubscriptionState(c, conf, confMu)
	} else {
		if runGlobal {
			newGlobal, err := c.UpdateGlobal()
			if err != nil {
				return err
			}
			applyCommandGlobalUpdate(conf, confMu, newGlobal)
		}
		if runDynamic {
			res, err := c.UpdateSubscriptionsWithResult()
			if err != nil {
				return err
			}
			subRes = res
			syncAppliedSubscriptionState(c, conf, confMu)
		}
	}
	if subRes.DNSRebuilt {
		commitDnsGeoSnapshot(appliedGeo, confMu, newGeo.dns)
	}
	if subRes.RoutingRebuilt {
		commitRoutingGeoSnapshot(appliedGeo, confMu, newGeo.routing)
	}
	if runDns && !subRes.DNSRebuilt {
		if err := c.UpdateDns(); err != nil {
			return err
		}
		syncAppliedDns(c, conf, confMu)
		commitDnsGeoSnapshot(appliedGeo, confMu, newGeo.dns)
	}
	if runRouting && !subRes.RoutingRebuilt {
		if err := c.UpdateRouting(); err != nil {
			return err
		}
		syncAppliedRouting(c, conf, confMu)
		commitRoutingGeoSnapshot(appliedGeo, confMu, newGeo.routing)
	}
	if runApi {
		if afterDone != nil && hasRunningControlAPIServer() {
			// Restarting an already-running Control API synchronously before
			// UpdateSmartDone/UpdateAllDone is written deadlocks against an HTTP
			// caller of POST /api/config/update waiting for the terminal code.
			// Defer the restart until after the terminal code is published.
			newApi := newConf.Api
			*afterDone = func() {
				asyncUpdateWg.Add(1)
				go func() {
					defer asyncUpdateWg.Done()
					runDeferredAPIRestart(
						ctx, 250*time.Millisecond, tag,
						cfgFile, c, conf, confMu,
						newApi, logFile, updateControlAPIServer,
					)
				}()
			}
		} else {
			confMu.RLock()
			oldApi := conf.Api
			logLevel := conf.Global.LogLevel
			confMu.RUnlock()
			if err := updateControlAPIServer(cfgFile, c, oldApi, newConf.Api, logLevel, logFile); err != nil {
				return err
			}
			confMu.Lock()
			conf.Api = newConf.Api
			confMu.Unlock()
		}
	}
	if forceAll {
		log.Warnf("%s Full hot update completed successfully", tag)
	} else {
		log.Warnf("%s Smart update completed successfully", tag)
	}
	return nil
}
