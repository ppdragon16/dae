/*
*  SPDX-License-Identifier: AGPL-3.0-only
*  Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package cmd

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	outbound_logger "github.com/daeuniverse/outbound/pkg/logger"
	"github.com/daeuniverse/outbound/pool"
	"github.com/daeuniverse/outbound/protocol/direct"
	"github.com/daeuniverse/quic-go"
	quicpool "github.com/daeuniverse/quic-go/pool"
	utls "github.com/refraction-networking/utls"
	"gopkg.in/natefinch/lumberjack.v2"

	_ "net/http/pprof"

	"github.com/daeuniverse/dae/cmd/internal"
	"github.com/daeuniverse/dae/cmd/internal/sdnotify"
	"github.com/daeuniverse/dae/common"
	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/common/subscription"
	"github.com/daeuniverse/dae/config"
	"github.com/daeuniverse/dae/control"
	"github.com/daeuniverse/dae/pkg/config_parser"
	log "github.com/daeuniverse/dae/pkg/logger"
	"github.com/spf13/cobra"
)

// These are variables (not constants) so tests can redirect them to a
// temporary directory without touching /var/run.
var (
	PidFilePath            = "/var/run/dae.pid"
	SignalProgressFilePath = "/var/run/dae.progress"
)

var (
	CheckNetworkLinks = []string{
		"http://edge.microsoft.com/captiveportal/generate_204",
		"http://www.gstatic.com/generate_204",
		"http://www.qualcomm.cn/generate_204",
	}
	std         = log.New()
	pprofServer *http.Server
)

func init() {
	runCmd.PersistentFlags().StringVarP(&cfgFile, "config", "c", "", "Config file of dae.(required)")
	runCmd.PersistentFlags().StringVar(&logFile, "logfile", "", "Log file to write. Empty means writing to std and stderr.")
	runCmd.PersistentFlags().IntVar(&logFileMaxSize, "logfile-maxsize", 30, "Unit: MB. The maximum size in megabytes of the log file before it gets rotated.")
	runCmd.PersistentFlags().IntVar(&logFileMaxBackups, "logfile-maxbackups", 3, "The maximum number of old log files to retain.")
	runCmd.PersistentFlags().BoolVar(&disableTimestamp, "disable-timestamp", false, "Disable timestamp.")
	runCmd.PersistentFlags().BoolVar(&disablePidFile, "disable-pidfile", false, "Not generate /var/run/dae.pid.")
	runCmd.PersistentFlags().BoolVar(&disableAuthSudo, "disable-sudo", false, "Disable sudo prompt ,may cause startup failure due to insufficient permissions")
	rand.Shuffle(len(CheckNetworkLinks), func(i, j int) {
		CheckNetworkLinks[i], CheckNetworkLinks[j] = CheckNetworkLinks[j], CheckNetworkLinks[i]
	})
}

var (
	cfgFile           string
	logFile           string
	logFileMaxSize    int
	logFileMaxBackups int
	disableTimestamp  bool
	disablePidFile    bool
	disableAuthSudo   bool

	runCmd = &cobra.Command{
		Use:   "run",
		Short: "To run dae in the foreground.",
		Run: func(cmd *cobra.Command, args []string) {
			if cfgFile == "" {
				std.Fatalln("Argument \"--config\" or \"-c\" is required but not provided.")
			}
			if disableAuthSudo && os.Geteuid() != 0 {
				std.Fatalln("Auto-sudo is disabled and current user is not root.")
			}
			// Require "sudo" if necessary.
			if !disableAuthSudo {
				internal.AutoSu()
			}

			// Read config from --config cfgFile.
			conf, includes, err := readConfig(cfgFile)
			if err != nil {
				std.WithFields(log.Fields{
					"err": err,
				}).Fatalln("Failed to read config")
			}

			var logOpts *lumberjack.Logger
			if logFile != "" {
				logOpts = &lumberjack.Logger{
					Filename:   logFile,
					MaxSize:    logFileMaxSize,
					MaxAge:     0,
					MaxBackups: logFileMaxBackups,
					LocalTime:  true,
					Compress:   true,
				}
			}
			log.SetLogger(conf.Global.LogLevel, disableTimestamp, logOpts)

			std.Infof("Include config files: [%v]", strings.Join(includes, ", "))
			Run(conf, includes, []string{filepath.Dir(cfgFile)})
		},
	}
)

func Run(conf *config.Config, includes []string, externGeoDataDirs []string) {
	control.LogFileDir = filepath.Dir(logFile)

	// Remove AbortFile at beginning.
	_ = os.Remove(AbortFile)

	startPprofServer(conf.Global.PprofPort)

	// New ControlPlane.
	appliedGeo := snapshotGeoAssets(conf, externGeoDataDirs)
	c, err := newControlPlane(nil, conf, externGeoDataDirs, false)
	if err != nil {
		std.Fatalln(err)
	}

	// Store config state for subscription updates.
	subscriptionDir := os.Getenv("DAE_LOCATION_SUBSCRIPTION")
	if subscriptionDir == "" {
		subscriptionDir = filepath.Dir(cfgFile)
	}
	var confMu sync.RWMutex
	curIncludes := append([]string(nil), includes...)
	c.SetConfigState(cfgFile, subscriptionDir, conf, curIncludes)
	planeCtx, cancelPlaneCtx := context.WithCancel(context.Background())
	defer func() {
		cancelPlaneCtx()
		asyncUpdateWg.Wait()
	}()

	if err := startControlAPIServer(cfgFile, c, conf.Api, conf.Global.LogLevel, logFile); err != nil {
		std.Errorf("Failed to start the control API: %v", err)
	}

	// Serve tproxy TCP/UDP server util signals.
	var listener *control.Listener
	sigs := make(chan os.Signal, 8)
	errCh := make(chan error, 1)
	signal.Notify(sigs, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT, syscall.SIGILL, syscall.SIGUSR1, syscall.SIGUSR2)
	go func() {
		readyChan := make(chan bool, 1)
		go func() {
			<-readyChan
			sdnotify.Ready()
			if !disablePidFile {
				_ = os.WriteFile(PidFilePath, []byte(strconv.Itoa(os.Getpid())), 0644)
			}
			_ = writeSignalProgressFile([]byte{consts.ReloadDone})
		}()
		err := control.GetDaeNetns().With(func() error {
			if listener, err = c.ListenAndServe(readyChan, conf.Global.TproxyPort, conf.Global.TproxyReuseport); err != nil {
				return common.Wrap(err, "ListenAndServe")
			}
			return nil
		})
		if err != nil {
			errCh <- err
		} else {
			sigs <- nil
		}
	}()

	// Closure, not `defer exit(c)`: a reload swaps c, and the startup plane has
	// already been closed by that reload. Capturing c at defer time made the
	// shutdown close a dead plane a second time.
	defer func() { exit(c) }()
	// A panic must not unwind into exit(): closing the plane detaches the TC
	// hooks, and with no hooks attached every flow - including the proxied ones
	// - leaves as plain direct traffic. Leaving the datapath in place lets the
	// eBPF exit tracepoint mark the control plane gone, so
	// global.unexpected_exit_behavior decides what happens instead (bypass,
	// block or respect_routing). Registered after the defer above so it runs
	// first; os.Exit skips the detach.
	defer func() {
		r := recover()
		if r == nil {
			return
		}
		std.Errorf("dae panicked: %v\n%s", r, debug.Stack())
		// bypass keeps the historical fail-open: the hooks are detached and
		// traffic leaves direct, so the usual cleanup still runs (it also
		// removes the daens mount and restores sysctls). The two fail-closed
		// modes are the ones that need the datapath left in place.
		confMu.RLock()
		unexpectedExitBehavior := conf.Global.UnexpectedExitBehavior
		confMu.RUnlock()
		mode, err := consts.ParseCrashBehavior(unexpectedExitBehavior)
		if err != nil || mode == consts.CrashBehavior_Bypass {
			return
		}
		std.Errorf("Leaving the eBPF datapath attached: unexpected_exit_behavior=%v takes over.", mode)
		os.Exit(1)
	}()

	reloadingErr := error(nil)
	isSuspend := false
	abortConnections := false
	var pendingReloadAPIRestart func()
loop:
	for {
		select {
		case sig := <-sigs:
			switch sig {
			case nil:
				if listener == nil {
					// Failed to listen. Exit.
					break loop
				}
				// Serve.
				std.Infoln("[Reload] Serve")
				readyChan := make(chan bool, 1)
				go func() {
					if err := c.Serve(readyChan, listener); err != nil {
						errCh <- common.Wrap(err, "Serve")
					} else {
						sigs <- nil
					}
				}()
				<-readyChan
				sdnotify.Ready()
				if reloadingErr == nil {
					_ = writeSignalProgressFile(append([]byte{consts.ReloadDone}, []byte("\nOK")...))
				} else {
					_ = writeSignalProgressFile(append([]byte{consts.ReloadError}, []byte("\n"+reloadingErr.Error())...))
				}
				if pendingReloadAPIRestart != nil {
					fn := pendingReloadAPIRestart
					pendingReloadAPIRestart = nil
					fn()
				}
				std.Warnln("[Reload] Finished")
			case syscall.SIGUSR2:
				isSuspend = true
				fallthrough
			case syscall.SIGUSR1:
				// Reload signal.
				if isSuspend {
					std.Warnln("[Reload] Received suspend signal; prepare to suspend")
				} else {
					std.Warnln("[Reload] Received reload signal; prepare to reload")
				}
				sdnotify.Reloading()
				_ = writeSignalProgressFile([]byte{consts.ReloadProcessing})
				reloadingErr = nil

				// Load new config.
				abortConnections = os.Remove(AbortFile) == nil
				std.Warnln("[Reload] Load new config")
				confMu.RLock()
				oldConf := *conf
				confMu.RUnlock()
				var newConf *config.Config
				var newIncludes []string
				suspending := isSuspend
				if isSuspend {
					isSuspend = false
					newConf, err = emptyConfig()
					if err != nil {
						std.WithFields(log.Fields{
							"err": err,
						}).Errorln("[Reload] Failed to reload")
						sdnotify.Ready()
						_ = writeSignalProgressFile(append([]byte{consts.ReloadError}, []byte("\n"+err.Error())...))
						continue
					}
					newConf.Global = oldConf.Global.Clone()
					newConf.Global.WanInterface = nil
					newConf.Global.LanInterface = nil
					newConf.Global.LogLevel = "warning"
					newConf.Global.DisableWaitingNetwork = true
				} else {
					newConf, newIncludes, err = readConfig(cfgFile)
					if err != nil {
						std.Errorf("%+v", common.Wrap(err, "[Reload] Failed to reload"))
						sdnotify.Ready()
						_ = writeSignalProgressFile(append([]byte{consts.ReloadError}, []byte("\n"+err.Error())...))
						continue
					}
					std.Infof("Include config files: [%v]", strings.Join(newIncludes, ", "))
				}
				// New logger.
				log.SetLogger(newConf.Global.LogLevel, disableTimestamp, nil)

				// Wait for any in-flight async hot-update goroutine (update-sub,
				// update-geo, deferred smart/all API restart) and stop the
				// periodic subscription auto-updater before ejecting BPF and
				// swapping the control plane.
				cancelPlaneCtx()
				asyncUpdateWg.Wait()
				pendingReloadAPIRestart = nil
				c.StopAutoUpdateSubscriptions()

				// Re-snapshot oldConf after asyncUpdateWg drains so rollback
				// restores any hot updates that landed while we waited.
				confMu.RLock()
				oldConf = *conf
				confMu.RUnlock()

				// New control plane.
				obj := c.EjectBpf()
				std.Warnln("[Reload] Load new control plane")
				reloadGeo := snapshotGeoAssets(newConf, externGeoDataDirs)
				newC, err := newControlPlane(obj, newConf, externGeoDataDirs, suspending)
				if err != nil {
					reloadingErr = err
					std.Errorf("%+v", common.Wrap(err, "[Reload] Failed to reload; try to roll back configuration"))
					// Load last config back; skip persist.d cleanup so rolling
					// back into suspend (emptyConfig) never wipes cached .sub files.
					reloadGeo = snapshotGeoAssets(&oldConf, externGeoDataDirs)
					newC, err = newControlPlane(obj, &oldConf, externGeoDataDirs, true)
					if err != nil {
						// Both the reload and the rollback failed: keep the
						// running plane untouched (it still owns the datapath)
						// instead of swapping in a nil plane and closing it here,
						// which the oldC.Close() below would close twice.
						// EjectBpf only detached the close-defer, so hand the BPF
						// state back or the plane would never close it.
						c.InjectBpf(obj)
						if rerr := c.RefreshOutboundConnectivity(); rerr != nil {
							std.Warnf("[Reload] Failed to restore outbound connectivity after rollback failure: %v", rerr)
						}
						c.StartAutoUpdateSubscriptions()
						planeCtx, cancelPlaneCtx = context.WithCancel(context.Background())
						log.SetLogger(oldConf.Global.LogLevel, disableTimestamp, nil)
						sdnotify.Ready()
						std.Errorf("%+v", common.Wrap(err, "[Reload] Failed to roll back configuration; keeping the running control plane"))
						_ = writeSignalProgressFile(append([]byte{consts.ReloadError}, []byte("\n"+err.Error())...))
						continue
					}
					newConf = &oldConf
					newIncludes = append([]string(nil), curIncludes...)
					log.SetLogger(oldConf.Global.LogLevel, disableTimestamp, nil)
					std.Errorln("[Reload] Last reload failed; rolled back configuration")
				} else {
					std.Warnln("[Reload] Stopped old control plane")
				}
				planeCtx, cancelPlaneCtx = context.WithCancel(context.Background())

				// Inject bpf objects into the new control plane life-cycle.
				newC.InjectBpf(obj)

				// Prepare new context.
				oldC := c
				c = newC

				// Store config state for subscription updates.
				reloadSubscriptionDir := os.Getenv("DAE_LOCATION_SUBSCRIPTION")
				if reloadSubscriptionDir == "" {
					reloadSubscriptionDir = filepath.Dir(cfgFile)
				}
				curIncludes = append([]string(nil), newIncludes...)
				c.SetConfigState(cfgFile, reloadSubscriptionDir, newConf, curIncludes)

				// Swap the live Control API to the new plane BEFORE closing oldC
				// so concurrent requests never hit a closed plane, and keep the
				// HTTP server alive across reloads so POST /api/config/reload can
				// observe ReloadDone instead of returning HTTP 500 context canceled.
				apiSwapped := swapControlAPIPlane(c, newConf.Global.LogLevel)

				// Keep conf.Api at the currently running API config until any
				// deferred API restart actually succeeds, so rapid back-to-back
				// reloads, failed restarts, and SIGHUP updates stay synchronized.
				desiredApi := newConf.Api
				if apiSwapped && oldConf.Api != desiredApi {
					newConf.Api = oldConf.Api
				}
				confMu.Lock()
				conf = newConf
				appliedGeo = reloadGeo
				confMu.Unlock()

				// Ready to close.
				if abortConnections {
					oldC.AbortConnections()
				}
				oldC.Close()
				oldC = nil
				if err := c.FinalizeReloadCutover(); err != nil {
					std.Warnf("[Reload] Failed to finalize BPF state after closing old control plane: %v", err)
				}

				startPprofServer(newConf.Global.PprofPort)
				if !apiSwapped {
					if err := startControlAPIServer(cfgFile, c, desiredApi, newConf.Global.LogLevel, logFile); err != nil {
						std.Errorf("Failed to start the control API: %v", err)
						confMu.Lock()
						conf.Api = oldConf.Api
						confMu.Unlock()
					}
				} else if oldConf.Api != desiredApi {
					restartCtx := planeCtx
					restartPlane := c
					restartConf := conf
					pendingReloadAPIRestart = func() {
						asyncUpdateWg.Add(1)
						go func() {
							defer asyncUpdateWg.Done()
							runDeferredAPIRestart(
								restartCtx, 250*time.Millisecond, "[Reload]",
								cfgFile, restartPlane, restartConf, &confMu,
								desiredApi, logFile, updateControlAPIServer,
							)
						}()
					}
				}

				go runtime.GC()
			case syscall.SIGHUP:
				// Read discriminator to determine update operation.
				code, _, _ := readSignalProgressFile()
				switch code {
				case consts.UpdateDnsSend:
					targetC, targetConf := c, conf
					runUpdateSignal("update-dns", "DNS",
						consts.UpdateDnsProcessing, consts.UpdateDnsDone, consts.UpdateDnsError,
						&targetC.UpdatingHot, true, func() error {
							if targetC.UpdatingApi.Load() {
								return errors.New("another update is in progress")
							}
							var preGeo map[string]geoFileStamp
							havePreGeo := false
							if newConf, _, err := readConfig(cfgFile); err == nil {
								preGeo = snapshotDnsGeoAssets(&newConf.Dns, externGeoDataDirs)
								havePreGeo = true
							}
							if err := targetC.UpdateDns(); err != nil {
								return err
							}
							syncAppliedDns(targetC, targetConf, &confMu)
							if havePreGeo {
								commitDnsGeoSnapshot(&appliedGeo, &confMu, preGeo)
							}
							return nil
						})
				case consts.UpdateGeoSend:
					targetC, targetConf := c, conf
					runUpdateSignal("update-geo", "geo",
						consts.UpdateGeoProcessing, consts.UpdateGeoDone, consts.UpdateGeoError,
						&targetC.UpdatingHot, true, func() error {
							return updateGeo(targetC, targetConf, &appliedGeo, &confMu, cfgFile, externGeoDataDirs)
						})
				case consts.UpdateSmartSend:
					var afterSmart func()
					runUpdateSignal("update-smart", "smart",
						consts.UpdateSmartProcessing, consts.UpdateSmartDone, consts.UpdateSmartError,
						&c.UpdatingHot, false, func() error {
							return smartUpdateWithPostAction(planeCtx, c, conf, &appliedGeo, &confMu, cfgFile, externGeoDataDirs, &afterSmart)
						})
					if afterSmart != nil {
						afterSmart()
					}
				case consts.UpdateAllSend:
					var afterAll func()
					runUpdateSignal("update-all", "all",
						consts.UpdateAllProcessing, consts.UpdateAllDone, consts.UpdateAllError,
						&c.UpdatingHot, false, func() error {
							return allUpdateWithPostAction(planeCtx, c, conf, &appliedGeo, &confMu, cfgFile, externGeoDataDirs, &afterAll)
						})
					if afterAll != nil {
						afterAll()
					}
				case consts.DieSend:
					dieDaemon(c, conf, &confMu, cancelPlaneCtx, &asyncUpdateWg)
				default:
					// Fall through to subscription update (backward compatible,
					// UpdateSubSend or unknown codes all trigger update-sub).
					targetC, targetConf := c, conf
					runUpdateSignal("update-sub", "subscriptions",
						consts.UpdateSubProcessing, consts.UpdateSubDone, consts.UpdateSubError,
						&targetC.UpdatingHot, true, func() error {
							if targetC.UpdatingApi.Load() {
								return errors.New("another update is in progress")
							}
							var preGeo geoAssetSnapshot
							havePreGeo := false
							if newConf, _, err := readConfig(cfgFile); err == nil {
								preGeo = snapshotGeoAssets(newConf, externGeoDataDirs)
								havePreGeo = true
							}
							res, err := targetC.UpdateSubscriptionsWithResult()
							if err != nil {
								return err
							}
							syncAppliedSubscriptionState(targetC, targetConf, &confMu)
							if havePreGeo && res.DNSRebuilt {
								commitDnsGeoSnapshot(&appliedGeo, &confMu, preGeo.dns)
							}
							if havePreGeo && res.RoutingRebuilt {
								commitRoutingGeoSnapshot(&appliedGeo, &confMu, preGeo.routing)
							}
							return nil
						})
				}
			default:
				std.Infof("Received signal: %v", sig.String())
				break loop
			}
		case err := <-errCh:
			std.Errorf("%+v", err)
			break loop
		}
	}
	cancelPlaneCtx()
	asyncUpdateWg.Wait()
	stopControlAPIServer()
	startPprofServer(0)
}

func exit(c *control.ControlPlane) {
	cleanupDaemon(c, false)
}

func runDeferredAPIRestart(
	ctx context.Context,
	delay time.Duration,
	tag string,
	cfgFile string,
	plane *control.ControlPlane,
	conf *config.Config,
	confMu *sync.RWMutex,
	newApi config.Api,
	logFile string,
	apply func(cfgFile string, c *control.ControlPlane, oldApi, newApi config.Api, logLevel, logFile string) error,
) {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return
	case <-timer.C:
	}
	if ctx.Err() != nil {
		return
	}
	if !plane.UpdatingApi.CompareAndSwap(false, true) {
		std.Warnf("%s API update already in progress; skipping deferred API restart", tag)
		return
	}
	defer plane.UpdatingApi.Store(false)
	confMu.RLock()
	oldApi := conf.Api
	logLevel := conf.Global.LogLevel
	confMu.RUnlock()
	if err := apply(cfgFile, plane, oldApi, newApi, logLevel, logFile); err != nil {
		std.Errorf("%s Failed to restart the control API: %v", tag, err)
		return
	}
	confMu.Lock()
	conf.Api = newApi
	confMu.Unlock()
}

// cleanupDaemon removes process resources and closes the control plane. When
// keepDatapath is true, only userspace resources are released; the eBPF
// programs, TC hooks and maps stay attached for unexpected_exit_behavior.
func cleanupDaemon(c *control.ControlPlane, keepDatapath bool) {
	if err := os.Remove(PidFilePath); err != nil {
		std.Errorf("%+v", common.Wrap(err, "failed to remove pid file"))
	}
	// Close the control plane BEFORE tearing down DaeNetns/SysctlManager so
	// running workers (e.g. anyfrom_pool) never observe closed netns handles.
	// When keepDatapath is true (unexpected_exit_behavior), leave DaeNetns and
	// sysctl intact alongside the eBPF datapath.
	var err error
	if keepDatapath {
		err = c.CloseUserspaceOnly()
	} else {
		err = c.Close()
	}
	if err != nil {
		std.Errorf("%+v", common.Wrap(err, "failed to close control plane"))
	}
	if !keepDatapath {
		if err := control.GetDaeNetns().Close(); err != nil {
			std.Errorf("%+v", common.Wrap(err, "failed to close netns"))
		}
		if err := control.GetSysctlManager().Close(); err != nil {
			std.Errorf("%+v", common.Wrap(err, "failed to close sysctl manager"))
		}
	}
}

func startPprofServer(port uint16) {
	if pprofServer != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = pprofServer.Shutdown(ctx)
		cancel()
		pprofServer = nil
	}

	if port == 0 {
		runtime.SetBlockProfileRate(0)
		runtime.SetMutexProfileFraction(0)
		return
	}
	pprofServer = &http.Server{Addr: fmt.Sprintf(":%d", port)}
	go pprofServer.ListenAndServe()

	blockRate := 0
	if v := os.Getenv("DAE_PPROF_BLOCK_RATE"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			blockRate = n
		}
	}
	mutexFraction := 0
	if v := os.Getenv("DAE_PPROF_MUTEX_FRACTION"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			mutexFraction = n
		}
	}
	runtime.SetBlockProfileRate(blockRate)
	runtime.SetMutexProfileFraction(mutexFraction)
}

// waitForNetwork races all probe URLs concurrently per round so a single
// blocked or slow probe (e.g. gstatic on a censored ISP) never stalls startup
// for 5 seconds. The first 2xx-4xx response immediately cancels sibling probes.
func waitForNetwork(ctx context.Context, client *http.Client, links []string, probeTimeout, initialBackoff, maxBackoff time.Duration) error {
	if len(links) == 0 {
		return nil
	}
	backoff := initialBackoff
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		roundStart := time.Now()
		roundCtx, roundCancel := context.WithTimeout(ctx, probeTimeout)
		okCh := make(chan struct{}, 1)
		var won atomic.Bool
		var wg sync.WaitGroup
		for _, link := range links {
			wg.Add(1)
			go func(u string) {
				defer wg.Done()
				req, err := http.NewRequestWithContext(roundCtx, http.MethodGet, u, nil)
				if err != nil {
					return
				}
				resp, err := client.Do(req)
				if err != nil {
					// Suppress expected cancellation errors from sibling probes aborted
					// after another probe already won, while still logging timeouts
					// and transport errors at debug level.
					if ctx.Err() == nil && !(won.Load() && errors.Is(roundCtx.Err(), context.Canceled)) {
						log.Debugf("%+v", common.Wrap(err, "CheckNetwork"))
					}
					return
				}
				resp.Body.Close()
				if resp.StatusCode >= 200 && resp.StatusCode < 500 {
					if won.CompareAndSwap(false, true) {
						okCh <- struct{}{}
						roundCancel()
					}
					return
				}
				log.Infof("Bad status: %v (%v)", resp.Status, resp.StatusCode)
			}(link)
		}
		allDone := make(chan struct{})
		go func() {
			wg.Wait()
			close(allDone)
		}()

		select {
		case <-okCh:
			roundCancel()
			<-allDone
			return nil
		case <-allDone:
			roundCancel()
			select {
			case <-okCh:
				return nil
			default:
			}
		case <-ctx.Done():
			roundCancel()
			<-allDone
			return ctx.Err()
		}

		elapsed := time.Since(roundStart)
		if sleep := backoff - elapsed; sleep > 0 {
			timer := time.NewTimer(sleep)
			select {
			case <-ctx.Done():
				timer.Stop()
				return ctx.Err()
			case <-timer.C:
			}
		}
		backoff = min(backoff*2, maxBackoff)
	}
}

func newControlPlane(bpf any, conf *config.Config, externGeoDataDirs []string, skipPersistCleanup bool) (c *control.ControlPlane, err error) {
	// Deep copy to prevent modification.
	conf = conf.Clone()

	/// Init Direct Dialers.
	direct.InitDirectDialers(conf.Global.FallbackResolver, conf.Global.Mptcp, int(conf.Global.SoMarkFromDae))

	// Resolve subscriptions to nodes.
	if !conf.Global.DisableWaitingNetwork {
		const (
			probeTimeout   = 5 * time.Second
			initialBackoff = 500 * time.Millisecond
			maxBackoff     = 5 * time.Second
		)
		client := http.Client{
			Transport: &http.Transport{
				// One-shot probe: CloseIdleConnections below releases the
				// keep-alive connection on return; the timeout is the backstop
				// for the hand-back window. Without it the probe's fd and its
				// read/write loop goroutines accumulate once per reload.
				IdleConnTimeout: 90 * time.Second,
				DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
					return direct.Direct.DialContext(ctx, "tcp", addr)
				},
			},
		}
		defer client.CloseIdleConnections()
		log.Infoln("Waiting for network...")
		_ = waitForNetwork(context.Background(), &client, CheckNetworkLinks, probeTimeout, initialBackoff, maxBackoff)
		log.Infoln("Network online.")
	}
	if len(conf.Subscription) > 0 {
		log.Infoln("Fetching subscriptions...")
	}
	client := http.Client{
		Transport: &http.Transport{
			// One-shot subscription fetch, repeated once per reload: without
			// CloseIdleConnections the abandoned keep-alive connection would
			// keep its fd and read/write loop goroutines alive forever.
			IdleConnTimeout: 90 * time.Second,
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				return direct.Direct.DialContext(ctx, "tcp", addr)
			},
		},
		Timeout: 30 * time.Second,
	}
	defer client.CloseIdleConnections()
	subscriptionDir := os.Getenv("DAE_LOCATION_SUBSCRIPTION")
	if subscriptionDir == "" {
		subscriptionDir = filepath.Dir(cfgFile)
	}
	nodeStrs := make([]string, len(conf.Node))
	for i, n := range conf.Node {
		nodeStrs[i] = string(n)
	}
	subStrs := make([]string, len(conf.Subscription))
	for i, s := range conf.Subscription {
		subStrs[i] = string(s)
	}
	tagToNodeList := subscription.ResolveAllSubscriptions(&client, subscriptionDir, nodeStrs, subStrs)

	if len(tagToNodeList) == 0 {
		if len(conf.Subscription) > 0 {
			log.Warnln("No node found because all subscription resolving failed.")
		} else {
			log.Warnln("No node found.")
		}
	}

	if len(conf.Global.LanInterface) == 0 && len(conf.Global.WanInterface) == 0 {
		log.Warnln("No interface to bind.")
	}

	if err = preprocessWanInterfaceAuto(conf); err != nil {
		return nil, err
	}

	c, err = control.NewControlPlane(
		bpf,
		tagToNodeList,
		conf.Group,
		&conf.Routing,
		&conf.Global,
		&conf.Dns,
		externGeoDataDirs,
	)
	if err != nil {
		return nil, err
	}

	if !skipPersistCleanup {
		// Delete stale persist.d files only after NewControlPlane succeeds,
		// keying on declared conf.Subscription tags so a failed reload or
		// single transient fetch failure never deletes cached .sub files.
		declaredSubTags := make(map[string]struct{}, len(subStrs))
		for _, sub := range subStrs {
			tag, _ := common.GetTagFromLinkLikePlaintext(sub)
			declaredSubTags[tag] = struct{}{}
		}
		files, err := os.ReadDir(filepath.Join(subscriptionDir, "persist.d"))
		if err != nil && !os.IsNotExist(err) {
			log.Warnf("Failed to read subscription persist.d for cleanup: %v", err)
		}
		for _, file := range files {
			if !strings.HasSuffix(file.Name(), ".sub") {
				continue
			}
			tag := strings.TrimSuffix(file.Name(), ".sub")
			if _, ok := declaredSubTags[tag]; !ok {
				if err := os.Remove(filepath.Join(subscriptionDir, "persist.d", file.Name())); err != nil && !os.IsNotExist(err) {
					log.Warnf("Failed to remove stale subscription cache %s: %v", file.Name(), err)
				}
			}
		}
	}

	return c, nil
}

func preprocessWanInterfaceAuto(params *config.Config) error {
	// preprocess "auto".
	ifs := make([]string, 0, len(params.Global.WanInterface)+2)
	for _, ifname := range params.Global.WanInterface {
		if ifname == "auto" {
			defaultIfs, err := common.GetDefaultIfnames()
			if err != nil {
				return common.Errf("failed to convert 'auto': %w", err)
			}
			ifs = append(ifs, defaultIfs...)
		} else {
			ifs = append(ifs, ifname)
		}
	}
	params.Global.WanInterface = common.Deduplicate(ifs)
	return nil
}

func readConfig(cfgFile string) (conf *config.Config, includes []string, err error) {
	merger := config.NewMerger(cfgFile)
	sections, includes, err := merger.Merge()
	if err != nil {
		return nil, nil, err
	}
	if conf, err = config.New(sections); err != nil {
		return nil, nil, err
	}
	return conf, includes, nil
}

func emptyConfig() (conf *config.Config, err error) {
	sections, err := config_parser.Parse(`global{} routing{}`)
	if err != nil {
		return nil, err
	}
	if conf, err = config.New(sections); err != nil {
		return nil, err
	}
	return conf, nil
}

func init() {
	userspaceBudget, quicRingBudget := common.ComputeBufferBudgets()
	pool.SetPoolBudget(userspaceBudget)
	quic.SetPacketBufferByteBudget(quicRingBudget)

	utls.SetBufferPool(pool.GetBuffer, pool.PutBuffer)
	utls.NewBytesBufferFunc = func() utls.BytesBuffer { return pool.NewPooledBuffer() }
	quicpool.GetBuffer = pool.GetBuffer
	quicpool.PutBuffer = pool.PutBuffer

	// Inject dae's standard logger directly into outbound so protocol logs
	// flow through the same level/formatting/output without an adapter.
	outbound_logger.Set(log.StandardLogger())

	// Inject logger adapter so quic-go logs (e.g. frame sorter peak stats)
	// flow through dae's logging and track log_level dynamically.
	quic.SetLogger(common.NewQuicLogger())

	rootCmd.AddCommand(runCmd)
}
