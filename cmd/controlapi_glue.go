// SPDX-License-Identifier: AGPL-3.0-only

package cmd

// Control API glue: wires internal/controlapi to the daemon's lifecycle
// (signal + progress-file protocol) and config file, and manages the server
// lifetime across reloads. The legacy command/metrics/pprof servers stay
// untouched; this is a parallel service on its own port.

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/config"
	"github.com/daeuniverse/dae/control"
	"github.com/daeuniverse/dae/internal/controlapi"
	"github.com/daeuniverse/dae/internal/dnstop"
	"github.com/daeuniverse/dae/internal/metricshistory"
)

// controlAPIServer is the process-wide API server, guarded by controlAPIMu.
var (
	controlAPIMu     sync.Mutex
	controlAPIServer *controlapi.Server
)

func hasRunningControlAPIServer() bool {
	controlAPIMu.Lock()
	running := controlAPIServer != nil
	controlAPIMu.Unlock()
	return running
}

func setControlAPILogLevel(level string) {
	controlAPIMu.Lock()
	srv := controlAPIServer
	controlAPIMu.Unlock()
	if srv != nil {
		srv.SetLogLevel(level)
	}
}

// swapControlAPIPlane switches the live Control API server to a reloaded
// ControlPlane and updates its reported log level without restarting the HTTP
// listener. Reports whether a running API server was updated.
func swapControlAPIPlane(c *control.ControlPlane, logLevel string) bool {
	controlAPIMu.Lock()
	srv := controlAPIServer
	controlAPIMu.Unlock()
	if srv == nil {
		return false
	}
	srv.SetPlane(c)
	srv.SetLogLevel(logLevel)
	return true
}

// processStartedAt is set once at startup so /api/status can label cumulative
// numbers ("since ...").
var processStartedAt = time.Now()

// startControlAPIServer builds and starts the JSON control API from the
// api section. No-op when api.listen is empty; token is required whenever listen
// is set, and that is checked here too.
func startControlAPIServer(cfgFile, subscriptionDir string, c *control.ControlPlane, apiCfg config.Api, logLevel, logFile string) error {
	controlAPIMu.Lock()
	defer controlAPIMu.Unlock()
	if controlAPIServer != nil {
		controlAPIServer.Close()
		controlAPIServer = nil
	}
	// History is process-wide (it outlives reloads) but pointless without the
	// API to read it, so an absent api section disables both.
	// Stop any previous history sampler and DNS top recorder; they only matter
	// once the API section confirms the Control API is enabled.
	stopMetricsHistory()
	dnstop.Stop()
	if apiCfg.Listen == "" {
		return nil
	}
	if apiCfg.Token == "" {
		return fmt.Errorf("api.listen requires api.token")
	}
	if err := controlapi.ValidateUIDir(apiCfg.UIDir); err != nil {
		// 面板目录不可用不该把整个 API 一起拖下水: 只关掉 /ui, /api 照常服务,
		// 否则一个路径笔误就让人连配置都改不了。
		std.Warnf("Control API: /ui/ disabled: api.ui_dir: %v", err)
		apiCfg.UIDir = ""
	}
	if apiCfg.MetricsHistoryDir != "" && apiCfg.MetricsHistoryStep <= 0 {
		// 步长 <= 0 会让 recorder 静默不采样, 与其这样不如明确关掉并说清楚。
		std.Warnf("Control API: metrics history disabled: api.metrics_history_step must be positive (got %v)", apiCfg.MetricsHistoryStep)
		apiCfg.MetricsHistoryDir = ""
	}
	history := startMetricsHistory(apiCfg)
	// DNS top domains: process-wide too (it outlives reloads).
	var dnsTop *dnstop.Recorder
	if apiCfg.DnsTopDir != "" {
		rec, err := dnstop.Start(apiCfg.DnsTopDir)
		if err != nil {
			std.Warnf("Control API: DNS top collection disabled: %v", err)
		} else {
			dnsTop = rec
		}
	}
	if logFile == "" {
		logFile = "/var/log/dae/dae.log"
	}

	files := controlapi.NewFilesImpl(cfgFile, logFile, func(content []byte) error {
		// Validate with the exact pipeline the daemon's own reload uses: write
		// to a temp file and run readConfig over it (merger + decode + patches).
		return controlapi.ValidateConfigContent(cfgFile, content, func(path string) error {
			conf, _, err := readConfig(path)
			if err != nil {
				return err
			}
			// 与 `dae validate` 同一套 api 段检查: 面板不能保存一个"看起来配了
			// 其实起不来/不会采样"的配置。
			return validateApiConfig(conf)
		})
	})
	ops := &controlapi.OpsImpl{
		ProgressPath:        SignalProgressFilePath,
		SignalReload:        signalReload,
		SignalUpdateSubs:    signalUpdate(consts.UpdateSubSend),
		SignalUpdateDns:     signalUpdate(consts.UpdateDnsSend),
		SignalUpdateRouting: signalUpdate(consts.UpdateRoutingSend),
		SignalUpdateGlobal:  signalUpdate(consts.UpdateGlobalSend),
		SignalUpdateApi:     signalUpdateApi(cfgFile),
		SignalUpdateSmart:   signalUpdate(consts.UpdateSmartSend),
		RestartFunc:         restartDaemon,
	}
	// /api/metrics renders natively inside the API (common.MetricsHandler), so
	// the dashboard and Prometheus need no separate metrics listener.
	srv := controlapi.New(controlapi.Config{
		Listen:        apiCfg.Listen,
		Token:         apiCfg.Token,
		UIDir:         apiCfg.UIDir,
		History:       history,
		DnsTop:        dnsTop,
		StartedAt:     processStartedAt,
		ClientsFile:   apiCfg.ClientsFile,
		ClientsLeases: apiCfg.ClientsLeases,
		ClientsHosts:  apiCfg.ClientsHosts,
		LogLevel:      logLevel,
	}, c, ops, files)
	addr, err := srv.Start()
	if err != nil {
		stopMetricsHistory()
		dnstop.Stop()
		return err
	}
	controlAPIServer = srv
	std.Infof("Control API listening on %v", addr)
	return nil
}

// readApiConfig reads and validates the api section from the config file for a
// hot update. Nothing is stopped or changed until this succeeds.
func readApiConfig(cfgFile string) (config.Api, error) {
	conf, _, err := readConfig(cfgFile)
	if err != nil {
		return config.Api{}, fmt.Errorf("re-reading api config failed: %w", err)
	}
	if err := validateApiConfig(conf); err != nil {
		return config.Api{}, err
	}
	return conf.Api, nil
}

// updateControlAPIServer applies a validated api config. If starting the new
// server fails, it attempts to restore the previous API config so a bad listen
// address does not leave the API permanently down. The caller must have
// validated newApi first.
func updateControlAPIServer(cfgFile, subscriptionDir string, c *control.ControlPlane, oldApi, newApi config.Api, logLevel, logFile string) error {
	if err := startControlAPIServer(cfgFile, subscriptionDir, c, newApi, logLevel, logFile); err != nil {
		if restoreErr := startControlAPIServer(cfgFile, subscriptionDir, c, oldApi, logLevel, logFile); restoreErr != nil {
			return fmt.Errorf("starting updated Control API: %w; restoring previous Control API: %v", err, restoreErr)
		}
		return fmt.Errorf("starting updated Control API: %w", err)
	}
	return nil
}

// signalUpdateApi validates the new api section before writing the update
// marker. This lets an HTTP-triggered update report validation errors while
// the old API server is still running; the actual restart happens in the
// SIGHUP handler, so the triggering request can return without waiting.
func signalUpdateApi(cfgFile string) func(context.Context) error {
	return func(ctx context.Context) error {
		if _, err := readApiConfig(cfgFile); err != nil {
			return err
		}
		return signalUpdate(consts.UpdateApiSend)(ctx)
	}
}

// stopControlAPIServer shuts the API server down (called on exit).
func stopControlAPIServer() {
	controlAPIMu.Lock()
	srv := controlAPIServer
	controlAPIServer = nil
	controlAPIMu.Unlock()
	if srv != nil {
		srv.Close()
	}
	stopMetricsHistory()
	// The DNS top collector is process-wide and flushes on close.
	dnstop.Stop()
}

// signalReload mirrors `dae reload`: write ReloadSend and signal SIGUSR1,
// then the progress file carries the outcome.
func signalReload(ctx context.Context) error {
	abortCreated := false
	if os.Remove(AbortFile) == nil {
		abortCreated = true
	}
	if err := os.WriteFile(SignalProgressFilePath, []byte{consts.ReloadSend}, 0644); err != nil {
		return cleanupReloadAbortMarker(AbortFile, abortCreated, err)
	}
	pid, err := daemonPid()
	if err != nil {
		_ = os.Remove(SignalProgressFilePath)
		return cleanupReloadAbortMarker(AbortFile, abortCreated, err)
	}
	if err := syscall.Kill(pid, syscall.SIGUSR1); err != nil {
		_ = os.Remove(SignalProgressFilePath)
		return cleanupReloadAbortMarker(AbortFile, abortCreated, err)
	}
	return nil
}

// signalUpdate mirrors `dae update sub|dns|routing`: write the progress-file
// discriminator and signal SIGHUP. The daemon dispatches on that byte; SIGUSR1 is
// the reload signal and ignores it, so sending it here reloaded the config instead
// of refreshing what was asked for.
func signalUpdate(marker byte) func(context.Context) error {
	return func(ctx context.Context) error {
		if err := os.WriteFile(SignalProgressFilePath, []byte{marker}, 0644); err != nil {
			return err
		}
		pid, err := daemonPid()
		if err != nil {
			_ = os.Remove(SignalProgressFilePath)
			return err
		}
		if err := syscall.Kill(pid, syscall.SIGHUP); err != nil {
			_ = os.Remove(SignalProgressFilePath)
			return err
		}
		return nil
	}
}

func daemonPid() (int, error) {
	b, err := os.ReadFile(PidFilePath)
	if err != nil {
		// Control API runs inside the daemon process itself; when started with
		// --disable-pidfile the pidfile does not exist, so signal self directly.
		if os.IsNotExist(err) {
			return os.Getpid(), nil
		}
		return 0, fmt.Errorf("read %v: %w", PidFilePath, err)
	}
	var pid int
	if _, err := fmt.Sscanf(strings.TrimSpace(string(b)), "%d", &pid); err != nil {
		return 0, fmt.Errorf("parse %v: %w", PidFilePath, err)
	}
	return pid, nil
}

// restartDaemon asks the init system to restart the dae service, detached:
// the command outlives this process, which is about to be killed by the
// service manager. systemd and OpenWrt procd are both supported.
func restartDaemon(ctx context.Context) error {
	var name string
	var args []string
	if _, err := exec.LookPath("systemctl"); err == nil {
		name, args = "systemctl", []string{"restart", "dae"}
	} else if _, err := os.Stat("/etc/init.d/dae"); err == nil {
		// OpenWrt: procd manages dae through its init script.
		name, args = "/etc/init.d/dae", []string{"restart"}
	} else {
		return errors.New("no systemctl or /etc/init.d/dae found to restart the service")
	}
	// Detach from the request context: an HTTP client that disconnects early
	// must not kill the service-manager call mid-restart, or the daemon could
	// end up half-stopped with the start never issued.
	cmd := exec.CommandContext(context.WithoutCancel(ctx), name, args...)
	// Detach from this process group so the service manager's kill of the
	// cgroup does not take the restart command down with the daemon.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start %s restart: %w", name, err)
	}
	// Give the service manager a moment to accept the job before we die.
	time.Sleep(300 * time.Millisecond)
	return nil
}

// metricsHistory is the process-wide recorder. The API server is rebuilt on
// reload but the time series must keep running across reloads.
var (
	metricsHistory       *metricshistory.Recorder
	metricsHistoryCancel context.CancelFunc
	metricsHistoryMu     sync.Mutex
)

// startMetricsHistory (re)starts the recorder from the api section. A config
// with an empty dir keeps it off.
func startMetricsHistory(apiCfg config.Api) *metricshistory.Recorder {
	if apiCfg.MetricsHistoryDir == "" {
		return nil
	}
	rec := metricshistory.New(apiCfg.MetricsHistoryDir, apiCfg.MetricsHistoryStep,
		apiCfg.MetricsHistoryMaxSizeMB)
	// The history sample must carry the same traffic totals a scrape would
	// publish, otherwise the curve is flat between scrapes.
	rec.SetBeforeSample(control.RefreshTrafficGauges)
	ctx, cancel := context.WithCancel(context.Background())
	go rec.Run(ctx)
	metricsHistoryMu.Lock()
	metricsHistory = rec
	metricsHistoryCancel = cancel
	metricsHistoryMu.Unlock()
	return rec
}

// stopMetricsHistory closes the current recorder, if any.
func stopMetricsHistory() *metricshistory.Recorder {
	metricsHistoryMu.Lock()
	defer metricsHistoryMu.Unlock()
	if metricsHistoryCancel != nil {
		metricsHistoryCancel()
		metricsHistoryCancel = nil
	}
	if metricsHistory != nil {
		_ = metricsHistory.Close()
		metricsHistory = nil
	}
	return nil
}
