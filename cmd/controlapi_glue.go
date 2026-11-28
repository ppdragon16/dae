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
	"syscall"
	"time"

	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/control"
	"github.com/daeuniverse/dae/internal/controlapi"
)

// controlAPIServer is the process-wide API server.
var controlAPIServer *controlapi.Server

// startControlAPIServer builds and starts the JSON control API from the
// global config. No-op when api_listen is empty. token is required whenever
// listen is set; a token-less listen is refused by the config patch so the
// combination here is always valid.
func startControlAPIServer(cfgFile, subscriptionDir string, c *control.ControlPlane, apiListen, apiToken, logFile, apiUIDir string) error {
	if controlAPIServer != nil {
		controlAPIServer.Close()
		controlAPIServer = nil
	}
	if apiListen == "" {
		return nil
	}
	if apiToken == "" {
		return fmt.Errorf("api_listen requires api_token")
	}
	if err := controlapi.ValidateUIDir(apiUIDir); err != nil {
		return fmt.Errorf("api_ui_dir: %w", err)
	}
	if logFile == "" {
		logFile = "/var/log/dae/dae.log"
	}

	files := controlapi.NewFilesImpl(cfgFile, logFile, func(content []byte) error {
		// Validate with the exact pipeline the daemon's own reload uses: write
		// to a temp file and run readConfig over it (merger + decode + patches).
		return controlapi.ValidateConfigContent(cfgFile, content, func(path string) error {
			_, _, err := readConfig(path)
			return err
		})
	})
	ops := &controlapi.OpsImpl{
		ProgressPath:        SignalProgressFilePath,
		SignalReload:        signalReload,
		SignalUpdateSubs:    signalUpdateSubs,
		SignalUpdateDns:     signalUpdateDns,
		SignalUpdateRouting: signalUpdateRouting,
		RestartFunc:         restartDaemon,
	}
	// /api/metrics renders natively inside the API (common.MetricsHandler), so
	// the dashboard and Prometheus need no separate metrics listener.
	srv := controlapi.New(controlapi.Config{
		Listen: apiListen,
		Token:  apiToken,
		UIDir:  apiUIDir,
	}, c, ops, files)
	addr, err := srv.Start()
	if err != nil {
		return err
	}
	controlAPIServer = srv
	// Start the one-second traffic rate sampler with the API: /api/traffic's
	// up/down numbers are rates, and the sampler is what turns the per-chunk
	// counters into them.
	control.StartTrafficSampler()
	std.Infof("Control API listening on %v", addr)
	return nil
}

// stopControlAPIServer shuts the API server down (called on exit).
func stopControlAPIServer() {
	control.StopTrafficSampler()
	if controlAPIServer != nil {
		controlAPIServer.Close()
		controlAPIServer = nil
	}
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
		return err
	}
	if err := syscall.Kill(pid, syscall.SIGUSR1); err != nil {
		return cleanupReloadAbortMarker(AbortFile, abortCreated, err)
	}
	return nil
}

// signalUpdateSubs mirrors `dae update-sub`: write UpdateSubSend and signal
// SIGHUP. The daemon dispatches update-sub / update-dns / update-routing from
// the progress-file discriminator on SIGHUP; SIGUSR1 is the reload signal and
// ignores the discriminator, so sending it here reloaded the config instead of
// refreshing subscriptions.
func signalUpdateSubs(ctx context.Context) error {
	if err := os.WriteFile(SignalProgressFilePath, []byte{consts.UpdateSubSend}, 0644); err != nil {
		return err
	}
	pid, err := daemonPid()
	if err != nil {
		return err
	}
	return syscall.Kill(pid, syscall.SIGHUP)
}

// daemonPid reads the daemon's pid from the pid file.
func daemonPid() (int, error) {
	b, err := os.ReadFile(PidFilePath)
	if err != nil {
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
	cmd := exec.CommandContext(ctx, name, args...)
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

// signalUpdateDns mirrors `dae update dns`: write the update-dns discriminator
// and signal SIGHUP (see signalUpdateSubs for why not SIGUSR1).
func signalUpdateDns(ctx context.Context) error {
	if err := os.WriteFile(SignalProgressFilePath, []byte{consts.UpdateDnsSend}, 0644); err != nil {
		return err
	}
	pid, err := daemonPid()
	if err != nil {
		return err
	}
	return syscall.Kill(pid, syscall.SIGHUP)
}

// signalUpdateRouting mirrors `dae update routing`: write the update-routing
// discriminator and signal SIGHUP.
func signalUpdateRouting(ctx context.Context) error {
	if err := os.WriteFile(SignalProgressFilePath, []byte{consts.UpdateRoutingSend}, 0644); err != nil {
		return err
	}
	pid, err := daemonPid()
	if err != nil {
		return err
	}
	return syscall.Kill(pid, syscall.SIGHUP)
}
