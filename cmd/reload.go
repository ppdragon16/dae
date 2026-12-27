/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package cmd

import (
	stderrors "errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/daeuniverse/dae/cmd/internal"
	"github.com/daeuniverse/dae/common/consts"
	"github.com/spf13/cobra"
)

var errSignalProgressFormat = stderrors.New("unexpected signal progress format")

func readSignalProgressFile() (code byte, content string, err error) {
	b, err := os.ReadFile(SignalProgressFilePath)
	if err != nil {
		return 0, "", err
	}
	var firstLine string
	firstLine, content, _ = strings.Cut(string(b), "\n")
	if len(firstLine) != 1 {
		return 0, "", fmt.Errorf("%w: %q", errSignalProgressFormat, string(b))
	}
	code = firstLine[0]
	return code, content, nil
}

// writeSignalProgressFile atomically updates SignalProgressFilePath via a
// sibling temp file and rename so concurrent pollers never observe a 0-byte
// truncated file during os.WriteFile. Falls back to os.WriteFile if temp file
// creation fails (e.g. restrictive directory permissions).
func writeSignalProgressFile(data []byte) error {
	path := SignalProgressFilePath
	tmp, err := os.CreateTemp(filepath.Dir(path), ".dae.progress-*.tmp")
	if err != nil {
		return os.WriteFile(path, data, 0644)
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0644); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

// resetSignalProgressFile clears any stale in-progress marker left in the
// signal progress file. The reload/update commands write a *Send code before
// signalling the daemon; if the running daemon does not process the signal
// (e.g. an older build that ignores SIGHUP), that *Send code is never
// overwritten and would make every subsequent command report "another
// operation is in progress". Reset to ReloadDone (the idle state the daemon
// itself writes on startup) so the marker does not block future operations.
func resetSignalProgressFile() {
	_ = writeSignalProgressFile([]byte{consts.ReloadDone})
}

// createReloadAbortMarker creates the marker the daemon consumes to abort
// established connections on the next reload. The error is returned instead of
// swallowed: the user asked for the connections to be aborted, and silently
// signalling without the marker drops that request.
func createReloadAbortMarker(path string) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0600)
	if err != nil {
		return fmt.Errorf("create reload abort marker: %w", err)
	}
	if err := f.Close(); err != nil {
		removeErr := os.Remove(path)
		if os.IsNotExist(removeErr) {
			removeErr = nil
		}
		return stderrors.Join(
			fmt.Errorf("close reload abort marker: %w", err),
			removeErr,
		)
	}
	return nil
}

// cleanupReloadAbortMarker removes a marker this command created when the
// signal that should have consumed it was not delivered, so it cannot abort the
// connections of an unrelated reload later. A marker this command did not
// create (created == false) is left alone, and cause is returned unchanged or
// joined with the removal failure.
func cleanupReloadAbortMarker(path string, created bool, cause error) error {
	if !created {
		return cause
	}
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return stderrors.Join(cause, fmt.Errorf("remove reload abort marker: %w", err))
	}
	return cause
}

var (
	abort     bool
	reloadCmd = &cobra.Command{
		Use:   "reload [pid]",
		Short: "Reload config file; existing connections may be interrupted.",
		Run: func(cmd *cobra.Command, args []string) {
			internal.AutoSu()
			pid := resolveDaemonPID(cmd, args)
			if signalProgressInProgress() {
				fmt.Printf("%v shows another reload operation is in progress.\n", SignalProgressFilePath)
				return
			}
			// Create the abort marker only once this command is really going to
			// signal dae: a marker created for a signal that never arrives is
			// consumed by the next unrelated reload and aborts its connections.
			abortMarkerCreated := false
			if abort {
				if err := createReloadAbortMarker(AbortFile); err != nil {
					fmt.Println("Failed to create abort marker:", err)
					os.Exit(1)
				}
				abortMarkerCreated = true
			}
			// Set the progress as ReloadSend.
			_ = writeSignalProgressFile([]byte{consts.ReloadSend})
			// Send signal.
			if err := syscall.Kill(pid, syscall.SIGUSR1); err != nil {
				_ = os.Remove(SignalProgressFilePath)
				err = cleanupReloadAbortMarker(AbortFile, abortMarkerCreated, err)
				fmt.Println(err)
				os.Exit(1)
			}
			waitForSignalResult(consts.ReloadSend, consts.ReloadDone, consts.ReloadError)
		},
	}
)

func init() {
	rootCmd.AddCommand(reloadCmd)
	reloadCmd.PersistentFlags().BoolVarP(&abort, "abort", "a", false, "Abort established connections.")
}
