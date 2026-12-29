//go:build !linux

/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package sdnotify

// SdNotify is a no-op outside Linux.
func SdNotify(string) error {
	return nil
}

// Reloading is a no-op outside Linux.
func Reloading() error {
	return nil
}
