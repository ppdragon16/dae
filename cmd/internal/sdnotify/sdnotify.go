/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package sdnotify

import "errors"

// ErrNoSocket is returned when NOTIFY_SOCKET is not set.
var ErrNoSocket = errors.New("no NOTIFY_SOCKET")

// Ready notifies systemd that service startup is finished.
func Ready() error {
	return SdNotify("READY=1")
}
