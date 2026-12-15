/*
*  SPDX-License-Identifier: AGPL-3.0-only
*  Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package consts

const (
	ReloadSend = '0' + iota
	ReloadProcessing
	ReloadDone
	ReloadError
)

const (
	UpdateSubSend = '4' + iota
	UpdateSubProcessing
	UpdateSubDone
	UpdateSubError
)

const (
	UpdateDnsSend = '8' + iota
	UpdateDnsProcessing
	UpdateDnsDone
	UpdateDnsError
)

const (
	UpdateRoutingSend = '<' + iota
	UpdateRoutingProcessing
	UpdateRoutingDone
	UpdateRoutingError
)

const (
	UpdateGlobalSend = 'D' + iota
	UpdateGlobalProcessing
	UpdateGlobalDone
	UpdateGlobalError
)

const (
	UpdateApiSend = 'H' + iota
	UpdateApiProcessing
	UpdateApiDone
	UpdateApiError
)

const (
	UpdateSmartSend = 'L' + iota
	UpdateSmartProcessing
	UpdateSmartDone
	UpdateSmartError
)

const (
	DieSend = 'P' + iota
	DieProcessing
	DieDone
	DieError
)

// IsTerminalProgressCode reports whether code is a completed or failed
// progress marker for any update operation.
func IsTerminalProgressCode(code byte) bool {
	switch code {
	case ReloadDone, ReloadError,
		UpdateSubDone, UpdateSubError,
		UpdateDnsDone, UpdateDnsError,
		UpdateRoutingDone, UpdateRoutingError,
		UpdateGlobalDone, UpdateGlobalError,
		UpdateApiDone, UpdateApiError,
		UpdateSmartDone, UpdateSmartError,
		DieDone, DieError:
		return true
	}
	return false
}
