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

// Internal DNS-only reload markers used strictly by PUT /api/static/{name}
// (persist=true). Not exposed as a CLI subcommand or /api/config/update/dns.
const (
	UpdateDnsSend = '8' + iota
	UpdateDnsProcessing
	UpdateDnsDone
	UpdateDnsError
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

const (
	UpdateGeoSend = 'T' + iota
	UpdateGeoProcessing
	UpdateGeoDone
	UpdateGeoError
)

const (
	UpdateAllSend = 'X' + iota
	UpdateAllProcessing
	UpdateAllDone
	UpdateAllError
)

// IsTerminalProgressCode reports whether code is a completed or failed
// progress marker for any update operation.
func IsTerminalProgressCode(code byte) bool {
	switch code {
	case ReloadDone, ReloadError,
		UpdateSubDone, UpdateSubError,
		UpdateDnsDone, UpdateDnsError,
		UpdateGeoDone, UpdateGeoError,
		UpdateAllDone, UpdateAllError,
		UpdateSmartDone, UpdateSmartError,
		DieDone, DieError:
		return true
	}
	return false
}
