/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package consts

import "fmt"

type SniffVerifyMode string

const (
	SniffVerifyMode_None   SniffVerifyMode = "none"
	SniffVerifyMode_Loose  SniffVerifyMode = "loose"
	SniffVerifyMode_Strict SniffVerifyMode = "strict"
)

type RerouteMode string

const (
	RerouteMode_None      RerouteMode = "none"
	RerouteMode_WhileNeed RerouteMode = "while_needed"
	RerouteMode_Force     RerouteMode = "force"
)

func VerifySniffVerifyMode(mode string) {
	switch mode {
	case "none", "loose", "strict":
	default:
		panic(fmt.Sprintf("unsupported sniff verify mode: %v", mode))
	}
}

func VerifyRerouteMode(mode string) {
	switch mode {
	case "none", "while_needed", "force":
	default:
		panic(fmt.Sprintf("unsupported reroute mode: %v", mode))
	}
}

// CrashBehavior is global.unexpected_exit_behavior: what the eBPF data path
// does once the control plane is gone (a panic, a SIGKILL). Values MUST SYNC
// WITH control/kern/tproxy.c (enum crash_behavior).
type CrashBehavior uint8

const (
	// CrashBehavior_Bypass keeps the legacy behavior: every packet keeps
	// flowing, so proxied traffic silently degrades to direct. Fail-open.
	CrashBehavior_Bypass CrashBehavior = iota
	// CrashBehavior_Block drops everything except DNS. Fail-closed.
	CrashBehavior_Block
	// CrashBehavior_RespectRouting keeps the flows the kernel already proved
	// direct (including a no_connectivity_behavior: direct fallback) and drops
	// the ones that would have needed the control plane. DNS always passes.
	CrashBehavior_RespectRouting
)

func (b CrashBehavior) String() string {
	switch b {
	case CrashBehavior_Bypass:
		return "bypass"
	case CrashBehavior_Block:
		return "block"
	case CrashBehavior_RespectRouting:
		return "respect_routing"
	default:
		return fmt.Sprintf("unknown(%d)", uint8(b))
	}
}

// ParseCrashBehavior maps the configuration string to its datapath value.
func ParseCrashBehavior(s string) (CrashBehavior, error) {
	switch s {
	case "bypass":
		return CrashBehavior_Bypass, nil
	case "block":
		return CrashBehavior_Block, nil
	case "respect_routing":
		return CrashBehavior_RespectRouting, nil
	default:
		return 0, fmt.Errorf("unsupported unexpected_exit_behavior: %q; expect bypass, block or respect_routing", s)
	}
}
