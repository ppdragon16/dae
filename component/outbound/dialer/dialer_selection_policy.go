/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package dialer

import (
	"fmt"
	"strconv"
	"time"

	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/config"
)

type DialerSelectionPolicy struct {
	Policy     consts.DialerSelectionPolicy
	FixedIndex int
	// For moving average
	EmaAlpha       float64
	TimeoutPenalty time.Duration
}

const (
	DefaultTimeoutPenalty = 10 * time.Minute
	DefaultEmaAlpha       = 0.18
)

func NewDialerSelectionPolicyFromGroupParam(param *config.Group) (policy *DialerSelectionPolicy, err error) {
	if param.Policy == nil {
		return nil, fmt.Errorf("missing required policy for group %q", param.Name)
	}
	fs, err := config.FunctionListOrStringToFunctionListE(param.Policy)
	if err != nil {
		return nil, err
	}
	if len(fs) != 1 || fs[0] == nil {
		return nil, fmt.Errorf("policy should be exact 1 function: got %v", len(fs))
	}
	f := fs[0]
	if f.Not {
		return nil, fmt.Errorf("policy param does not support not operator: !%v()", f.Name)
	}
	switch fName := consts.DialerSelectionPolicy(f.Name); fName {
	case consts.DialerSelectionPolicy_Random,
		consts.DialerSelectionPolicy_MinAverage10Latencies,
		consts.DialerSelectionPolicy_MinLastLatency:
		if len(f.Params) > 1 {
			return nil, fmt.Errorf(`invalid "%v" param count: expected at most 1, got %d`, fName, len(f.Params))
		}
		penalty := DefaultTimeoutPenalty
		if len(f.Params) == 1 {
			penalty, err = time.ParseDuration(f.Params[0].Val)
			if err != nil {
				return nil, fmt.Errorf(`invalid "%v" param format: %w`, fName, err)
			}
			if penalty <= 0 {
				return nil, fmt.Errorf(`invalid "%v" param format: penalty should be positive`, fName)
			}
		}
		return &DialerSelectionPolicy{
			Policy:         fName,
			EmaAlpha:       DefaultEmaAlpha,
			TimeoutPenalty: penalty,
		}, nil
	case consts.DialerSelectionPolicy_MinMovingAverageLatencies:
		if len(f.Params) != 0 && len(f.Params) != 2 {
			return nil, fmt.Errorf(`invalid "%v" param count: expected 0 or 2, got %d`, fName, len(f.Params))
		}
		alpha := DefaultEmaAlpha
		penalty := DefaultTimeoutPenalty
		if len(f.Params) == 2 {
			penalty, err = time.ParseDuration(f.Params[0].Val)
			if err != nil {
				return nil, fmt.Errorf(`invalid "%v" param format: %w`, fName, err)
			}
			if penalty <= 0 {
				return nil, fmt.Errorf(`invalid "%v" param format: penalty should be positive`, fName)
			}
			alpha, err = strconv.ParseFloat(f.Params[1].Val, 64)
			if err != nil {
				return nil, fmt.Errorf(`invalid "%v" param format: %w`, fName, err)
			}
			if alpha <= 0 || alpha >= 1 {
				return nil, fmt.Errorf(`invalid "%v" param format: alpha should be between 0 and 1`, fName)
			}
		}
		return &DialerSelectionPolicy{
			Policy:         fName,
			TimeoutPenalty: penalty,
			EmaAlpha:       alpha,
		}, nil
	case consts.DialerSelectionPolicy_Fixed:
		if len(f.Params) != 1 || f.Params[0].Key != "" {
			return nil, fmt.Errorf(`invalid "%v" param format`, fName)
		}
		strIndex := f.Params[0].Val
		index, err := strconv.Atoi(strIndex)
		if err != nil {
			return nil, fmt.Errorf(`invalid "%v" param format: %w`, fName, err)
		}
		if index < 0 {
			return nil, fmt.Errorf(`invalid "%v" param format: index must be non-negative`, fName)
		}
		return &DialerSelectionPolicy{
			Policy:     consts.DialerSelectionPolicy(fName),
			FixedIndex: index,
			EmaAlpha:   DefaultEmaAlpha,
		}, nil

	default:
		return nil, fmt.Errorf("unexpected policy: %v", fName)
	}
}
