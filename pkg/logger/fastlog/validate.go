/*
 * SPDX-License-Identifier: AGPL-3.0-only
 */

package fastlog

import "github.com/daeuniverse/dae/pkg/logger"

// ByteValidator is re-exported from pkg/logger so existing fastlog callers
// share the same UTF-8 output validator type.
type ByteValidator = logger.ByteValidator
