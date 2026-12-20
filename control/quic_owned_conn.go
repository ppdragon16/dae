/*
 *  SPDX-License-Identifier: AGPL-3.0-only
 *  Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"

	"github.com/daeuniverse/quic-go"
)

// ownedEarlyConn pairs a quic.DialEarly result with the caller-owned
// net.PacketConn that quic-go does not close. DialEarly returns an
// EarlyConnection that owns only the QUIC-level state; the socket passed in
// remains the caller's responsibility. Closing the QUIC connection without
// closing the socket leaks one fd per redial, so both CloseWithError and
// idle/peer context cancellation close the underlying packetConn.
type ownedEarlyConn struct {
	quic.EarlyConnection
	packetConn    io.Closer
	stopAfterFunc func() bool
	packetOnce    sync.Once
	packetErr     error
	closeOnce     sync.Once
	closeErr      error
}

// ownEarlyConnection wraps qc so that closing it (explicitly via CloseWithError
// or implicitly via idle timeout / peer close) also closes packetConn.
// A nil qc or packetConn is returned unwrapped: there is nothing extra to own.
func ownEarlyConnection(qc quic.EarlyConnection, packetConn io.Closer) quic.EarlyConnection {
	if qc == nil || packetConn == nil {
		return qc
	}
	c := &ownedEarlyConn{EarlyConnection: qc, packetConn: packetConn}
	if ctx := qc.Context(); ctx != nil {
		c.stopAfterFunc = context.AfterFunc(ctx, func() {
			_ = c.closePacketConn()
		})
	}
	return c
}

func (c *ownedEarlyConn) closePacketConn() error {
	c.packetOnce.Do(func() {
		c.packetErr = c.packetConn.Close()
	})
	return c.packetErr
}

func (c *ownedEarlyConn) CloseWithError(code quic.ApplicationErrorCode, reason string) error {
	c.closeOnce.Do(func() {
		if c.stopAfterFunc != nil {
			c.stopAfterFunc()
		}
		c.closeErr = c.EarlyConnection.CloseWithError(code, reason)
		if err := c.closePacketConn(); err != nil && c.closeErr == nil && !isBenignConnCloseError(err) {
			c.closeErr = err
		}
	})
	return c.closeErr
}

// isBenignConnCloseError reports errors that are expected when closing an
// already-closed socket and should not override a real QUIC close error.
func isBenignConnCloseError(err error) bool {
	return err == nil || errors.Is(err, net.ErrClosed) || errors.Is(err, io.EOF)
}
