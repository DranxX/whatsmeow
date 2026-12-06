// Copyright (c) 2026 Tulir Asokan
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package socket

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	waLog "go.mau.fi/whatsmeow/util/log"
)

// DefaultMobileAddress is the TCP endpoint used by WhatsApp's mobile clients.
const DefaultMobileAddress = "g.whatsapp.net:443"

const tcpDialTimeout = 30 * time.Second

// tcpCarrier keeps the reader alongside the connection: an HTTP CONNECT tunnel
// may leave buffered bytes after the response headers that belong to the first
// WhatsApp frame.
type tcpCarrier struct {
	conn   net.Conn
	reader *bufio.Reader
}

// NewTCPFrameSocket returns a FrameSocket that carries the same length-prefixed
// binary frames over raw TCP instead of a websocket. The Noise handshake and
// everything above this layer are unchanged.
func NewTCPFrameSocket(log waLog.Logger, address, proxy string) *FrameSocket {
	if address == "" {
		address = DefaultMobileAddress
	}
	fs := NewFrameSocket(log, nil)
	fs.TCPAddress = address
	fs.TCPProxy = proxy
	fs.URL = "tcp://" + address
	return fs
}

func (fs *FrameSocket) connectTCP(ctx context.Context) error {
	dialer := &net.Dialer{Timeout: tcpDialTimeout}
	address := fs.TCPAddress

	var conn net.Conn
	var err error
	if fs.TCPProxy == "" {
		fs.log.Debugf("Dialing tcp %s", address)
		conn, err = dialer.DialContext(ctx, "tcp", address)
	} else {
		proxyAddress := fs.TCPProxy
		if _, _, splitErr := net.SplitHostPort(proxyAddress); splitErr != nil {
			proxyAddress = net.JoinHostPort(proxyAddress, "80")
		}
		fs.log.Debugf("Dialing tcp %s through proxy %s", address, proxyAddress)
		conn, err = dialer.DialContext(ctx, "tcp", proxyAddress)
		if err == nil {
			request := fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Connection: Keep-Alive\r\n\r\n", address, address)
			if _, writeErr := io.WriteString(conn, request); writeErr != nil {
				_ = conn.Close()
				fs.cancel()
				return fmt.Errorf("%w: proxy CONNECT write: %w", ErrDialFailed, writeErr)
			}
			reader := bufio.NewReader(conn)
			statusLine, readErr := reader.ReadString('\n')
			if readErr != nil {
				_ = conn.Close()
				fs.cancel()
				return fmt.Errorf("%w: proxy CONNECT response: %w", ErrDialFailed, readErr)
			}
			if !isSuccessfulConnect(statusLine) {
				_ = conn.Close()
				fs.cancel()
				return fmt.Errorf("%w: proxy CONNECT rejected: %s", ErrDialFailed, strings.TrimSpace(statusLine))
			}
			for {
				line, lineErr := reader.ReadString('\n')
				if lineErr != nil {
					_ = conn.Close()
					fs.cancel()
					return fmt.Errorf("%w: proxy CONNECT headers: %w", ErrDialFailed, lineErr)
				}
				if line == "\r\n" || line == "\n" {
					break
				}
			}
			carrier := &tcpCarrier{conn: conn, reader: reader}
			fs.tcpConn.Store(carrier)
			go fs.tcpReadPump(carrier, ctx)
			return nil
		}
	}
	if err != nil {
		fs.cancel()
		return fmt.Errorf("%w: %w", ErrDialFailed, err)
	}

	carrier := &tcpCarrier{conn: conn, reader: bufio.NewReader(conn)}
	fs.tcpConn.Store(carrier)
	go fs.tcpReadPump(carrier, ctx)
	return nil
}

func isSuccessfulConnect(statusLine string) bool {
	parts := strings.Fields(statusLine)
	return len(parts) >= 2 && strings.HasPrefix(parts[0], "HTTP/1.") && strings.HasPrefix(parts[1], "2")
}

func (fs *FrameSocket) tcpReadPump(carrier *tcpCarrier, ctx context.Context) {
	fs.log.Debugf("Frame TCP read pump starting %p", fs)
	defer func() {
		fs.log.Debugf("Frame TCP read pump exiting %p", fs)
		go fs.Close(0)
	}()
	go func() {
		select {
		case <-ctx.Done():
			_ = carrier.conn.Close()
		case <-fs.cancelCtx.Done():
			_ = carrier.conn.Close()
		}
	}()
	for {
		// Fresh buffer per read: processData can hand the slice to the frame
		// channel, and reusing it would let the next read overwrite a live frame.
		buf := make([]byte, 32*1024)
		n, err := carrier.reader.Read(buf)
		if n > 0 {
			fs.processData(buf[:n])
		}
		if err != nil {
			if !fs.closed.Load() && !errors.Is(err, io.EOF) && !errors.Is(ctx.Err(), context.Canceled) {
				fs.log.Errorf("Error reading from TCP socket: %v", err)
			}
			return
		}
	}
}

func writeAll(conn net.Conn, data []byte) error {
	for len(data) > 0 {
		n, err := conn.Write(data)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		data = data[n:]
	}
	return nil
}
