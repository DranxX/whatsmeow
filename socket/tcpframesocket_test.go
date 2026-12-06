package socket

import (
	"context"
	"io"
	"net"
	"testing"
	"time"

	waLog "go.mau.fi/whatsmeow/util/log"
)

type testFrame struct {
	header  []byte
	payload []byte
}

func readTestFrame(conn net.Conn, headerLen int) (testFrame, error) {
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	prefix := make([]byte, headerLen+FrameLengthSize)
	if _, err := io.ReadFull(conn, prefix); err != nil {
		return testFrame{}, err
	}
	off := headerLen
	length := int(prefix[off])<<16 | int(prefix[off+1])<<8 | int(prefix[off+2])
	payload := make([]byte, length)
	if _, err := io.ReadFull(conn, payload); err != nil {
		return testFrame{}, err
	}
	return testFrame{header: prefix[:off], payload: payload}, nil
}

func writeTestFrame(conn net.Conn, payload []byte) error {
	frame := make([]byte, FrameLengthSize+len(payload))
	frame[0] = byte(len(payload) >> 16)
	frame[1] = byte(len(payload) >> 8)
	frame[2] = byte(len(payload))
	copy(frame[FrameLengthSize:], payload)
	_, err := conn.Write(frame)
	return err
}

func TestTCPFrameSocketFraming(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	got := make(chan testFrame, 2)
	errs := make(chan error, 1)
	go func() {
		conn, acceptErr := listener.Accept()
		if acceptErr != nil {
			errs <- acceptErr
			return
		}
		defer conn.Close()
		for i := 0; i < 2; i++ {
			headerLen := len(WAConnHeader)
			if i > 0 {
				headerLen = 0
			}
			frame, readErr := readTestFrame(conn, headerLen)
			if readErr != nil {
				errs <- readErr
				return
			}
			got <- frame
			if writeErr := writeTestFrame(conn, []byte("pong")); writeErr != nil {
				errs <- writeErr
				return
			}
		}
	}()

	fs := NewTCPFrameSocket(waLog.Noop, listener.Addr().String(), "")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err = fs.Connect(ctx); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	defer fs.Close(0)

	if err = fs.SendFrame([]byte("first")); err != nil {
		t.Fatalf("SendFrame first: %v", err)
	}
	select {
	case frame := <-got:
		if string(frame.header) != string(WAConnHeader) {
			t.Fatalf("first frame header = %x, want %x", frame.header, WAConnHeader)
		}
		if string(frame.payload) != "first" {
			t.Fatalf("first frame payload = %q, want first", frame.payload)
		}
	case err = <-errs:
		t.Fatalf("server: %v", err)
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for first frame")
	}

	select {
	case frame := <-fs.Frames:
		if string(frame) != "pong" {
			t.Fatalf("inbound frame = %q, want pong", frame)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for inbound frame")
	}

	if err = fs.SendFrame([]byte("second")); err != nil {
		t.Fatalf("SendFrame second: %v", err)
	}
	select {
	case frame := <-got:
		if len(frame.header) != 0 {
			t.Fatalf("second frame must not repeat the header, got %x", frame.header)
		}
		if string(frame.payload) != "second" {
			t.Fatalf("second frame payload = %q, want second", frame.payload)
		}
	case err = <-errs:
		t.Fatalf("server: %v", err)
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for second frame")
	}
}
