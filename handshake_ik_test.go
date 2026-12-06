package whatsmeow

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"go.mau.fi/whatsmeow/proto/waWa6"
	"go.mau.fi/whatsmeow/socket"
	"go.mau.fi/whatsmeow/store"
	"go.mau.fi/whatsmeow/util/keys"
	waLog "go.mau.fi/whatsmeow/util/log"
)

func readIKBootstrapFrame(conn net.Conn) ([]byte, error) {
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	prefix := make([]byte, len(socket.WAConnHeader)+socket.FrameLengthSize)
	if _, err := io.ReadFull(conn, prefix); err != nil {
		return nil, err
	}
	off := len(socket.WAConnHeader)
	length := int(prefix[off])<<16 | int(prefix[off+1])<<8 | int(prefix[off+2])
	payload := make([]byte, length)
	if _, err := io.ReadFull(conn, payload); err != nil {
		return nil, err
	}
	return payload, nil
}

func writeIKBootstrapFrame(conn net.Conn, payload []byte) error {
	frame := make([]byte, socket.FrameLengthSize+len(payload))
	frame[0] = byte(len(payload) >> 16)
	frame[1] = byte(len(payload) >> 8)
	frame[2] = byte(len(payload))
	copy(frame[socket.FrameLengthSize:], payload)
	_, err := conn.Write(frame)
	return err
}

func TestIKHandshakeDetectsFallback(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	serverErrs := make(chan error, 1)
	go func() {
		conn, acceptErr := listener.Accept()
		if acceptErr != nil {
			serverErrs <- acceptErr
			return
		}
		defer conn.Close()
		frame, readErr := readIKBootstrapFrame(conn)
		if readErr != nil {
			serverErrs <- readErr
			return
		}
		var msg waWa6.HandshakeMessage
		if unmarshalErr := proto.Unmarshal(frame, &msg); unmarshalErr != nil {
			serverErrs <- unmarshalErr
			return
		}
		hello := msg.GetClientHello()
		if hello == nil || len(hello.GetEphemeral()) != 32 || len(hello.GetStatic()) == 0 || len(hello.GetPayload()) == 0 {
			serverErrs <- errors.New("incomplete IK client hello")
			return
		}
		fallback, marshalErr := proto.Marshal(&waWa6.HandshakeMessage{
			ServerHello: &waWa6.HandshakeMessage_ServerHello{Static: []byte("fallback")},
		})
		if marshalErr != nil {
			serverErrs <- marshalErr
			return
		}
		serverErrs <- writeIKBootstrapFrame(conn, fallback)
	}()

	cli := &Client{
		Log:   waLog.Noop,
		Store: &store.Device{NoiseKey: keys.NewKeyPair()},
		GetClientPayload: func() *waWa6.ClientPayload {
			return &waWa6.ClientPayload{}
		},
	}
	fs := socket.NewTCPFrameSocket(waLog.Noop, listener.Addr().String(), "")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err = fs.Connect(ctx); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	defer fs.Close(0)

	serverStatic := keys.NewKeyPair()
	_, err = cli.doIKHandshake(fs, *keys.NewKeyPair(), *serverStatic.Pub)
	if !errors.Is(err, ErrIKFallback) {
		t.Fatalf("doIKHandshake error = %v, want ErrIKFallback", err)
	}
	if err = <-serverErrs; err != nil {
		t.Fatalf("server: %v", err)
	}
}
