package socket

import (
	"bytes"
	"testing"

	"go.mau.fi/whatsmeow/util/keys"
)

const testIKPattern = "Noise_IK_25519_AESGCM_SHA256\x00\x00\x00\x00"

// Mirrors zapo's IK responder in packages/fake-server WaFakeConnectionPipeline
// (handleIkClientHello) so both sides are validated against the same token order.
func TestNoiseIKHandshakeInterop(t *testing.T) {
	header := []byte{'W', 'A', 6, 3}
	serverStatic := keys.NewKeyPair()
	clientStatic := keys.NewKeyPair()
	clientEphemeral := keys.NewKeyPair()
	serverEphemeral := keys.NewKeyPair()
	payload := []byte("mobile client payload")

	initiator := NewNoiseHandshake()
	initiator.Start(testIKPattern, header)
	initiator.Authenticate(serverStatic.Pub[:])
	initiator.Authenticate(clientEphemeral.Pub[:])
	if err := initiator.MixSharedSecretIntoKey(*clientEphemeral.Priv, *serverStatic.Pub); err != nil {
		t.Fatal(err)
	}
	encStatic := initiator.Encrypt(clientStatic.Pub[:])
	if err := initiator.MixSharedSecretIntoKey(*clientStatic.Priv, *serverStatic.Pub); err != nil {
		t.Fatal(err)
	}
	encPayload := initiator.Encrypt(payload)

	responder := NewNoiseHandshake()
	responder.Start(testIKPattern, header)
	responder.Authenticate(serverStatic.Pub[:])
	responder.Authenticate(clientEphemeral.Pub[:])
	if err := responder.MixSharedSecretIntoKey(*serverStatic.Priv, *clientEphemeral.Pub); err != nil {
		t.Fatal(err)
	}
	gotStatic, err := responder.Decrypt(encStatic)
	if err != nil {
		t.Fatalf("responder decrypt static: %v", err)
	}
	if !bytes.Equal(gotStatic, clientStatic.Pub[:]) {
		t.Fatalf("responder got static %x, want %x", gotStatic, clientStatic.Pub[:])
	}
	if err = responder.MixSharedSecretIntoKey(*serverStatic.Priv, *(*[32]byte)(gotStatic)); err != nil {
		t.Fatal(err)
	}
	gotPayload, err := responder.Decrypt(encPayload)
	if err != nil {
		t.Fatalf("responder decrypt payload: %v", err)
	}
	if !bytes.Equal(gotPayload, payload) {
		t.Fatalf("responder got payload %q, want %q", gotPayload, payload)
	}

	responder.Authenticate(serverEphemeral.Pub[:])
	if err = responder.MixSharedSecretIntoKey(*serverEphemeral.Priv, *clientEphemeral.Pub); err != nil {
		t.Fatal(err)
	}
	if err = responder.MixSharedSecretIntoKey(*serverEphemeral.Priv, *(*[32]byte)(gotStatic)); err != nil {
		t.Fatal(err)
	}
	serverPayload := responder.Encrypt([]byte("server certificate"))

	initiator.Authenticate(serverEphemeral.Pub[:])
	if err = initiator.MixSharedSecretIntoKey(*clientEphemeral.Priv, *serverEphemeral.Pub); err != nil {
		t.Fatal(err)
	}
	if err = initiator.MixSharedSecretIntoKey(*clientStatic.Priv, *serverEphemeral.Pub); err != nil {
		t.Fatal(err)
	}
	gotServerPayload, err := initiator.Decrypt(serverPayload)
	if err != nil {
		t.Fatalf("initiator decrypt server payload: %v", err)
	}
	if string(gotServerPayload) != "server certificate" {
		t.Fatalf("initiator got server payload %q", gotServerPayload)
	}

	// Both sides must now share the transport cipher state.
	fromClient := initiator.Encrypt([]byte("ping"))
	decoded, err := responder.Decrypt(fromClient)
	if err != nil {
		t.Fatalf("responder decrypt client frame: %v", err)
	}
	if string(decoded) != "ping" {
		t.Fatalf("decoded frame = %q, want ping", decoded)
	}
	fromServer := responder.Encrypt([]byte("pong"))
	decoded, err = initiator.Decrypt(fromServer)
	if err != nil {
		t.Fatalf("initiator decrypt server frame: %v", err)
	}
	if string(decoded) != "pong" {
		t.Fatalf("decoded frame = %q, want pong", decoded)
	}
}
