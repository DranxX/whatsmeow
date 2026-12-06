package whatsmeow

// Regression test for the companion half of the link-code handshake.
//
// generateCompanionEphemeralKey used to XOR the AES-CTR keystream into
// keyPair.Pub in place, so the cached key pair ended up holding its own
// ciphertext as the "public key". Only Priv is read later, so the link still
// produced a shared secret — but any consumer of Pub silently got garbage.
// This test pins the contract the phone depends on: decrypting the 80-byte
// blob with the 8-character code must yield the public key that belongs to the
// cached private key.

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"testing"

	"golang.org/x/crypto/curve25519"
	"golang.org/x/crypto/pbkdf2"

	"go.mau.fi/whatsmeow/util/keys"
)

func TestCompanionEphemeralKeyRoundTrip(t *testing.T) {
	keyPair, wrapped, code := generateCompanionEphemeralKey()

	if len(wrapped) != 80 {
		t.Fatalf("wrapped ephemeral key is %d bytes, want 80 (salt|iv|ciphertext)", len(wrapped))
	}
	if len(code) != 8 {
		t.Fatalf("linking code is %d chars, want 8", len(code))
	}

	// Exactly what the phone does after the user types the code.
	salt := wrapped[0:32]
	iv := wrapped[32:48]
	ciphertext := wrapped[48:80]
	linkCodeKey := pbkdf2.Key([]byte(code), salt, 2<<16, 32, sha256.New)
	block, err := aes.NewCipher(linkCodeKey)
	if err != nil {
		t.Fatalf("aes: %v", err)
	}
	decrypted := make([]byte, 32)
	cipher.NewCTR(block, iv).XORKeyStream(decrypted, ciphertext)

	if !bytes.Equal(decrypted, keyPair.Pub[:]) {
		t.Fatal("decrypted public key does not match the cached key pair — the phone would derive a different shared secret and the link would die silently")
	}

	// And the DH agreement must actually hold for that key pair.
	other := keys.NewKeyPair()
	ours, err := curve25519.X25519(keyPair.Priv[:], other.Pub[:])
	if err != nil {
		t.Fatalf("X25519 (ours): %v", err)
	}
	theirs, err := curve25519.X25519(other.Priv[:], keyPair.Pub[:])
	if err != nil {
		t.Fatalf("X25519 (theirs): %v", err)
	}
	if !bytes.Equal(ours, theirs) {
		t.Fatal("shared secret mismatch between the two sides")
	}
	if len(ours) != 32 || bytes.Count(ours, []byte{0}) == len(ours) {
		t.Fatal("shared secret is degenerate")
	}
}
