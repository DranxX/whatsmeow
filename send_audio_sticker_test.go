package whatsmeow

import (
	"testing"

	waE2E "go.mau.fi/whatsmeow/proto/waE2E"
)

func TestAudioStickerOutgoingMediaType(t *testing.T) {
	msg := &waE2E.Message{AudioStickerMessage: &waE2E.FutureProofMessage{
		Message: &waE2E.Message{StickerMessage: &waE2E.StickerMessage{}},
	}}
	if got := getTypeFromMessage(msg); got != "media" {
		t.Fatalf("getTypeFromMessage() = %q, want media", got)
	}
	if got := getMediaTypeFromMessage(msg); got != "sticker" {
		t.Fatalf("getMediaTypeFromMessage() = %q, want sticker", got)
	}
}
