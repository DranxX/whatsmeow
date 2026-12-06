package store

import (
	"testing"

	"go.mau.fi/whatsmeow/proto/waCompanionReg"
	"go.mau.fi/whatsmeow/proto/waWa6"
)

// The Business companion path only works with all three fields set together.
// Restoring the globals matters: these helpers mutate package state that every
// Client in the process shares.
func TestUseSMBAndroidClientPayloadShape(t *testing.T) {
	prevUA := BaseClientPayload.UserAgent.Platform
	prevWebInfo := BaseClientPayload.WebInfo
	prevPlatform := DeviceProps.PlatformType
	t.Cleanup(func() {
		BaseClientPayload.UserAgent.Platform = prevUA
		BaseClientPayload.WebInfo = prevWebInfo
		DeviceProps.PlatformType = prevPlatform
	})

	UseSMBAndroidClient()

	if BaseClientPayload.UserAgent.Platform == nil ||
		*BaseClientPayload.UserAgent.Platform != waWa6.ClientPayload_UserAgent_SMB_ANDROID {
		t.Fatalf("UserAgent.Platform = %v, want SMB_ANDROID", BaseClientPayload.UserAgent.Platform)
	}
	if BaseClientPayload.WebInfo == nil {
		t.Fatal("WebInfo must be present for Business registration")
	}
	if DeviceProps.PlatformType == nil ||
		*DeviceProps.PlatformType != waCompanionReg.DeviceProps_CHROME {
		t.Fatalf("DeviceProps.PlatformType = %v, want CHROME (web handshake)", DeviceProps.PlatformType)
	}
}

// Plain ANDROID deliberately omits WebInfo; the SMB variant must not inherit
// that state when callers switch modes in the same process.
func TestUseSMBAndroidRestoresWebInfoAfterAndroid(t *testing.T) {
	prevUA := BaseClientPayload.UserAgent.Platform
	prevWebInfo := BaseClientPayload.WebInfo
	prevPlatform := DeviceProps.PlatformType
	t.Cleanup(func() {
		BaseClientPayload.UserAgent.Platform = prevUA
		BaseClientPayload.WebInfo = prevWebInfo
		DeviceProps.PlatformType = prevPlatform
	})

	UseAndroidClient()
	if BaseClientPayload.WebInfo != nil {
		t.Fatal("UseAndroidClient should clear WebInfo")
	}
	UseSMBAndroidClient()
	if BaseClientPayload.WebInfo == nil {
		t.Fatal("UseSMBAndroidClient should restore WebInfo after UseAndroidClient")
	}
}
