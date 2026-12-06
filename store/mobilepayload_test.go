package store

import (
	"testing"

	"google.golang.org/protobuf/proto"

	"go.mau.fi/whatsmeow/proto/waWa6"
)

func decodeMobilePayload(t *testing.T, data []byte) *waWa6.ClientPayload {
	t.Helper()
	var payload waWa6.ClientPayload
	if err := proto.Unmarshal(data, &payload); err != nil {
		t.Fatalf("unmarshal mobile payload: %v", err)
	}
	return &payload
}

func TestBuildMobileLoginPayloadBusinessAndroid(t *testing.T) {
	info := MobileDeviceInfo{
		OS:           "android",
		Business:     true,
		AppVersion:   "2.25.18.11",
		OSVersion:    "14",
		Manufacturer: "Samsung",
		Device:       "SM-S918B",
		PhoneID:      "phone-1",
	}
	data, err := BuildMobileLoginPayload(6285764906166, 0, info, "drx")
	if err != nil {
		t.Fatal(err)
	}
	payload := decodeMobilePayload(t, data)
	if payload.GetUserAgent().GetPlatform() != waWa6.ClientPayload_UserAgent_SMB_ANDROID {
		t.Fatalf("platform = %v, want SMB_ANDROID", payload.GetUserAgent().GetPlatform())
	}
	if payload.GetUsername() != 6285764906166 || payload.GetDevice() != 0 {
		t.Fatalf("username/device = %d/%d", payload.GetUsername(), payload.GetDevice())
	}
	if payload.GetWebInfo() != nil || payload.GetDevicePairingData() != nil {
		t.Fatal("mobile payload must not carry WebInfo or DeviceProps")
	}
	if payload.GetUserAgent().GetDeviceType() != waWa6.ClientPayload_UserAgent_PHONE {
		t.Fatalf("device type = %v, want PHONE", payload.GetUserAgent().GetDeviceType())
	}
	if got := payload.GetUserAgent().GetAppVersion().GetQuaternary(); got != 11 {
		t.Fatalf("app version quaternary = %d, want 11", got)
	}
	if payload.GetProduct() != waWa6.ClientPayload_WHATSAPP {
		t.Fatalf("product = %v, want WHATSAPP", payload.GetProduct())
	}
}

func TestBuildMobileLoginPayloadBusinessIOS(t *testing.T) {
	info := MobileDeviceInfo{
		OS:                  "ios",
		Business:            true,
		AppVersion:          "2.25.18.7",
		DistributionChannel: "testflight",
	}
	data, err := BuildMobileLoginPayload(12345, 0, info, "")
	if err != nil {
		t.Fatal(err)
	}
	payload := decodeMobilePayload(t, data)
	if payload.GetUserAgent().GetPlatform() != waWa6.ClientPayload_UserAgent_SMB_IOS {
		t.Fatalf("platform = %v, want SMB_IOS", payload.GetUserAgent().GetPlatform())
	}
	if payload.GetUserAgent().GetDistributionChannel() != waWa6.ClientPayload_UserAgent_TESTFLIGHT {
		t.Fatalf("distribution channel = %v, want TESTFLIGHT", payload.GetUserAgent().GetDistributionChannel())
	}
}

func TestBuildMobileLoginPayloadRejectsInvalidInput(t *testing.T) {
	valid := MobileDeviceInfo{OS: "android", AppVersion: "2.25.18"}
	if _, err := BuildMobileLoginPayload(0, 0, valid, ""); err == nil {
		t.Fatal("expected error for zero username")
	}
	bad := valid
	bad.AppVersion = "2.25"
	if _, err := BuildMobileLoginPayload(123, 0, bad, ""); err == nil {
		t.Fatal("expected error for short app version")
	}
}
