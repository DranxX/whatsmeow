// Copyright (c) 2026 Tulir Asokan
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package store

import (
	"fmt"
	"strconv"
	"strings"

	"google.golang.org/protobuf/proto"

	"go.mau.fi/whatsmeow/proto/waWa6"
)

// MobileDeviceInfo describes the phone whose primary session is being used.
// It mirrors the deviceInfo object in zapo's buildMobileLoginPayload.
type MobileDeviceInfo struct {
	OS                  string // "android" or "ios"
	Business            bool
	AppVersion          string // 3- or 4-part dotted version
	OSVersion           string
	Manufacturer        string
	Device              string
	OSBuildNumber       string
	PhoneID             string
	DeviceBoard         string
	DeviceModelType     string
	DistributionChannel string // ios: appstore | website | testflight | internal
	MCC                 string
	MNC                 string
	LocaleLanguage      string
	LocaleCountry       string
}

func parseMobileAppVersion(version string) (*waWa6.ClientPayload_UserAgent_AppVersion, error) {
	parts := strings.Split(version, ".")
	if len(parts) < 3 || len(parts) > 4 {
		return nil, fmt.Errorf("mobile app version must have 3 or 4 parts, got %q", version)
	}
	nums := make([]uint32, 4)
	for i, part := range parts {
		n, err := strconv.ParseUint(part, 10, 32)
		if err != nil {
			return nil, fmt.Errorf("invalid mobile app version %q: %w", version, err)
		}
		nums[i] = uint32(n)
	}
	out := &waWa6.ClientPayload_UserAgent_AppVersion{
		Primary:   proto.Uint32(nums[0]),
		Secondary: proto.Uint32(nums[1]),
		Tertiary:  proto.Uint32(nums[2]),
	}
	if len(parts) == 4 {
		out.Quaternary = proto.Uint32(nums[3])
	}
	return out, nil
}

func mobilePlatform(info MobileDeviceInfo) waWa6.ClientPayload_UserAgent_Platform {
	switch strings.ToLower(info.OS) {
	case "ios":
		if info.Business {
			return waWa6.ClientPayload_UserAgent_SMB_IOS
		}
		return waWa6.ClientPayload_UserAgent_IOS
	default:
		if info.Business {
			return waWa6.ClientPayload_UserAgent_SMB_ANDROID
		}
		return waWa6.ClientPayload_UserAgent_ANDROID
	}
}

func strPtrOr(value, fallback string) *string {
	if value == "" {
		return proto.String(fallback)
	}
	return proto.String(value)
}

// BuildMobileLoginPayload encodes the ClientPayload sent after the Noise
// handshake by a primary mobile session. Unlike the web payload it has no
// WebInfo and no DeviceProps: those belong to companion registration.
func BuildMobileLoginPayload(username uint64, device uint32, info MobileDeviceInfo, pushName string) ([]byte, error) {
	if username == 0 {
		return nil, fmt.Errorf("mobile login payload requires a numeric username")
	}
	appVersion, err := parseMobileAppVersion(info.AppVersion)
	if err != nil {
		return nil, err
	}

	ua := &waWa6.ClientPayload_UserAgent{
		Platform:                    mobilePlatform(info).Enum(),
		AppVersion:                  appVersion,
		ReleaseChannel:              waWa6.ClientPayload_UserAgent_RELEASE.Enum(),
		Mcc:                         strPtrOr(info.MCC, "000"),
		Mnc:                         strPtrOr(info.MNC, "000"),
		OsVersion:                   strPtrOr(info.OSVersion, "0.1"),
		Manufacturer:                proto.String(info.Manufacturer),
		Device:                      proto.String(info.Device),
		OsBuildNumber:               strPtrOr(info.OSBuildNumber, "0.1"),
		PhoneID:                     strPtrOr(info.PhoneID, "00000000-0000-0000-0000-000000000000"),
		LocaleLanguageIso6391:       strPtrOr(info.LocaleLanguage, "en"),
		LocaleCountryIso31661Alpha2: strPtrOr(info.LocaleCountry, "US"),
		DeviceType:                  waWa6.ClientPayload_UserAgent_PHONE.Enum(),
		DeviceModelType:             proto.String(info.DeviceModelType),
		DeviceBoard:                 proto.String(info.DeviceBoard),
	}
	if strings.HasPrefix(strings.ToLower(info.OS), "ios") {
		channel := waWa6.ClientPayload_UserAgent_APPSTORE
		switch strings.ToLower(info.DistributionChannel) {
		case "website":
			channel = waWa6.ClientPayload_UserAgent_WEBSITE
		case "testflight":
			channel = waWa6.ClientPayload_UserAgent_TESTFLIGHT
		case "internal":
			channel = waWa6.ClientPayload_UserAgent_INTERNAL
		}
		ua.DistributionChannel = channel.Enum()
	}

	payload := &waWa6.ClientPayload{
		Passive:       proto.Bool(false),
		Pull:          proto.Bool(true),
		Product:       waWa6.ClientPayload_WHATSAPP.Enum(),
		ConnectType:   waWa6.ClientPayload_CELLULAR_UNKNOWN.Enum(),
		ConnectReason: waWa6.ClientPayload_USER_ACTIVATED.Enum(),
		UserAgent:     ua,
		Username:      proto.Uint64(username),
		Device:        proto.Uint32(device),
		PushName:      proto.String(pushName),
	}
	return proto.Marshal(payload)
}
