// Copyright (c) 2026 Tulir Asokan
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package whatsmeow

import (
	"errors"
	"fmt"
	"time"

	"google.golang.org/protobuf/proto"

	waBinary "go.mau.fi/whatsmeow/binary"
	"go.mau.fi/whatsmeow/proto/waWa6"
	"go.mau.fi/whatsmeow/socket"
	"go.mau.fi/whatsmeow/util/keys"
)

// NoiseIKPattern is the 32-byte pattern name used to resume an existing
// mobile session. It is the IK counterpart of socket.NoiseStartPattern.
const NoiseIKPattern = "Noise_IK_25519_AESGCM_SHA256\x00\x00\x00\x00"

// ErrIKFallback means the server rejected the IK resume and returned a
// server-static key, which starts an XXfallback handshake in zapo. Callers
// should drop this connection and retry with the regular XX path.
var ErrIKFallback = errors.New("noise IK resume fell back to XX")

// doIKHandshake resumes a registered primary session. zapo takes this path
// whenever a cached server static key is available; web companions use XX.
func (cli *Client) doIKHandshake(fs *socket.FrameSocket, ephemeralKP keys.KeyPair, serverStaticKey [32]byte) (chan *waBinary.Node, error) {
	getPayload := cli.GetClientPayload
	if getPayload == nil {
		getPayload = cli.Store.GetClientPayload
	}
	if getPayload == nil {
		return nil, errors.New("got nil client payload")
	}
	payload := getPayload()
	if payload == nil {
		return nil, errors.New("got nil client payload")
	}
	payloadBytes, err := proto.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal client payload: %w", err)
	}

	nh := socket.NewNoiseHandshake()
	nh.Start(NoiseIKPattern, fs.Header)
	nh.Authenticate(serverStaticKey[:])
	nh.Authenticate(ephemeralKP.Pub[:])

	if err = nh.MixSharedSecretIntoKey(*ephemeralKP.Priv, serverStaticKey); err != nil {
		return nil, fmt.Errorf("failed ephemeral/server agreement: %w", err)
	}
	encryptedStatic := nh.Encrypt(cli.Store.NoiseKey.Pub[:])
	if err = nh.MixSharedSecretIntoKey(*cli.Store.NoiseKey.Priv, serverStaticKey); err != nil {
		return nil, fmt.Errorf("failed static/server agreement: %w", err)
	}
	encryptedPayload := nh.Encrypt(payloadBytes)

	data, err := proto.Marshal(&waWa6.HandshakeMessage{
		ClientHello: &waWa6.HandshakeMessage_ClientHello{
			Ephemeral: ephemeralKP.Pub[:],
			Static:    encryptedStatic,
			Payload:   encryptedPayload,
		},
	})
	if err != nil {
		return nil, fmt.Errorf("failed to marshal IK client hello: %w", err)
	}
	if err = fs.SendFrame(data); err != nil {
		return nil, fmt.Errorf("failed to send IK client hello: %w", err)
	}

	var resp []byte
	select {
	case resp = <-fs.Frames:
	case <-fs.Context().Done():
		return nil, fmt.Errorf("%w while waiting for IK handshake response", socket.ErrSocketClosed)
	case <-time.After(NoiseHandshakeResponseTimeout):
		return nil, ErrHandshakeTimeout
	}
	var handshakeResponse waWa6.HandshakeMessage
	if err = proto.Unmarshal(resp, &handshakeResponse); err != nil {
		return nil, fmt.Errorf("failed to unmarshal IK handshake response: %w", err)
	}
	serverHello := handshakeResponse.GetServerHello()
	if serverHello == nil {
		return nil, errors.New("IK handshake response missing server hello")
	}
	if len(serverHello.GetStatic()) > 0 {
		return nil, ErrIKFallback
	}
	serverEphemeral := serverHello.GetEphemeral()
	if len(serverEphemeral) != 32 {
		return nil, fmt.Errorf("unexpected server ephemeral length %d", len(serverEphemeral))
	}
	serverEphemeralArr := *(*[32]byte)(serverEphemeral)
	nh.Authenticate(serverEphemeral)
	if err = nh.MixSharedSecretIntoKey(*ephemeralKP.Priv, serverEphemeralArr); err != nil {
		return nil, fmt.Errorf("failed ephemeral/ephemeral agreement: %w", err)
	}
	if err = nh.MixSharedSecretIntoKey(*cli.Store.NoiseKey.Priv, serverEphemeralArr); err != nil {
		return nil, fmt.Errorf("failed static/ephemeral agreement: %w", err)
	}
	certDecrypted, err := nh.Decrypt(serverHello.GetPayload())
	if err != nil {
		return nil, fmt.Errorf("failed to decrypt IK certificate: %w", err)
	}
	if err = verifyServerCert(certDecrypted, serverStaticKey[:]); err != nil {
		return nil, fmt.Errorf("IK certificate verification failed: %w", err)
	}

	queue := make(chan *waBinary.Node, handlerQueueSize)
	ns, err := nh.Finish(fs, cli.makeFrameHandler(queue), cli.onDisconnect)
	if err != nil {
		return nil, fmt.Errorf("failed to create IK noise socket: %w", err)
	}
	cli.socket = ns
	return queue, nil
}
