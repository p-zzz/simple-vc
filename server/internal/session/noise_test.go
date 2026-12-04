package session

import (
	"bytes"
	"crypto/rand"
	"errors"
	"fmt"
	"testing"

	"github.com/flynn/noise"

	"voip-server/internal/proto" // same import as session.go
)

// handshake runs a full Noise XX exchange in memory and returns the two cipher
// states each side gets from Split: (cs1, cs2) for the client, (cs1, cs2) for the server.
func handshake(t *testing.T) (cC1, cC2, sC1, sC2 *noise.CipherState) {
	t.Helper()
	suite := noise.NewCipherSuite(noise.DH25519, noise.CipherChaChaPoly, noise.HashBLAKE2b)

	clientKey, err := noise.DH25519.GenerateKeypair(rand.Reader)
	if err != nil {
		t.Fatalf("client key: %v", err)
	}
	serverKey, err := noise.DH25519.GenerateKeypair(rand.Reader)
	if err != nil {
		t.Fatalf("server key: %v", err)
	}
	cfg := func(initiator bool, key noise.DHKey) noise.Config {
		return noise.Config{
			CipherSuite:   suite,
			Pattern:       noise.HandshakeXX,
			Initiator:     initiator,
			StaticKeypair: key,
			Prologue:      []byte("svc-voice-1"),
		}
	}
	client, err := noise.NewHandshakeState(cfg(true, clientKey))
	if err != nil {
		t.Fatalf("client state: %v", err)
	}
	server, err := noise.NewHandshakeState(cfg(false, serverKey))
	if err != nil {
		t.Fatalf("server state: %v", err)
	}

	msg1, _, _, err := client.WriteMessage(nil, nil)
	if err != nil {
		t.Fatalf("write msg1: %v", err)
	}
	if _, _, _, err = server.ReadMessage(nil, msg1); err != nil {
		t.Fatalf("read msg1: %v", err)
	}
	msg2, _, _, err := server.WriteMessage(nil, nil)
	if err != nil {
		t.Fatalf("write msg2: %v", err)
	}
	if _, _, _, err = client.ReadMessage(nil, msg2); err != nil {
		t.Fatalf("read msg2: %v", err)
	}
	msg3, cC1, cC2, err := client.WriteMessage(nil, []byte{ModeConnectForTest, 0})
	if err != nil {
		t.Fatalf("write msg3: %v", err)
	}
	_, sC1, sC2, err = server.ReadMessage(nil, msg3)
	if err != nil {
		t.Fatalf("read msg3: %v", err)
	}
	if cC1 == nil || cC2 == nil || sC1 == nil || sC2 == nil {
		t.Fatal("cipher states missing after the last handshake message")
	}
	return cC1, cC2, sC1, sC2
}

// the payload is irrelevant here: two bytes shaped like a mode-0 FINISH payload
const ModeConnectForTest = 0

func TestHandshakeKeysAgree(t *testing.T) {
	cC1, cC2, sC1, sC2 := handshake(t)
	if cC1.UnsafeKey() != sC1.UnsafeKey() {
		t.Error("client and server disagree on state 1")
	}
	if cC2.UnsafeKey() != sC2.UnsafeKey() {
		t.Error("client and server disagree on state 2")
	}
	if cC1.UnsafeKey() == cC2.UnsafeKey() {
		t.Error("the two directions share one key")
	}
}

func TestSessionsFromNoise(t *testing.T) {
	cC1, cC2, sC1, sC2 := handshake(t)

	// client sends with state 1 and receives with state 2; the server is the mirror image
	client, err := New(cC1.UnsafeKey(), cC2.UnsafeKey())
	if err != nil {
		t.Fatalf("client session: %v", err)
	}
	server, err := New(sC2.UnsafeKey(), sC1.UnsafeKey())
	if err != nil {
		t.Fatalf("server session: %v", err)
	}

	for i := 0; i < 5; i++ {
		up := []byte(fmt.Sprintf("client to server %d", i))
		p, err := client.Seal(nil, proto.TypePing, 0, up)
		if err != nil {
			t.Fatalf("client Seal: %v", err)
		}
		if got, err := server.Open(nil, p); err != nil || !bytes.Equal(got, up) {
			t.Fatalf("server Open %d: %q, %v", i, got, err)
		}

		down := []byte(fmt.Sprintf("server to client %d", i))
		p, err = server.Seal(nil, proto.TypePong, 0, down)
		if err != nil {
			t.Fatalf("server Seal: %v", err)
		}
		if got, err := client.Open(nil, p); err != nil || !bytes.Equal(got, down) {
			t.Fatalf("client Open %d: %q, %v", i, got, err)
		}
	}
}

func TestSwappedMappingFails(t *testing.T) {
	// the mistake this test exists for: building the server side with the keys the wrong way round
	cC1, cC2, sC1, sC2 := handshake(t)
	client, err := New(cC1.UnsafeKey(), cC2.UnsafeKey())
	if err != nil {
		t.Fatalf("client session: %v", err)
	}
	wrongServer, err := New(sC1.UnsafeKey(), sC2.UnsafeKey())
	if err != nil {
		t.Fatalf("server session: %v", err)
	}
	p, err := client.Seal(nil, proto.TypePing, 0, []byte("hello"))
	if err != nil {
		t.Fatalf("client Seal: %v", err)
	}
	if _, err := wrongServer.Open(nil, p); !errors.Is(err, ErrAuth) {
		t.Errorf("swapped server opened the packet: err = %v, want ErrAuth", err)
	}
}
