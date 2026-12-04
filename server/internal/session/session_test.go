package session

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"testing"

	"voip-server/internal/proto" // same import as session.go
)

var (
	keyA = [32]byte{1}
	keyB = [32]byte{2}
)

// pair returns two sessions wired back to back:
// what a seals, b opens, and the other way round.
func pair(t *testing.T) (*Session, *Session) {
	t.Helper()
	a, err := New(keyA, keyB)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	b, err := New(keyB, keyA)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return a, b
}

func mustSeal(t *testing.T, s *Session, pt []byte) []byte {
	t.Helper()
	p, err := s.Seal(nil, proto.TypeVoice, 7, pt)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	return p
}

func mustOpen(t *testing.T, s *Session, p []byte) []byte {
	t.Helper()
	pt, err := s.Open(nil, p)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	return pt
}

func TestNonce(t *testing.T) {
	got := nonce(0x0102030405060708)
	want := [12]byte{0, 0, 0, 0, 8, 7, 6, 5, 4, 3, 2, 1}
	if got != want {
		t.Errorf("nonce = %x, want %x", got, want)
	}
	if nonce(0) != [12]byte{} {
		t.Errorf("nonce(0) = %x, want all zeros", nonce(0))
	}
}

func TestRoundTripBothDirections(t *testing.T) {
	a, b := pair(t)
	if got := mustOpen(t, b, mustSeal(t, a, []byte("hello b"))); !bytes.Equal(got, []byte("hello b")) {
		t.Errorf("a to b: got %q", got)
	}
	if got := mustOpen(t, a, mustSeal(t, b, []byte("hello a"))); !bytes.Equal(got, []byte("hello a")) {
		t.Errorf("b to a: got %q", got)
	}
}

func TestSealLayout(t *testing.T) {
	a, _ := pair(t)
	pt := []byte("0123456789")
	p, err := a.Seal(nil, proto.TypeVoice, 0x0102, pt)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	if len(p) != 11+len(pt)+16 {
		t.Errorf("packet length = %d, want %d", len(p), 11+len(pt)+16)
	}
	if p[0] != byte(proto.TypeVoice) {
		t.Errorf("type byte = 0x%02x, want 0x%02x", p[0], byte(proto.TypeVoice))
	}
	if p[1] != 0x01 || p[2] != 0x02 {
		t.Errorf("id bytes = %x, want 0102", p[1:3])
	}
	if c := binary.BigEndian.Uint64(p[3:11]); c != 0 {
		t.Errorf("first packet counter = %d, want 0", c)
	}
}

func TestCounterIncrements(t *testing.T) {
	a, _ := pair(t)
	for want := uint64(0); want < 10; want++ {
		p := mustSeal(t, a, []byte("x"))
		if got := binary.BigEndian.Uint64(p[3:11]); got != want {
			t.Fatalf("packet %d carries counter %d", want, got)
		}
	}
}

func TestPayloadIsEncrypted(t *testing.T) {
	a, _ := pair(t)
	pt := []byte("this is a distinctive payload")
	p := mustSeal(t, a, pt)
	if bytes.Contains(p, pt) {
		t.Error("plaintext is visible in the packet")
	}
}

func TestSamePlaintextDifferentCiphertext(t *testing.T) {
	a, _ := pair(t)
	pt := []byte("same bytes both times")
	p1 := mustSeal(t, a, pt)
	p2 := mustSeal(t, a, pt)
	if bytes.Equal(p1[11:], p2[11:]) {
		t.Error("two packets with the same plaintext have identical ciphertext (nonce reuse?)")
	}
}

func TestReplayRejected(t *testing.T) {
	a, b := pair(t)
	p := mustSeal(t, a, []byte("once"))
	mustOpen(t, b, p)
	if _, err := b.Open(nil, p); !errors.Is(err, ErrReplay) {
		t.Errorf("second Open: err = %v, want ErrReplay", err)
	}
}

func TestOutOfOrder(t *testing.T) {
	a, b := pair(t)
	pkts := make([][]byte, 5)
	for i := range pkts {
		pkts[i] = mustSeal(t, a, []byte(fmt.Sprintf("msg%d", i)))
	}
	for _, i := range []int{3, 1, 4, 0, 2} {
		got := mustOpen(t, b, pkts[i])
		if want := fmt.Sprintf("msg%d", i); string(got) != want {
			t.Errorf("packet %d: got %q, want %q", i, got, want)
		}
	}
	for i, p := range pkts {
		if _, err := b.Open(nil, p); !errors.Is(err, ErrReplay) {
			t.Errorf("packet %d opened a second time: err = %v, want ErrReplay", i, err)
		}
	}
}

func TestTamperedPacketRejected(t *testing.T) {
	pt := []byte("a packet worth protecting")
	a0, _ := pair(t)
	n := len(mustSeal(t, a0, pt))

	for i := 0; i < n; i++ {
		t.Run(fmt.Sprintf("byte %d", i), func(t *testing.T) {
			a, b := pair(t)
			p := mustSeal(t, a, pt)
			bad := bytes.Clone(p)
			bad[i] ^= 0x01
			if _, err := b.Open(nil, bad); !errors.Is(err, ErrAuth) {
				t.Errorf("tampered packet: err = %v, want ErrAuth", err)
			}
			// the genuine packet must still work: a failure must not touch the window
			if got, err := b.Open(nil, p); err != nil || !bytes.Equal(got, pt) {
				t.Errorf("genuine packet after tampered one: %q, %v", got, err)
			}
		})
	}
}

func TestFailedOpenDoesNotMoveWindow(t *testing.T) {
	a, b := pair(t)
	p0 := mustSeal(t, a, []byte("zero"))
	p1 := mustSeal(t, a, []byte("one"))

	// forge a packet with a counter far in the future
	forged := bytes.Clone(p1)
	binary.BigEndian.PutUint64(forged[3:11], 1<<40)
	if _, err := b.Open(nil, forged); !errors.Is(err, ErrAuth) {
		t.Fatalf("forged packet: err = %v, want ErrAuth", err)
	}

	// had the forged counter moved the window, these would now look too old
	mustOpen(t, b, p0)
	mustOpen(t, b, p1)
}

func TestWrongKeyRejected(t *testing.T) {
	a, _ := pair(t)
	c, err := New([32]byte{9}, [32]byte{9})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if _, err := c.Open(nil, mustSeal(t, a, []byte("secret"))); !errors.Is(err, ErrAuth) {
		t.Errorf("err = %v, want ErrAuth", err)
	}
}

func TestOwnPacketRejected(t *testing.T) {
	// a seals with its send key and opens with its receive key: they must differ
	a, _ := pair(t)
	if _, err := a.Open(nil, mustSeal(t, a, []byte("echo"))); !errors.Is(err, ErrAuth) {
		t.Errorf("err = %v, want ErrAuth", err)
	}
}

func TestOpenShortPackets(t *testing.T) {
	_, b := pair(t)
	for _, n := range []int{0, 1, 11, 26} {
		if _, err := b.Open(nil, make([]byte, n)); !errors.Is(err, proto.ErrTooShort) {
			t.Errorf("%d bytes: err = %v, want ErrTooShort", n, err)
		}
	}
	// exactly the minimum size, but garbage: an authentication error, and no panic
	if _, err := b.Open(nil, make([]byte, 27)); !errors.Is(err, ErrAuth) {
		t.Errorf("27 zero bytes: err = %v, want ErrAuth", err)
	}
}

func TestEmptyPlaintext(t *testing.T) {
	a, b := pair(t)
	p := mustSeal(t, a, nil)
	if len(p) != 27 {
		t.Fatalf("packet length = %d, want 27", len(p))
	}
	if got := mustOpen(t, b, p); len(got) != 0 {
		t.Errorf("got %x, want empty", got)
	}
}

func TestSealAndOpenAppendToDst(t *testing.T) {
	a, b := pair(t)
	p, err := a.Seal([]byte{0xAA}, proto.TypeVoice, 7, []byte("body"))
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	if p[0] != 0xAA || p[1] != byte(proto.TypeVoice) {
		t.Fatalf("Seal did not keep the prefix: %x", p[:2])
	}
	got, err := b.Open([]byte{0xBB}, p[1:])
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if !bytes.Equal(got, append([]byte{0xBB}, "body"...)) {
		t.Errorf("Open result = %x, want bb + body", got)
	}
}

func TestCounterExhausted(t *testing.T) {
	a, _ := pair(t)
	a.sendCtr = math.MaxUint64 - 1

	p, err := a.Seal(nil, proto.TypeVoice, 7, []byte("last"))
	if err != nil {
		t.Fatalf("Seal at MaxUint64-1: %v", err)
	}
	if c := binary.BigEndian.Uint64(p[3:11]); c != math.MaxUint64-1 {
		t.Errorf("counter = %d, want %d", c, uint64(math.MaxUint64-1))
	}
	if _, err := a.Seal(nil, proto.TypeVoice, 7, []byte("one too many")); !errors.Is(err, ErrCounterExhausted) {
		t.Errorf("err = %v, want ErrCounterExhausted", err)
	}
}
