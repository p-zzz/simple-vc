package proto

import (
	"bytes"
	"errors"
	"testing"
)

func testProof() [32]byte {
	var p [32]byte
	for i := range p {
		p[i] = byte(0xA0 + i)
	}
	return p
}

func TestWelcomeRoundTrip(t *testing.T) {
	tests := []struct {
		name string
		w    Welcome
	}{
		{"no proof", Welcome{ID: 3, MaxBitrate: 64000, MaxClients: 16, Rooms: 4}},
		{"with proof", Welcome{ID: 3, MaxBitrate: 64000, MaxClients: 16, Rooms: 4, HasProof: true, Proof: testProof()}},
		{"large values", Welcome{ID: 0xFFFF, MaxBitrate: 0xFFFFFFFF, MaxClients: 255, Rooms: 255}},
		{"zero values", Welcome{}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseWelcome(AppendWelcome(nil, tc.w))
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			if got != tc.w {
				t.Errorf("got %+v, want %+v", got, tc.w)
			}
		})
	}
}

func TestWelcomeLayout(t *testing.T) {
	w := Welcome{ID: 0x0102, MaxBitrate: 0x03040506, MaxClients: 7, Rooms: 8}
	want := []byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 7, 8}
	if got := AppendWelcome(nil, w); !bytes.Equal(got, want) {
		t.Errorf("got % x, want % x", got, want)
	}

	// with proof: the same 8 bytes, then the proof
	p := testProof()
	w.HasProof, w.Proof = true, p
	want = append(want, p[:]...)
	if got := AppendWelcome(nil, w); !bytes.Equal(got, want) {
		t.Errorf("with proof: got % x, want % x", got, want)
	}
}

func TestAppendWelcomeIgnoresProofWithoutHasProof(t *testing.T) {
	// a stray Proof cannot leak into the packet when HasProof is false
	w := Welcome{ID: 1, Proof: testProof()}
	if got := len(AppendWelcome(nil, w)); got != 8 {
		t.Errorf("length %d, want 8", got)
	}
}

func TestAppendWelcomeKeepsPrefix(t *testing.T) {
	prefix := []byte{0xDE, 0xAD}
	got := AppendWelcome(prefix, Welcome{ID: 1})
	if !bytes.HasPrefix(got, prefix) || len(got) != 10 {
		t.Errorf("got % x", got)
	}
}

func TestParseWelcomeBadLengths(t *testing.T) {
	for _, n := range []int{0, 1, 7, 9, 39, 41, 100} {
		_, err := ParseWelcome(make([]byte, n))
		if !errors.Is(err, ErrBadLength) {
			t.Errorf("length %d: got %v, want ErrBadLength", n, err)
		}
	}
}

func TestParseWelcomeProofIsACopy(t *testing.T) {
	// changing the input afterwards must not change the parsed proof
	data := AppendWelcome(nil, Welcome{HasProof: true, Proof: testProof()})
	w, err := ParseWelcome(data)
	if err != nil {
		t.Fatal(err)
	}
	data[8] ^= 0xFF
	if w.Proof != testProof() {
		t.Error("parsed proof changed when the input buffer changed")
	}
}
