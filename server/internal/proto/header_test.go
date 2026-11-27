package proto

import (
	"encoding/hex"
	"errors"
	"testing"
)

func mkPkt(typ byte, n int) []byte {
	p := make([]byte, n)
	p[0] = typ
	return p
}

func TestParseHeaderErrors(t *testing.T) {
	tests := []struct {
		name    string
		pkt     []byte
		wantErr error
	}{
		{"empty", nil, ErrTooShort},
		{"one byte short", mkPkt(0x10, MinSessionLen-1), ErrTooShort},
		{"exactly minimum is ok", mkPkt(0x10, MinSessionLen), nil},
		{"one byte long", mkPkt(0x10, MaxDatagram+1), ErrTooLong},
		{"wrong type right len", mkPkt(0x0F, MinSessionLen), ErrNotSession},
		{"wrong type too short", mkPkt(0x0F, 5), ErrTooShort},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := ParseHeader(tc.pkt)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("got error %v, want %v", err, tc.wantErr)
			}
		})
	}
}

func TestParseHeaderValues(t *testing.T) {
	raw, err := hex.DecodeString("10000300000000000001A4")
	if err != nil {
		t.Fatal(err)
	}
	pkt := append(raw, make([]byte, TagLen)...)

	h, rest, err := ParseHeader(pkt)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if h.Type != TypeVoice {
		t.Fatalf("type is not TypeVoice")
	}
	if h.ID != 3 {
		t.Fatal("ID is not 3")
	}
	if h.Counter != 420 {
		t.Fatal("Counter is not 420")
	}
	if len(rest) != TagLen {
		t.Fatal("rest of pkt should be TagLen")
	}
}

func TestHeaderRoundTrip(t *testing.T) {
	want := Header{Type: TypePing, ID: 0xBEEF, Counter: 0x0102030405060708}
	buf := make([]byte, MinSessionLen)
	PutHeader(buf, want)
	h, _, err := ParseHeader(buf)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if h != want {
		t.Fatal("header mismatch after round trip")
	}
}
