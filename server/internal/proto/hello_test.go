package proto

import (
	"errors"
	"testing"
)

func mkHello(typ byte, v byte, n int) []byte {
	p := make([]byte, n)
	p[0] = typ
	p[1] = v
	return p
}

func TestParseHello(t *testing.T) {
	tests := []struct {
		name    string
		pkt     []byte
		wantErr error
	}{
		{"empty", nil, ErrTooShort},
		{"one byte short", mkHello(0x01, 0x01, MinHelloLen-1), ErrTooShort},
		{"minimum len right type", mkHello(0x01, 0x01, MinHelloLen), nil},
		{"minimum len wrong type", mkHello(0x02, 0x01, MinHelloLen), ErrNotHello},
		{"over 128 bytes", mkHello(0x01, 0x01, MinHelloLen), nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseHello(tc.pkt)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("got error %v, want %v", err, tc.wantErr)
			}
		})
	}
}
