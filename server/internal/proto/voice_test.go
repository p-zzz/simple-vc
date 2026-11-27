package proto

import (
	"bytes"
	"encoding/hex"
	"errors"
	"testing"
)

// Panic if n < 3
func mkFlg(flg byte, n int) []byte {
	p := make([]byte, n)
	p[2] = flg
	return p
}

func TestParseVoiceErrors(t *testing.T) {
	tests := []struct {
		name    string
		plain   []byte
		wantErr error
	}{
		{"empty", nil, ErrTooShort},
		{"one byte short", make([]byte, 2), ErrTooShort},
		{"three bytes with END", mkFlg(0x01, VoiceHeaderLen), nil},
		{"three bytes no END", mkFlg(0x00, VoiceHeaderLen), ErrEmptyFrame},
		{"valid", mkFlg(0x81, VoiceHeaderLen), nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseVoice(tc.plain)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("got error %v, want %v", err, tc.wantErr)
			}
		})
	}
}

func TestParseVoiceValues(t *testing.T) {
	raw, err := hex.DecodeString("123481DEADBEEF")
	if err != nil {
		t.Fatal(err)
	}
	v, err := ParseVoice(raw)
	if err != nil {
		t.Fatal(err)
	}
	if v.FrameSeq != 0x1234 {
		t.Fatal("FrameSeq is not 0x1234")
	}
	if v.Flags != 0x81 {
		t.Fatal("Flags is not 0x81")
	}
	if v.Flags&FlagEnd == 0 {
		t.Fatal("END should be set")
	}
	want := []byte{0xDE, 0xAD, 0xBE, 0xEF}
	if !bytes.Equal(v.Opus, want) {
		t.Fatal("Opus bytes don't match")
	}
}

func TestParseVoiceEndFrame(t *testing.T) {
	raw, err := hex.DecodeString("123481")
	if err != nil {
		t.Fatal(err)
	}
	v, err := ParseVoice(raw)
	if err != nil {
		t.Fatal(err)
	}
	if v.Flags&FlagEnd == 0 {
		t.Fatal("END is not set")
	}
	if len(v.Opus) != 0 {
		t.Fatal("Expected empty Opus")
	}
}
