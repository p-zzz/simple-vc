package proto

import (
	"bytes"
	"errors"
	"testing"
)

func accept(t *testing.T) []byte {
	t.Helper()
	msg2 := make([]byte, Msg2Len)
	for i := range msg2 {
		msg2[i] = byte(i) // a pattern, so shifted or reordered bytes are caught
	}
	data, err := AppendAccept(nil, msg2)
	if err != nil {
		t.Fatalf("AppendAccept: %v", err)
	}
	return data
}

func TestAcceptRoundtrip(t *testing.T) {
	data := accept(t)
	msg2Out, err := ParseAccept(data)
	if err != nil {
		t.Fatalf("ParseAccept: %v", err)
	}
	want := make([]byte, Msg2Len)
	for i := range want {
		want[i] = byte(i)
	}
	if !bytes.Equal(want, msg2Out) {
		t.Fatalf("msg2 changed in the round trip:\n got %x\nwant %x", msg2Out, want)
	}
}

func TestAcceptLayout(t *testing.T) {
	data := accept(t)
	if len(data) != 1+Msg2Len {
		t.Fatalf("packet length = %d, want %d", len(data), 1+Msg2Len)
	}
	if data[0] != byte(TypeAccept) {
		t.Fatalf("first byte = 0x%02x, want 0x%02x", data[0], byte(TypeAccept))
	}
}

func TestAppendAcceptKeepsPrefix(t *testing.T) {
	msg2 := make([]byte, Msg2Len)
	data, err := AppendAccept([]byte{0xAA, 0xBB}, msg2)
	if err != nil {
		t.Fatalf("AppendAccept: %v", err)
	}
	if data[0] != 0xAA || data[1] != 0xBB || data[2] != byte(TypeAccept) {
		t.Fatalf("existing bytes not preserved: %x", data[:3])
	}
}

func TestAppendAcceptBadLength(t *testing.T) {
	for _, n := range []int{0, 1, Msg2Len - 1, Msg2Len + 1} {
		_, err := AppendAccept(nil, make([]byte, n))
		if !errors.Is(err, ErrBadLength) {
			t.Errorf("msg2 of %d bytes: err = %v, want ErrBadLength", n, err)
		}
	}
}

func TestParseAcceptErrors(t *testing.T) {
	valid := accept(t)

	wrongType := bytes.Clone(valid)
	wrongType[0] = byte(TypeConnect)

	cases := []struct {
		name string
		data []byte
		want error
	}{
		{"nil", nil, ErrTooShort},
		{"empty", []byte{}, ErrTooShort},
		{"type byte only", valid[:1], ErrBadLength},
		{"one byte short", valid[:len(valid)-1], ErrBadLength},
		{"one byte long", append(bytes.Clone(valid), 0), ErrBadLength},
		{"wrong type", wrongType, ErrNotAccept},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseAccept(tc.data)
			if !errors.Is(err, tc.want) {
				t.Errorf("err = %v, want %v", err, tc.want)
			}
		})
	}
}
