package proto

import (
	"bytes"
	"errors"
	"testing"
)

func pattern(n int, start byte) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = start + byte(i)
	}
	return b
}

func TestConnectRoundtrip(t *testing.T) {
	cases := []struct {
		name      string
		cookieLen int
	}{
		{"empty cookie", 0},
		{"typical cookie", 20},
		{"longest cookie", 255},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cookie := pattern(tc.cookieLen, 0x10)
			msg1 := pattern(Msg1Len, 0x80)
			data, err := AppendConnect(nil, cookie, msg1)
			if err != nil {
				t.Fatalf("AppendConnect: %v", err)
			}
			if len(data) != 2+tc.cookieLen+Msg1Len {
				t.Fatalf("packet length = %d, want %d", len(data), 2+tc.cookieLen+Msg1Len)
			}
			cookieOut, msg1Out, err := ParseConnect(data)
			if err != nil {
				t.Fatalf("ParseConnect: %v", err)
			}
			if !bytes.Equal(cookie, cookieOut) {
				t.Errorf("cookie changed:\n got %x\nwant %x", cookieOut, cookie)
			}
			if !bytes.Equal(msg1, msg1Out) {
				t.Errorf("msg1 changed:\n got %x\nwant %x", msg1Out, msg1)
			}
		})
	}
}

func TestConnectLayout(t *testing.T) {
	data, err := AppendConnect(nil, []byte{0xC1, 0xC2, 0xC3}, pattern(Msg1Len, 0x80))
	if err != nil {
		t.Fatalf("AppendConnect: %v", err)
	}
	if data[0] != byte(TypeConnect) {
		t.Errorf("type byte = 0x%02x, want 0x%02x", data[0], byte(TypeConnect))
	}
	if data[1] != 3 {
		t.Errorf("cookie_len byte = %d, want 3", data[1])
	}
	if !bytes.Equal(data[2:5], []byte{0xC1, 0xC2, 0xC3}) {
		t.Errorf("cookie bytes = %x", data[2:5])
	}
	if data[5] != 0x80 {
		t.Errorf("msg1 should start right after the cookie, got 0x%02x", data[5])
	}
}

func TestAppendConnectKeepsPrefix(t *testing.T) {
	data, err := AppendConnect([]byte{0xAA, 0xBB}, []byte{1, 2}, make([]byte, Msg1Len))
	if err != nil {
		t.Fatalf("AppendConnect: %v", err)
	}
	if data[0] != 0xAA || data[1] != 0xBB || data[2] != byte(TypeConnect) {
		t.Fatalf("existing bytes not preserved: %x", data[:3])
	}
}

func TestAppendConnectErrors(t *testing.T) {
	cases := []struct {
		name   string
		cookie []byte
		msg1   []byte
		want   error
	}{
		{"cookie too long", make([]byte, 256), make([]byte, Msg1Len), ErrCookieTooLong},
		{"msg1 empty", []byte{1}, nil, ErrBadLength},
		{"msg1 one short", []byte{1}, make([]byte, Msg1Len-1), ErrBadLength},
		{"msg1 one long", []byte{1}, make([]byte, Msg1Len+1), ErrBadLength},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := AppendConnect(nil, tc.cookie, tc.msg1)
			if !errors.Is(err, tc.want) {
				t.Errorf("err = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestParseConnectErrors(t *testing.T) {
	valid, err := AppendConnect(nil, pattern(20, 0x10), pattern(Msg1Len, 0x80))
	if err != nil {
		t.Fatalf("AppendConnect: %v", err)
	}

	wrongType := bytes.Clone(valid)
	wrongType[0] = byte(TypeAccept)

	// cookie_len claims 200 bytes, but the packet is only 54 long
	lyingLen := bytes.Clone(valid)
	lyingLen[1] = 200

	// cookie_len one less than the real cookie: the sizes no longer add up
	shortLen := bytes.Clone(valid)
	shortLen[1] = 19

	cases := []struct {
		name string
		data []byte
		want error
	}{
		{"nil", nil, ErrTooShort},
		{"empty", []byte{}, ErrTooShort},
		{"type byte only", valid[:1], ErrTooShort},
		{"one byte short", valid[:len(valid)-1], ErrBadLength},
		{"one byte long", append(bytes.Clone(valid), 0), ErrBadLength},
		{"no msg1", valid[:2+20], ErrBadLength},
		{"cookie_len too big", lyingLen, ErrBadLength},
		{"cookie_len too small", shortLen, ErrBadLength},
		{"wrong type", wrongType, ErrNotConnect},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := ParseConnect(tc.data)
			if !errors.Is(err, tc.want) {
				t.Errorf("err = %v, want %v", err, tc.want)
			}
		})
	}
}
