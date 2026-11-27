package proto

import (
	"bytes"
	"errors"
	"testing"
)

func TestParsePingErrors(t *testing.T) {
	tests := []struct {
		name    string
		ping    []byte
		wantErr error
	}{
		{"Ping: empty", nil, ErrTooShort},
		{"Ping: byte too short", make([]byte, PingLen-1), ErrTooShort},
		{"Ping: byte too long", make([]byte, PingLen+1), ErrTooLong},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParsePing(tc.ping)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("got error %v, want %v", err, tc.wantErr)
			}
		})
	}
}

func TestParsePongErrors(t *testing.T) {
	tests := []struct {
		name    string
		pong    []byte
		wantErr error
	}{
		{"Pong: empty", nil, ErrTooShort},
		{"Pong: byte too short", make([]byte, PongLen-1), ErrTooShort},
		{"Pong: byte too long", make([]byte, PongLen+1), ErrTooLong},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParsePong(tc.pong)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("got error %v, want %v", err, tc.wantErr)
			}
		})
	}
}

func TestParsePingValues(t *testing.T) {
	want := Ping{
		Token: 0xAABBCCDD,
		Room:  0xEE,
	}
	res := AppendPing(nil, want)
	got, err := ParsePing(res)
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("got %+v, want %+v", got, want)
	}
	wantBytes := []byte{0xAA, 0xBB, 0xCC, 0xDD, 0xEE}
	if !bytes.Equal(res, wantBytes) {
		t.Fatalf("wire bytes: got % X, want % X", res, wantBytes)
	}
}

func TestParsePongValues(t *testing.T) {
	want := Pong{Token: 0xAABBCCDD}
	res := AppendPong(nil, want)
	got, err := ParsePong(res)
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("got %+v, want %+v", got, want)
	}
	wantBytes := []byte{0xAA, 0xBB, 0xCC, 0xDD}
	if !bytes.Equal(res, wantBytes) {
		t.Fatalf("wire bytes: got % X, want % X", res, wantBytes)
	}
}

func TestAppendPingValues(t *testing.T) {
	want := Ping{
		Token: 0xBBCCDDEE,
		Room:  0xFF,
	}
	res := AppendPing([]byte{0xAA}, want)
	wantBytes := []byte{0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF}
	if !bytes.Equal(res, wantBytes) {
		t.Fatalf("got % X, want % X", res, wantBytes)
	}
}

func TestAppendPongValues(t *testing.T) {
	want := Pong{Token: 0xBBCCDDEE}
	res := AppendPong([]byte{0xAA}, want)
	wantBytes := []byte{0xAA, 0xBB, 0xCC, 0xDD, 0xEE}
	if !bytes.Equal(res, wantBytes) {
		t.Fatalf("got % X, want % X", res, wantBytes)
	}
}
