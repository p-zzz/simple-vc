package proto

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

func TestParseRosterErrors(t *testing.T) {
	valid := []byte{0x02, 0x00, 0x01, 0x03, 0x02, 0x41, 0x42, 0x00, 0x02, 0x04, 0x01, 0x43}

	tests := []struct {
		name    string
		plain   []byte
		wantErr error
	}{
		{"empty", nil, ErrTooShort},
		{"count 33", []byte{33}, ErrTooMany},
		{"count 2, no entries", []byte{0x02}, ErrTooShort},
		{"count 2, one entry", []byte{0x02, 0x00, 0x01, 0x03, 0x01, 0x41}, ErrTooShort},
		{"name_len past the end", []byte{0x01, 0x00, 0x01, 0x03, 0x02, 0x41}, ErrTooShort},
		{"name_len 0", []byte{0x01, 0x00, 0x01, 0x03, 0x00}, ErrBadName},
		{"name_len 33", append([]byte{0x01, 0x00, 0x01, 0x03, 33}, make([]byte, 33)...), ErrBadName},
		{"invalid UTF-8", []byte{0x01, 0x00, 0x01, 0x03, 0x01, 0xFF}, ErrBadName},
		{"trailing byte", append(append([]byte{}, valid...), 0xFF), ErrTooLong},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseRoster(tc.plain)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("got error %v, want %v", err, tc.wantErr)
			}
		})
	}
}

func TestParseRosterOneValue(t *testing.T) {
	// One entry
	wants := []byte{0x01, 0x00, 0x01, 0x03, 0x01, 0x41}
	r, err := ParseRoster(wants)
	if err != nil {
		t.Fatal(err)
	}
	gets := []byte{}
	gets, err = AppendRoster(gets, r)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gets, wants) {
		t.Fatalf("wire bytes: got % X, want % X", gets, wants)
	}
}

func TestParseRosterThreeValues(t *testing.T) {
	wants := []byte{0x02, 0x00, 0x01, 0x03, 0x02, 0x41, 0x42, 0x00, 0x02, 0x04, 0x01, 0x43}
	r, err := ParseRoster(wants)
	if err != nil {
		t.Fatal(err)
	}
	if r[0].ID != 1 {
		t.Fatal("ID is not 1")
	}
	if r[0].Room != 3 {
		t.Fatal("Room is not 3")
	}
	if r[0].Name != "AB" {
		t.Fatal("Wrong name for r[0]")
	}
	if r[1].Name != "C" {
		t.Fatal("Wrong name for r[1]")
	}
	gets := []byte{}
	gets, err = AppendRoster(gets, r)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gets, wants) {
		t.Fatalf("wire bytes: got % X, want % X", gets, wants)
	}
}

func TestParseRosterTruncation(t *testing.T) {
	valid := []byte{0x02, 0x00, 0x01, 0x03, 0x02, 0x41, 0x42, 0x00, 0x02, 0x04, 0x01, 0x43}

	for n := 0; n < len(valid); n++ {
		if _, err := ParseRoster(valid[:n]); err == nil {
			t.Fatalf("a %d-byte prefix parsed without error", n)
		}
	}
}

func TestRosterMaxSizeFits(t *testing.T) {
	name := strings.Repeat("x", MaxNameLen)
	entries := make([]RosterEntry, MaxRosterClients)
	for i := range entries {
		entries[i] = RosterEntry{ID: uint16(i + 1), Room: uint8(i), Name: name}
	}

	b, err := AppendRoster(nil, entries)
	if err != nil {
		t.Fatal(err)
	}

	want := 1 + MaxRosterClients*(4+MaxNameLen) // count byte + 32 entries of 4 fixed + 32 name bytes
	if len(b) != want {
		t.Fatalf("roster is %d bytes, want %d", len(b), want)
	}
	if len(b)+MinSessionLen > MaxDatagram {
		t.Fatalf("a full roster is %d bytes on the wire, over the %d limit", len(b)+MinSessionLen, MaxDatagram)
	}

	got, err := ParseRoster(b)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != MaxRosterClients {
		t.Fatalf("parsed %d entries, want %d", len(got), MaxRosterClients)
	}
}
