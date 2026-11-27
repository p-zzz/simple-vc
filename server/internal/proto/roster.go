package proto

import (
	"encoding/binary"
	"errors"
	"strings"
	"testing"
	"unicode/utf8"
)

const (
	MaxRosterClients = 32
	MaxNameLen       = 32 // bytes
)

var ErrTooMany = errors.New("too many clients")
var ErrBadName = errors.New("name too long or bad encoding")

type RosterEntry struct {
	ID   uint16
	Room uint8
	Name string
}

func ParseRoster(plain []byte) ([]RosterEntry, error) {
	if len(plain) < 1 {
		return nil, ErrTooShort
	}
	count := int(plain[0])
	if count > MaxRosterClients {
		return nil, ErrTooMany
	}
	r := make([]RosterEntry, 0, count)
	pos := 1
	for range count {
		entry := RosterEntry{}
		if len(plain)-pos < 4 {
			return nil, ErrTooShort
		}
		entry.ID = binary.BigEndian.Uint16(plain[pos : pos+2])
		entry.Room = plain[pos+2]
		nameLen := int(plain[pos+3])
		if nameLen < 1 || nameLen > MaxNameLen {
			return nil, ErrBadName
		}
		if len(plain)-(pos+4) < nameLen {
			return nil, ErrTooShort
		}
		if !utf8.Valid(plain[pos+4 : pos+4+nameLen]) {
			return nil, ErrBadName
		}
		entry.Name = string(plain[pos+4 : pos+4+nameLen])
		r = append(r, entry)
		pos += 4 + nameLen
	}
	if pos != len(plain) {
		return nil, ErrTooLong
	}
	return r, nil
}

func AppendRoster(dst []byte, entries []RosterEntry) ([]byte, error) {
	if len(entries) > MaxRosterClients {
		return dst, ErrTooMany
	}
	for _, e := range entries {
		if len(e.Name) < 1 || len(e.Name) > MaxNameLen || !utf8.ValidString(e.Name) {
			return dst, ErrBadName
		}
	}
	dst = append(dst, byte(len(entries)))
	for _, e := range entries {
		dst = binary.BigEndian.AppendUint16(dst, e.ID)
		dst = append(dst, e.Room)
		dst = append(dst, byte(len(e.Name)))
		dst = append(dst, e.Name...)
	}
	return dst, nil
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
