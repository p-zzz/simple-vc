package proto

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"testing"
)

func errToVec(err error) string {
	switch {
	case errors.Is(err, ErrTooShort):
		return "too_short"
	case errors.Is(err, ErrTooLong):
		return "too_long"
	case errors.Is(err, ErrTooMany):
		return "too_many"
	case errors.Is(err, ErrNotSession):
		return "not_session"
	case errors.Is(err, ErrEmptyFrame):
		return "empty_frame"
	case errors.Is(err, ErrBadName):
		return "bad_name"
	default:
		return "unknown: " + err.Error()
	}
}

func decodeHex(s string) ([]byte, error) {
	if s == "-" {
		return []byte{}, nil
	}
	var out []byte
	for _, tok := range strings.Fields(s) {
		h, count, repeated := strings.Cut(tok, "*")
		b, err := hex.DecodeString(h)
		if err != nil {
			return nil, err
		}
		// if repeated: parse count into n, then append n copies of b
		if repeated {
			n, err := strconv.Atoi(count)
			if err != nil {
				return nil, err
			}
			rep := bytes.Repeat(b, n)
			out = append(out, rep...)
		} else {
			out = append(out, b...)
		}
	}
	return out, nil
}

func parseCase(kind string, b []byte) string {
	switch kind {
	case "header":
		h, rest, err := ParseHeader(b)
		if err != nil {
			return "err " + errToVec(err)
		}
		return fmt.Sprintf("ok type=%d id=%d counter=%d rest=%d", h.Type, h.ID, h.Counter, len(rest))
	case "voice":
		v, err := ParseVoice(b)
		if err != nil {
			return "err " + errToVec(err)
		}
		return fmt.Sprintf("ok seq=%d flags=%02X opus=%X", v.FrameSeq, v.Flags, v.Opus)
	case "ping":
		p, err := ParsePing(b)
		if err != nil {
			return "err " + errToVec(err)
		}
		return fmt.Sprintf("ok token=%d room=%d", p.Token, p.Room)
	case "pong":
		p, err := ParsePong(b)
		if err != nil {
			return "err " + errToVec(err)
		}
		return fmt.Sprintf("ok token=%d", p.Token)
	case "bye":
		err := ParseBye(b)
		if err != nil {
			return "err " + errToVec(err)
		}
		return "ok"
	case "roster":
		r, err := ParseRoster(b)
		if err != nil {
			return "err " + errToVec(err)
		}
		parts := make([]string, 0, len(r))
		for _, e := range r {
			parts = append(parts, fmt.Sprintf("id=%d room=%d name=%X", e.ID, e.Room, e.Name))
		}
		return "ok [" + strings.Join(parts, "; ") + "]"
	default:
		return "unknown kind " + kind
	}
}

func TestVectors(t *testing.T) {
	data, err := os.ReadFile("../../../docs/vectors.txt")
	if err != nil {
		t.Fatal(err)
	}
	for n, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Split(line, "|")
		if len(f) != 4 {
			t.Fatalf("line %d: expected 4 fields, got %d", n+1, len(f))
		}
		kind, name := strings.TrimSpace(f[0]), strings.TrimSpace(f[1])
		t.Run(kind+"/"+name, func(t *testing.T) {
			b, err := decodeHex(strings.TrimSpace(f[2]))
			if err != nil {
				t.Fatal(err)
			}
			expected := strings.TrimSpace(f[3])
			got := parseCase(kind, b)
			if got != expected {
				t.Errorf("got %q, want %q", got, expected)
			}
		})
	}
}
