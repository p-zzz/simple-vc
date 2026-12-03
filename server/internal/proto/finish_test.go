package proto

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"testing"
)

// helper: the raw enroll payload
func enrollBytes(name string) []byte {
	b := []byte{ModeEnroll, byte(len(name))}
	b = append(b, name...)
	return append(b, pattern(ProofLen, 0x40)...)
}

// ---- outer layer: packet

func TestFinishRoundtrip(t *testing.T) {
	for _, n := range []int{MinMsg3Len, 100, MaxMsg3Len} {
		t.Run(fmt.Sprintf("msg3 of %d bytes", n), func(t *testing.T) {
			msg3 := pattern(n, 0x20)
			data, err := AppendFinish(nil, msg3)
			if err != nil {
				t.Fatalf("AppendFinish: %v", err)
			}
			if len(data) != 1+n {
				t.Fatalf("packet length = %d, want %d", len(data), 1+n)
			}
			out, err := ParseFinish(data)
			if err != nil {
				t.Fatalf("ParseFinish: %v", err)
			}
			if !bytes.Equal(msg3, out) {
				t.Errorf("msg3 changed:\n got %x\nwant %x", out, msg3)
			}
		})
	}
}

func TestFinishLayout(t *testing.T) {
	data, err := AppendFinish(nil, pattern(MinMsg3Len, 0x20))
	if err != nil {
		t.Fatalf("AppendFinish: %v", err)
	}
	if data[0] != byte(TypeFinish) {
		t.Errorf("type byte = 0x%02x, want 0x%02x", data[0], byte(TypeFinish))
	}
	if data[1] != 0x20 || data[2] != 0x21 {
		t.Errorf("msg3 should start right after the type byte, got %x", data[1:3])
	}
}

func TestAppendFinishKeepsPrefix(t *testing.T) {
	data, err := AppendFinish([]byte{0xAA, 0xBB}, pattern(MinMsg3Len, 0))
	if err != nil {
		t.Fatalf("AppendFinish: %v", err)
	}
	if data[0] != 0xAA || data[1] != 0xBB || data[2] != byte(TypeFinish) {
		t.Fatalf("existing bytes not preserved: %x", data[:3])
	}
}

func TestAppendFinishErrors(t *testing.T) {
	for _, n := range []int{0, 1, MinMsg3Len - 1, MaxMsg3Len + 1} {
		_, err := AppendFinish(nil, make([]byte, n))
		if !errors.Is(err, ErrBadLength) {
			t.Errorf("msg3 of %d bytes: err = %v, want ErrBadLength", n, err)
		}
	}
}

func TestParseFinishErrors(t *testing.T) {
	valid, err := AppendFinish(nil, pattern(MinMsg3Len, 0x20))
	if err != nil {
		t.Fatalf("AppendFinish: %v", err)
	}
	tooLong, err := AppendFinish(nil, pattern(MaxMsg3Len, 0x20))
	if err != nil {
		t.Fatalf("AppendFinish: %v", err)
	}
	tooLong = append(tooLong, 0) // one byte past the maximum

	wrongType := bytes.Clone(valid)
	wrongType[0] = byte(TypeConnect)

	cases := []struct {
		name string
		data []byte
		want error
	}{
		{"nil", nil, ErrTooShort},
		{"empty", []byte{}, ErrTooShort},
		{"type byte only", valid[:1], ErrTooShort},
		{"one byte under the minimum", valid[:len(valid)-1], ErrTooShort},
		{"one byte over the maximum", tooLong, ErrTooLong},
		{"wrong type", wrongType, ErrNotFinish},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseFinish(tc.data)
			if !errors.Is(err, tc.want) {
				t.Errorf("err = %v, want %v", err, tc.want)
			}
		})
	}
}

// ---- inner layer: payload

func TestFinishPayloadRoundtrip(t *testing.T) {
	var proof [ProofLen]byte
	copy(proof[:], pattern(ProofLen, 0x40))

	cases := []struct {
		name string
		p    FinishPayload
	}{
		{"connect", FinishPayload{Mode: ModeConnect}},
		{"enroll, 1-byte name", FinishPayload{Mode: ModeEnroll, Name: "a", Proof: proof}},
		{"enroll, typical name", FinishPayload{Mode: ModeEnroll, Name: "john", Proof: proof}},
		{"enroll, longest name", FinishPayload{Mode: ModeEnroll, Name: strings.Repeat("x", MaxNameLen), Proof: proof}},
		{"enroll, multi-byte name", FinishPayload{Mode: ModeEnroll, Name: "søren", Proof: proof}},
		// 16 characters, 32 bytes: the limit is in bytes, not characters
		{"enroll, longest multi-byte name", FinishPayload{Mode: ModeEnroll, Name: strings.Repeat("ø", 16), Proof: proof}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			data, err := AppendFinishPayload(nil, tc.p)
			if err != nil {
				t.Fatalf("AppendFinishPayload: %v", err)
			}
			out, err := ParseFinishPayload(data)
			if err != nil {
				t.Fatalf("ParseFinishPayload: %v", err)
			}
			if out != tc.p {
				t.Errorf("payload changed:\n got %+v\nwant %+v", out, tc.p)
			}
		})
	}
}

func TestFinishPayloadLayout(t *testing.T) {
	// connect: mode 0, name_len 0, nothing else
	data, err := AppendFinishPayload(nil, FinishPayload{Mode: ModeConnect})
	if err != nil {
		t.Fatalf("AppendFinishPayload: %v", err)
	}
	if !bytes.Equal(data, []byte{0, 0}) {
		t.Errorf("connect payload = %x, want 0000", data)
	}

	// enroll: mode 1, name_len 2, "jo", then the 32-byte proof
	var proof [ProofLen]byte
	copy(proof[:], pattern(ProofLen, 0x40))
	data, err = AppendFinishPayload(nil, FinishPayload{Mode: ModeEnroll, Name: "jo", Proof: proof})
	if err != nil {
		t.Fatalf("AppendFinishPayload: %v", err)
	}
	if !bytes.Equal(data, enrollBytes("jo")) {
		t.Errorf("enroll payload = %x\n          want %x", data, enrollBytes("jo"))
	}
}

func TestAppendFinishPayloadKeepsPrefix(t *testing.T) {
	data, err := AppendFinishPayload([]byte{0xAA}, FinishPayload{Mode: ModeConnect})
	if err != nil {
		t.Fatalf("AppendFinishPayload: %v", err)
	}
	if !bytes.Equal(data, []byte{0xAA, 0, 0}) {
		t.Fatalf("payload = %x, want aa0000", data)
	}
}

func TestAppendFinishPayloadErrors(t *testing.T) {
	cases := []struct {
		name string
		p    FinishPayload
		want error
	}{
		{"unknown mode", FinishPayload{Mode: 2}, ErrBadMode},
		{"connect carrying a name", FinishPayload{Mode: ModeConnect, Name: "a"}, ErrBadName},
		{"enroll, empty name", FinishPayload{Mode: ModeEnroll}, ErrBadName},
		{"enroll, name one byte too long", FinishPayload{Mode: ModeEnroll, Name: strings.Repeat("x", MaxNameLen+1)}, ErrBadName},
		{"enroll, multi-byte name over 32 bytes", FinishPayload{Mode: ModeEnroll, Name: strings.Repeat("ø", 17)}, ErrBadName},
		{"enroll, invalid UTF-8", FinishPayload{Mode: ModeEnroll, Name: "\xff"}, ErrBadName},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := AppendFinishPayload(nil, tc.p)
			if !errors.Is(err, tc.want) {
				t.Errorf("err = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestParseFinishPayloadErrors(t *testing.T) {
	valid := enrollBytes("john")

	nameLen33 := append([]byte{ModeEnroll, 33}, bytes.Repeat([]byte{'x'}, 33)...)
	nameLen33 = append(nameLen33, pattern(ProofLen, 0x40)...)

	badUTF8 := append([]byte{ModeEnroll, 1, 0xFF}, pattern(ProofLen, 0x40)...)

	cases := []struct {
		name string
		data []byte
		want error
	}{
		{"nil", nil, ErrTooShort},
		{"one byte", []byte{ModeConnect}, ErrTooShort},
		{"unknown mode", []byte{2, 0}, ErrBadMode},
		{"connect with a name", []byte{ModeConnect, 1, 'a'}, ErrBadName},
		{"connect with trailing byte", []byte{ModeConnect, 0, 0}, ErrBadLength},
		{"enroll, name_len 0", append([]byte{ModeEnroll, 0}, pattern(ProofLen, 0x40)...), ErrBadName},
		{"enroll, name_len 33", nameLen33, ErrBadName},
		{"enroll, no proof at all", []byte{ModeEnroll, 4, 'j', 'o', 'h', 'n'}, ErrBadLength},
		{"enroll, proof one byte short", valid[:len(valid)-1], ErrBadLength},
		{"enroll, one byte too long", append(bytes.Clone(valid), 0), ErrBadLength},
		{"enroll, invalid UTF-8", badUTF8, ErrBadName},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseFinishPayload(tc.data)
			if !errors.Is(err, tc.want) {
				t.Errorf("err = %v, want %v", err, tc.want)
			}
		})
	}
}
