package auth

import (
	"encoding/hex"
	"testing"
)

func salt(b byte) [16]byte {
	var s [16]byte
	for i := range s {
		s[i] = b
	}
	return s
}

func derive(password string, saltByte byte) string {
	k := DeriveKey(password, salt(saltByte))
	return hex.EncodeToString(k[:])
}

// Reference values from an independent implementation (Python argon2-cffi):
// Argon2id, version 1.3, t=2, m=64 MiB (65536 KiB), p=1, 32-byte output.
// The C++ client must reproduce these exactly.
func TestDeriveKeyReferenceValues(t *testing.T) {
	cases := []struct {
		name     string
		password string
		saltByte byte
		want     string
	}{
		{"password, salt 01", "password", 0x01, "ac9cb351182403e35fda25495dc734bfcf2a051f5d2e413c512fb926e050a65a"},
		{"empty password, salt 01", "", 0x01, "731ba88f2e6a777b3ed632eef97edf0efea0a855490dc17d2f78cf6691708eec"},
		{"password, salt 02", "password", 0x02, "ca204cd4f6bba829cee63631a633c55db0abbafe42f6dd284b3a8cefc89c0ba9"},
		{"Password (capital P), salt 01", "Password", 0x01, "8500c00f885e37d224fe07e4f97962cc34fb397b9af3783351f06d0eb12f4c8c"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := derive(tc.password, tc.saltByte); got != tc.want {
				t.Errorf("\n got %s\nwant %s", got, tc.want)
			}
		})
	}
}

func TestDeriveKeyIsDeterministic(t *testing.T) {
	a := DeriveKey("password", salt(1))
	b := DeriveKey("password", salt(1))
	if a != b {
		t.Error("the same password and salt gave different keys")
	}
}

func TestDeriveKeyOutputSize(t *testing.T) {
	k := DeriveKey("password", salt(1))
	if k == ([32]byte{}) {
		t.Error("the derived key is all zeros")
	}
}
