package proto

import (
	"testing"
)

func TestChallengeRoundtrip(t *testing.T) {
	cookie := []byte{0x01, 0x02, 0x03, 0x04}
	salt := [16]byte{1}
	data, err := AppendChallenge(nil, cookie, salt)
	if err != nil {
		t.Fatalf("AppendChallenge: %v", err)
	}
	cookieOut, saltOut, err := ParseChallenge(data)
	if err != nil {
		t.Fatalf("ParseChallenge: %v", err)
	}
	if len(cookie) != len(cookieOut) {
		t.Fatalf("cookie lengths don't match: %d != %d", len(cookie), len(cookieOut))
	}
	for i, _ := range cookie {
		if cookie[i] != cookieOut[i] {
			t.Fatal("cookie doesn't match")
		}
	}
	for i, _ := range salt {
		if salt[i] != saltOut[i] {
			t.Fatal("salt doesn't match")
		}
	}
}
