package proto

import (
	"testing"
)

func TestRejectRoundtrip(t *testing.T) {
	dst := AppendReject(nil, BadVersion)
	r, err := ParseReject(dst)
	if err != nil {
		t.Fatalf("ParseReject: %v", err)
	}
	if r != BadVersion {
		t.Fatal("reason doesn't match")
	}
}
