package proto

import "testing"

func TestMaxDatagram(t *testing.T) {
	if MaxDatagram != 1200 {
		t.Fatalf("got %d, want 1200", MaxDatagram)
	}
}
