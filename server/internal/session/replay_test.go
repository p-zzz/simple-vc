package session

import (
	"testing"
)

func TestShiftBoundary(t *testing.T) {
	w := ReplayWindow{}
	w.Accept(0)
	w.Accept(63)
	if w.bitmap != 1<<63|1 || w.highest != 63 {
		t.Errorf("after 0, 63: bitmap=%b highest=%d", w.bitmap, w.highest)
	}

	w = ReplayWindow{}
	w.Accept(0)
	w.Accept(64)
	if w.bitmap != 1 || w.highest != 64 {
		t.Errorf("after 0, 64: bitmap=%b highest=%d", w.bitmap, w.highest)
	}

	w = ReplayWindow{}
	w.Accept(0)
	w.Accept(1000)
	if w.bitmap != 1 || w.highest != 1000 {
		t.Errorf("after 0, 1000: bitmap=%b highest=%d", w.bitmap, w.highest)
	}
}

func TestCheckAfterAccepting(t *testing.T) {
	cases := []struct {
		name     string
		accepted []uint64
		counter  uint64
		want     bool
	}{
		{"fresh window takes 0", nil, 0, true},
		{"duplicate of first packet", []uint64{0}, 0, false},
		{"duplicate of new highest", []uint64{5}, 5, false},
		{"older packet, not seen", []uint64{5}, 3, true},
		{"older packet, seen", []uint64{5, 3}, 3, false},
		{"neighbour of a seen packet", []uint64{5, 3}, 4, true},
		{"offset 63 is inside", []uint64{100}, 37, true},
		{"offset 64 is too old", []uint64{100}, 36, false},
		{"age-out after a jump", []uint64{0, 64}, 0, false},
		{"offset 63 after a jump, never seen", []uint64{0, 64}, 1, true},
		{"seen packet at the edge", []uint64{0, 63}, 0, false},
		{"after a huge jump, 0 is forgotten", []uint64{0, 1000}, 0, false},
		{"above highest is new", []uint64{5}, 6, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w := ReplayWindow{}
			for _, c := range tc.accepted {
				w.Accept(c)
			}
			if got := w.Check(tc.counter); got != tc.want {
				t.Errorf("Check(%d) after Accept(%v) = %v, want %v", tc.counter, tc.accepted, got, tc.want)
			}
		})
	}
}
