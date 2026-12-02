package relay

import (
	"net/netip"
	"testing"
	"time"
)

var (
	addrA = netip.MustParseAddrPort("203.0.113.1:1111")
	addrB = netip.MustParseAddrPort("203.0.113.2:2222")
	addrC = netip.MustParseAddrPort("203.0.113.3:3333")
	t0    = time.Unix(1_700_000_000, 0)
)

func newPending(created time.Time) *pendingHandshake {
	return &pendingHandshake{created: created}
}

func TestPendingPutGet(t *testing.T) {
	p := newPendingTable()
	ph := newPending(t0)
	ph.msg1 = []byte{1, 2, 3}
	p.Put(addrA, ph)

	got, ok := p.Get(addrA)
	if !ok {
		t.Fatal("Get: entry not found after Put")
	}
	if got != ph {
		t.Fatal("Get returned a different entry than the one stored")
	}
	if p.Len() != 1 {
		t.Fatalf("Len = %d, want 1", p.Len())
	}
}

func TestPendingGetMissing(t *testing.T) {
	p := newPendingTable()
	if ph, ok := p.Get(addrA); ok || ph != nil {
		t.Fatalf("Get on empty table = (%v, %v), want (nil, false)", ph, ok)
	}
}

func TestPendingPutReplaces(t *testing.T) {
	p := newPendingTable()
	first, second := newPending(t0), newPending(t0.Add(time.Second))
	p.Put(addrA, first)
	p.Put(addrA, second)

	got, _ := p.Get(addrA)
	if got != second {
		t.Fatal("second Put did not replace the first entry")
	}
	if p.Len() != 1 {
		t.Fatalf("Len = %d, want 1 (same address)", p.Len())
	}
}

func TestPendingKeyedByFullAddress(t *testing.T) {
	// same IP, different port: two different clients behind one NAT
	p := newPendingTable()
	a1 := netip.MustParseAddrPort("203.0.113.1:1111")
	a2 := netip.MustParseAddrPort("203.0.113.1:2222")
	p.Put(a1, newPending(t0))
	p.Put(a2, newPending(t0))
	if p.Len() != 2 {
		t.Fatalf("Len = %d, want 2", p.Len())
	}
}

func TestPendingRemove(t *testing.T) {
	p := newPendingTable()
	p.Put(addrA, newPending(t0))
	p.Put(addrB, newPending(t0))

	p.Remove(addrA)
	if _, ok := p.Get(addrA); ok {
		t.Fatal("entry still there after Remove")
	}
	if _, ok := p.Get(addrB); !ok {
		t.Fatal("Remove deleted the wrong entry")
	}
	if p.Len() != 1 {
		t.Fatalf("Len = %d, want 1", p.Len())
	}

	p.Remove(addrC) // not present: must not panic
}

func TestPendingExpire(t *testing.T) {
	const maxAge = 10 * time.Second
	p := newPendingTable()
	p.Put(addrA, newPending(t0))                     // 11 s old at "now"
	p.Put(addrB, newPending(t0.Add(5*time.Second)))  // 6 s old
	p.Put(addrC, newPending(t0.Add(11*time.Second))) // brand new

	p.Expire(t0.Add(11*time.Second), maxAge)

	if _, ok := p.Get(addrA); ok {
		t.Error("11 s old entry survived Expire")
	}
	if _, ok := p.Get(addrB); !ok {
		t.Error("6 s old entry was expired too early")
	}
	if _, ok := p.Get(addrC); !ok {
		t.Error("new entry was expired")
	}
	if p.Len() != 2 {
		t.Errorf("Len = %d, want 2", p.Len())
	}
}

func TestPendingExpireWithBoundary(t *testing.T) {
	const maxAge = 10 * time.Second
	p := newPendingTable()
	p.Put(addrA, newPending(t0))

	p.Expire(t0.Add(maxAge), maxAge) // exactly maxAge old: survives (> not >=)
	if _, ok := p.Get(addrA); !ok {
		t.Fatal("entry exactly maxAge old was expired")
	}

	p.Expire(t0.Add(maxAge+time.Nanosecond), maxAge)
	if _, ok := p.Get(addrA); ok {
		t.Fatal("entry older than maxAge survived")
	}
}

func TestPendingExpireEmpty(t *testing.T) {
	p := newPendingTable()
	p.Expire(t0, 10*time.Second) // must not panic
	if p.Len() != 0 {
		t.Fatalf("Len = %d, want 0", p.Len())
	}
}

func TestPendingExpireAll(t *testing.T) {
	p := newPendingTable()
	for i := range 50 {
		p.Put(netip.AddrPortFrom(netip.MustParseAddr("203.0.113.9"), uint16(1000+i)), newPending(t0))
	}
	p.Expire(t0.Add(time.Minute), 10*time.Second)
	if p.Len() != 0 {
		t.Fatalf("Len = %d after expiring everything, want 0", p.Len())
	}
}
