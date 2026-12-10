package relay

import (
	"net/netip"
	"testing"
)

func newTestPending() *pendingTable {
	return &pendingTable{m: make(map[netip.AddrPort]*pendingHandshake)}
}

func put(p *pendingTable, addr string) netip.AddrPort {
	a := netip.MustParseAddrPort(addr)
	p.Put(a, &pendingHandshake{})
	return a
}

func TestCountIPEmpty(t *testing.T) {
	p := newTestPending()
	if n := p.CountIP(netip.MustParseAddrPort("10.0.0.1:5000")); n != 0 {
		t.Fatalf("got %d, want 0", n)
	}
}

func TestCountIPIgnoresPort(t *testing.T) {
	p := newTestPending()
	put(p, "10.0.0.1:5000")
	put(p, "10.0.0.1:5001")
	put(p, "10.0.0.1:5002")
	if n := p.CountIP(netip.MustParseAddrPort("10.0.0.1:9999")); n != 3 {
		t.Fatalf("got %d, want 3", n)
	}
}

func TestCountIPSeparatesDifferentIPs(t *testing.T) {
	p := newTestPending()
	put(p, "10.0.0.1:5000")
	put(p, "10.0.0.2:5000")
	if n := p.CountIP(netip.MustParseAddrPort("10.0.0.1:5000")); n != 1 {
		t.Fatalf("got %d, want 1", n)
	}
}

func TestCountIPTreats4In6AsTheSameIP(t *testing.T) {
	p := newTestPending()
	put(p, "[::ffff:10.0.0.1]:5000")
	put(p, "10.0.0.1:5001")
	if n := p.CountIP(netip.MustParseAddrPort("10.0.0.1:5002")); n != 2 {
		t.Fatalf("got %d, want 2 (4-in-6 and plain form are one IP)", n)
	}
	if n := p.CountIP(netip.MustParseAddrPort("[::ffff:10.0.0.1]:5002")); n != 2 {
		t.Fatalf("got %d, want 2 when asking in 4-in-6 form", n)
	}
}

// IPv6 counts per /64, like the bad-proof limiter: one host can pick any
// address in its /64, so counting single addresses would not cap it.
func TestCountIPv6PerSlash64(t *testing.T) {
	p := newTestPending()
	put(p, "[2001:db8:1:2::1]:5000")
	put(p, "[2001:db8:1:2::1]:5001")
	put(p, "[2001:db8:1:2:ffff::9]:5000")
	put(p, "[2001:db8:1:3::1]:5000") // another /64
	if n := p.CountIP(netip.MustParseAddrPort("[2001:db8:1:2::1]:6000")); n != 3 {
		t.Fatalf("got %d, want 3", n)
	}
}

func TestFullAtPerIPLimitIPv6(t *testing.T) {
	p := newTestPending()
	for i := 0; i < maxPendingPerIP; i++ {
		put(p, netip.AddrPortFrom(netip.MustParseAddr("2001:db8::1"), uint16(5000+i)).String())
	}
	if !p.Full(netip.MustParseAddrPort("[2001:db8::2]:6000")) {
		t.Fatal("a new address in a /64 at its limit must be refused")
	}
}

func TestFullUnderPerIPLimit(t *testing.T) {
	p := newTestPending()
	for i := 0; i < maxPendingPerIP-1; i++ {
		put(p, netip.AddrPortFrom(netip.MustParseAddr("10.0.0.1"), uint16(5000+i)).String())
	}
	if p.Full(netip.MustParseAddrPort("10.0.0.1:6000")) {
		t.Fatal("one below the per-IP limit must still be accepted")
	}
}

func TestFullAtPerIPLimit(t *testing.T) {
	p := newTestPending()
	for i := 0; i < maxPendingPerIP; i++ {
		put(p, netip.AddrPortFrom(netip.MustParseAddr("10.0.0.1"), uint16(5000+i)).String())
	}
	if !p.Full(netip.MustParseAddrPort("10.0.0.1:6000")) {
		t.Fatal("a new port from an IP at its limit must be refused")
	}
}

func TestFullOtherIPUnaffectedByPerIPLimit(t *testing.T) {
	p := newTestPending()
	for i := 0; i < maxPendingPerIP; i++ {
		put(p, netip.AddrPortFrom(netip.MustParseAddr("10.0.0.1"), uint16(5000+i)).String())
	}
	if p.Full(netip.MustParseAddrPort("10.0.0.2:5000")) {
		t.Fatal("another IP must not be affected")
	}
}

func TestFullReplacementAtPerIPLimitIsAccepted(t *testing.T) {
	p := newTestPending()
	var first netip.AddrPort
	for i := 0; i < maxPendingPerIP; i++ {
		a := put(p, netip.AddrPortFrom(netip.MustParseAddr("10.0.0.1"), uint16(5000+i)).String())
		if i == 0 {
			first = a
		}
	}
	if p.Full(first) {
		t.Fatal("an address that already has an entry replaces it, it must not be refused")
	}
}

func fillTotal(p *pendingTable, n int) netip.AddrPort {
	var first netip.AddrPort
	for i := 0; i < n; i++ {
		a := netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 1, byte(i >> 8), byte(i)}), 5000)
		p.Put(a, &pendingHandshake{})
		if i == 0 {
			first = a
		}
	}
	return first
}

func TestFullAtTotalLimit(t *testing.T) {
	p := newTestPending()
	fillTotal(p, maxPending)
	if !p.Full(netip.MustParseAddrPort("192.168.1.1:5000")) {
		t.Fatal("a new address must be refused when the table is full")
	}
}

func TestFullOneUnderTotalLimit(t *testing.T) {
	p := newTestPending()
	fillTotal(p, maxPending-1)
	if p.Full(netip.MustParseAddrPort("192.168.1.1:5000")) {
		t.Fatal("one below the total limit must still be accepted")
	}
}

func TestFullReplacementAtTotalLimitIsAccepted(t *testing.T) {
	p := newTestPending()
	first := fillTotal(p, maxPending)
	if p.Full(first) {
		t.Fatal("replacing an existing entry must work even when the table is full")
	}
}

func TestCountIPIgnoresFinishedHandshakes(t *testing.T) {
	p := newTestPending()
	for i := 0; i < maxPendingPerIP; i++ {
		a := netip.AddrPortFrom(netip.MustParseAddr("10.0.0.1"), uint16(5000+i))
		p.Put(a, &pendingHandshake{welcome: []byte{1}})
	}
	addr := netip.MustParseAddrPort("10.0.0.1:9999")
	if n := p.CountIP(addr); n != 0 {
		t.Fatalf("got %d, want 0: finished handshakes must not count", n)
	}
	if p.Full(addr) {
		t.Fatal("finished handshakes must not block a new one")
	}
}

func TestFullCountsOnlyUnfinishedHandshakes(t *testing.T) {
	p := newTestPending()
	for i := 0; i < maxPendingPerIP-1; i++ {
		a := netip.AddrPortFrom(netip.MustParseAddr("10.0.0.1"), uint16(5000+i))
		p.Put(a, &pendingHandshake{}) // still in progress
	}
	for i := 0; i < 10; i++ {
		a := netip.AddrPortFrom(netip.MustParseAddr("10.0.0.1"), uint16(6000+i))
		p.Put(a, &pendingHandshake{welcome: []byte{1}}) // finished
	}
	addr := netip.MustParseAddrPort("10.0.0.1:9999")
	if p.Full(addr) {
		t.Fatal("one below the limit of unfinished handshakes must be accepted")
	}
	p.Put(netip.MustParseAddrPort("10.0.0.1:7000"), &pendingHandshake{})
	if !p.Full(addr) {
		t.Fatal("at the limit of unfinished handshakes it must be refused")
	}
}
