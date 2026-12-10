package relay

import (
	"net/netip"
	"time"

	"github.com/flynn/noise"
)

type pendingHandshake struct {
	hs      *noise.HandshakeState
	msg1    []byte
	reply   []byte // ACCEPT
	h2      []byte // handshake hash after msg2 for client proof
	welcome []byte // non-nil means FINISH succeeded
	created time.Time
}

type pendingTable struct {
	m map[netip.AddrPort]*pendingHandshake
}

func newPendingTable() *pendingTable {
	return &pendingTable{m: make(map[netip.AddrPort]*pendingHandshake)}
}

func (p *pendingTable) Get(addr netip.AddrPort) (*pendingHandshake, bool) {
	ph, ok := p.m[addr]
	return ph, ok
}

func (p *pendingTable) Put(addr netip.AddrPort, ph *pendingHandshake) {
	p.m[addr] = ph
}

func (p *pendingTable) Remove(addr netip.AddrPort) {
	delete(p.m, addr)
}

func (p *pendingTable) Expire(now time.Time, maxAge time.Duration) {
	for addr, ph := range p.m {
		if now.Sub(ph.created) > maxAge {
			p.Remove(addr)
		}
	}
}

// Returns how many pending handshakes come from the same IP as addr.
func (p *pendingTable) CountIP(addr netip.AddrPort) int {
	n := 0
	for key, ph := range p.m {
		if ph.welcome == nil && limitKey(key.Addr()) == limitKey(addr.Addr()) {
			n++
		}
	}
	return n
}

// Reports whether a CONNECT from addr must be refused because
// the pending table is at one of its limits.
func (p *pendingTable) Full(addr netip.AddrPort) bool {
	if _, replacing := p.m[addr]; replacing {
		return false
	}
	return len(p.m) >= maxPending || p.CountIP(addr) >= maxPendingPerIP
}

func (p *pendingTable) Len() int {
	return len(p.m)
}
