package relay

import (
	"errors"
	"net/netip"
	"time"
)

type Table struct {
	clients map[netip.AddrPort]*Client
}

var ErrIDsFull = errors.New("no IDs left")

func NewTable() *Table {
	return &Table{clients: make(map[netip.AddrPort]*Client)}
}

// assumes address is new
func (t *Table) Add(addr netip.AddrPort, name string, room uint8) (*Client, error) {
	for id := uint16(1); id != 0; id++ {
		taken := false
		for _, c := range t.clients {
			if c.ID == id {
				taken = true
				break
			}
		}
		if taken {
			continue
		}
		cl := &Client{
			Addr:     addr,
			ID:       id,
			Room:     room,
			Name:     name,
			lastSeen: time.Now(),
		}
		t.clients[addr] = cl
		return cl, nil
	}
	return nil, ErrIDsFull
}

// Re-files c under a new address.
func (t *Table) Move(c *Client, to netip.AddrPort) {
	delete(t.clients, c.Addr)
	delete(t.clients, to) // in case a stale entry was using this address
	c.Addr = to
	t.clients[to] = c
}

func (t *Table) Get(addr netip.AddrPort) (*Client, bool) {
	c, ok := t.clients[addr]
	return c, ok
}

func (t *Table) GetByID(id uint16) (*Client, bool) {
	for _, c := range t.clients {
		if id == c.ID {
			return c, true
		}
	}
	return &Client{}, false
}

func (t *Table) Remove(addr netip.AddrPort) {
	delete(t.clients, addr)
}

func (t *Table) Touch(c *Client, now time.Time) {
	c.lastSeen = now
}

func (t *Table) Expire(now time.Time, timeout time.Duration) []*Client {
	var cc []*Client
	for _, c := range t.clients {
		if now.Sub(c.lastSeen) > timeout {
			cc = append(cc, c)
			t.Remove(c.Addr)
		}
	}
	return cc
}

func (t *Table) Len() int {
	return len(t.clients)
}

func (t *Table) All() []*Client {
	out := make([]*Client, 0, t.Len())
	for _, c := range t.clients {
		out = append(out, c)
	}
	return out
}

func (t *Table) InRoom(room uint8) []*Client {
	out := make([]*Client, 0, t.Len())
	for _, c := range t.clients {
		if c.Room == room {
			out = append(out, c)
		}
	}
	return out
}
