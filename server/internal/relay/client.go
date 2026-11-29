package relay

import (
	"errors"
	"net/netip"
	"time"
)

type Client struct {
	Addr     netip.AddrPort
	ID       uint16
	Room     uint8
	Name     string
	lastSeen time.Time
}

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
