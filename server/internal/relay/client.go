package relay

import (
	"net/netip"
	"time"
)

type Client struct {
	Addr        netip.AddrPort
	ID          uint16
	Room        uint8
	Name        string
	lastSeen    time.Time
	sendCounter uint64
}
