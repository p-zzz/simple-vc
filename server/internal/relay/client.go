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
	key         [32]byte
	lastSeen    time.Time
	sendCounter uint64
}
