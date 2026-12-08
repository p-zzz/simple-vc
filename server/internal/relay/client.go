package relay

import (
	"net/netip"
	"time"
	"voip-server/internal/session"
)

type Client struct {
	Addr     netip.AddrPort
	ID       uint16
	Room     uint8
	Name     string
	key      [32]byte
	sess     *session.Session
	lastSeen time.Time
	//sendCounter uint64	// no longer needed
}
