package relay

import (
	"log"
	"net"
	"net/netip"
	"time"
	"voip-server/internal/proto"
)

const (
	expireEvery   = 1 * time.Second
	rosterEvery   = 5 * time.Second
	clientTimeout = 10 * time.Second
)

type Inbound struct {
	Data []byte
	From netip.AddrPort
}

type Server struct {
	conn        *net.UDPConn
	table       *Table
	in          chan Inbound
	rosterDirty bool
}

func NewServer(conn *net.UDPConn) *Server {
	return &Server{conn: conn, table: NewTable(), in: make(chan Inbound, 256)}
}

// TODO: real AEAD Open. Dummy: just strips the tag, authenticates nothing.
func (s *Server) open(h proto.Header, data []byte) ([]byte, error) {
	return data[:len(data)-proto.TagLen], nil
}

func (s *Server) send(c *Client, t proto.Type, payload []byte) {
	h := proto.Header{
		Type:    t,
		ID:      0,
		Counter: c.sendCounter,
	}
	c.sendCounter++
	buf := make([]byte, proto.HeaderLen, proto.HeaderLen+len(payload)+proto.TagLen)
	proto.PutHeader(buf, h)
	buf = append(buf, payload...)

	// TODO: real seal
	buf = append(buf, make([]byte, proto.TagLen)...)
	if len(buf) > proto.MaxDatagram {
		log.Printf("err: too many bites (%d, max=%d)", len(buf), proto.MaxDatagram)
		return
	}
	if _, err := s.conn.WriteToUDPAddrPort(buf, c.Addr); err != nil {
		log.Printf("send to %s: %v", c.Addr, err)
	}
}

func (s *Server) handle(msg Inbound) {
	h, data, err := proto.ParseHeader(msg.Data)
	if err != nil {
		log.Printf("packet dropped from %s", msg.From)
		return
	}
	switch h.Type {
	//case proto.TypeVoice:
	case proto.TypePing:
		c, ok := s.table.Get(msg.From)
		if !ok {
			// TODO: remove for release
			c, err = s.table.Add(msg.From, "unknown", 0)
			if err != nil {
				log.Printf("error adding client %s", msg.From)
				return
			}
		}
		s.table.Touch(c, time.Now())
		data, _ = s.open(h, data)
		ping, err := proto.ParsePing(data)
		if err != nil {
			log.Print("error parsing ping from %s: %v", msg.From, err)
			return
		}
		c.Room = ping.Room
		pong := proto.Pong{Token: ping.Token}
		s.send(c, proto.TypePong, proto.AppendPong(nil, pong))
	}
}

func (s *Server) readLoop() {
	defer close(s.in)
	buf := make([]byte, proto.MaxDatagram+1)
	for {
		n, addr, err := s.conn.ReadFromUDPAddrPort(buf)
		addr = netip.AddrPortFrom(addr.Addr().Unmap(), addr.Port())
		if err != nil {
			// TODO: distinguish ErrClosed from rest
			return
		}
		pkt := make([]byte, n)
		copy(pkt, buf[:n])
		s.in <- Inbound{Data: pkt, From: addr}
	}
}

func (s *Server) loop() {
	expire := time.NewTicker(expireEvery)
	roster := time.NewTicker(rosterEvery)
	defer expire.Stop()
	defer roster.Stop()
	for {
		select {
		case msg, ok := <-s.in:
			if !ok {
				return
			}
			s.handle(msg)
		case <-expire.C:
			expired := s.table.Expire(time.Now(), clientTimeout)
			for _, c := range expired {
				log.Printf("client %d (%s) timed out", c.ID, c.Name)
			}
			if len(expired) > 0 {
				s.rosterDirty = true
			}
		case <-roster.C:
			// TODO: broadcast roster
		}
	}
}

func (s *Server) Run() {
	go s.readLoop()
	s.loop()
}
