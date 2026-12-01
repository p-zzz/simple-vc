package relay

import (
	"cmp"
	"crypto/rand"
	"errors"
	"log"
	"net"
	"net/netip"
	"slices"
	"time"
	"voip-server/internal/proto"
)

const (
	expireEvery   = 1 * time.Second
	rosterEvery   = 5 * time.Second
	clientTimeout = 10 * time.Second
	maxClients    = proto.MaxRosterClients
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
	cookies     *CookieMaker
	salt        [16]byte
}

func NewServer(conn *net.UDPConn) *Server {
	c, _ := NewCookieMaker()
	s := [16]byte{}
	rand.Read(s[:])
	return &Server{conn: conn, table: NewTable(), in: make(chan Inbound, 256), rosterDirty: false, cookies: c, salt: s}
}

// TODO: real AEAD Open. Dummy: just strips the tag, authenticates nothing.
func (s *Server) open(h proto.Header, data []byte) ([]byte, error) {
	return data[:len(data)-proto.TagLen], nil
}

func (s *Server) sendRaw(addr netip.AddrPort, data []byte) {
	_, err := s.conn.WriteToUDPAddrPort(data, addr)
	if err != nil {
		log.Println(err)
	}
}

func (s *Server) handleHandshake(in Inbound) {
	// FIX: you got it wrong, outer check belongs in handle
	if in.Data[0] < 0x10 {
		switch proto.Type(in.Data[0]) {
		case proto.TypeHello:
			v, err := proto.ParseHello(in.Data)
			if err != nil {
				return // drop silently
			}
			var out []byte
			if v != 1 {
				out = proto.AppendReject(nil, proto.BadVersion)
			} else {
				out, err = proto.AppendChallenge(nil, s.cookies.Make(in.From, time.Now()), s.salt)
				if err != nil {
					log.Printf("error appending challenge: %v", err)
					return
				}
			}
			s.sendRaw(in.From, out)
			// Next: CONNECT
		}
	}
}

func (s *Server) send(c *Client, t proto.Type, speakerID uint16, payload []byte) {
	h := proto.Header{
		Type:    t,
		ID:      speakerID,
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

func (s *Server) broadcastRoster() {
	cc := s.table.All()
	if len(cc) == 0 {
		s.rosterDirty = false
		return
	}
	slices.SortFunc(cc, func(a, b *Client) int {
		return cmp.Compare(a.ID, b.ID)
	})
	entries := make([]proto.RosterEntry, 0, len(cc))
	for _, c := range cc {
		e := proto.RosterEntry{
			ID:   c.ID,
			Room: c.Room,
			Name: c.Name,
		}
		entries = append(entries, e)
	}
	payload, err := proto.AppendRoster(nil, entries)
	if err != nil {
		log.Printf("error appending roster: %v", err)
		return
	}
	for _, c := range cc {
		s.send(c, proto.TypeRoster, 0, payload)
	}
	s.rosterDirty = false
}

func (s *Server) handle(msg Inbound) {
	if len(msg.Data) == 0 {
		log.Printf("empty packet")
		return
	}
	h, data, err := proto.ParseHeader(msg.Data)
	if err != nil {
		log.Printf("packet dropped from %s", msg.From)
		return
	}
	switch h.Type {
	case proto.TypeVoice:
		c, ok := s.table.Get(msg.From)
		if !ok {
			return
		}
		data, err = s.open(h, data)
		if err != nil {
			log.Printf("error opening payload from %s: %v", msg.From, err)
			return
		}

		_, err = proto.ParseVoice(data)
		if err != nil {
			log.Printf("error parsing voice from %s: %v", msg.From, err)
			return
		}
		s.table.Touch(c, time.Now())

		for _, other := range s.table.InRoom(c.Room) {
			if other == c {
				continue
			}
			s.send(other, proto.TypeVoice, c.ID, data)
		}

	case proto.TypePing:
		c, ok := s.table.Get(msg.From)
		data, err := s.open(h, data)
		if err != nil {
			log.Printf("error opening payload from %s: %v", msg.From, err)
			return
		}

		ping, err := proto.ParsePing(data)
		if err != nil {
			log.Printf("error parsing ping from %s: %v", msg.From, err)
			return
		}

		if !ok {
			// TODO: remove for release, and replace with WELCOME policy later
			if s.table.Len() >= maxClients {
				log.Print("max client limit reached")
				return
			}
			c, err = s.table.Add(msg.From, "unknown", 0)
			if err != nil {
				log.Printf("error adding client %s", msg.From)
				return
			}
			s.rosterDirty = true
		}
		s.table.Touch(c, time.Now())

		if c.Room != ping.Room {
			c.Room = ping.Room
			s.rosterDirty = true
		}
		pong := proto.Pong{Token: ping.Token}
		s.send(c, proto.TypePong, 0, proto.AppendPong(nil, pong))

	case proto.TypeBye:
		c, ok := s.table.Get(msg.From)
		if !ok {
			return
		}
		data, err = s.open(h, data)
		if err != nil {
			log.Printf("error opening payload from %s: %v", msg.From, err)
			return
		}
		err = proto.ParseBye(data)
		if err != nil {
			log.Printf("error parsing bye from %s: %v", msg.From, err)
			return
		}
		s.table.Remove(msg.From)
		s.rosterDirty = true
		log.Printf("client %d (%s) said BYE", c.ID, c.Name)
	}
}

func (s *Server) readLoop() {
	defer close(s.in)
	buf := make([]byte, proto.MaxDatagram+1)
	for {
		n, addr, err := s.conn.ReadFromUDPAddrPort(buf)
		addr = netip.AddrPortFrom(addr.Addr().Unmap(), addr.Port())
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			log.Printf("read error: %v", err)
			continue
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
			s.broadcastRoster()
		}
		if s.rosterDirty {
			s.broadcastRoster()
		}
	}
}

func (s *Server) Run() {
	go s.readLoop()
	s.loop()
}
