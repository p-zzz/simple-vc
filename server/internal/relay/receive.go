package relay

import (
	"encoding/binary"
	"log"
	"time"
	"voip-server/internal/proto"
)

func (s *Server) handleSession(in Inbound) {
	if len(in.Data) < 27 {
		return
	}
	id := binary.BigEndian.Uint16(in.Data[1:3])
	c, ok := s.table.GetByID(id)
	if !ok {
		return
	}

	plain, err := c.sess.Open(nil, in.Data)
	if err != nil {
		return
	}

	if in.From != c.Addr {
		s.table.Move(c, in.From)
	}
	s.table.Touch(c, time.Now())

	switch proto.Type(in.Data[0]) {
	case proto.TypePing:
		ping, err := proto.ParsePing(plain)
		if err != nil {
			log.Printf("error parsing ping from %s: %v", in.From, err)
			return
		}
		if ping.Room != c.Room && ping.Room < uint8(s.cfg.Rooms) {
			c.Room = ping.Room
			s.rosterDirty = true
		}
		pong := proto.Pong{Token: ping.Token}
		s.send(c, proto.TypePong, 0, proto.AppendPong(nil, pong))

	case proto.TypeVoice:
		_, err = proto.ParseVoice(plain)
		if err != nil {
			log.Printf("error parsing voice from %s: %v", c.Addr, err)
			return
		}

		for _, other := range s.table.InRoom(c.Room) {
			if other == c {
				continue
			}
			s.send(other, proto.TypeVoice, c.ID, plain)
		}

	case proto.TypeBye:
		err = proto.ParseBye(plain)
		if err != nil {
			log.Printf("error parsing bye from %s: %v", c.Addr, err)
			return
		}
		log.Printf("client %d (%s) said BYE", c.ID, c.Name)
		s.table.Remove(c.Addr)
		s.rosterDirty = true
	}
}
