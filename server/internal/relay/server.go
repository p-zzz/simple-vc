package relay

import (
	"fmt"
	"net"
	"net/netip"
	"voip-server/internal/proto"
)

type Inbound struct {
	Data []byte
	From netip.AddrPort
}

type Server struct {
	conn  *net.UDPConn
	table *Table
	in    chan Inbound
}

func NewServer(conn *net.UDPConn) *Server {
	return &Server{conn: conn, table: NewTable(), in: make(chan Inbound, 256)}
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
	for msg := range s.in {
		fmt.Println(len(msg.Data), "bytes from", msg.From)
	}
}

func (s *Server) Run() {
	go s.readLoop()
	s.loop()
}
