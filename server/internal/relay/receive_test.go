package relay

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"net"
	"net/netip"
	"testing"
	"time"

	"voip-server/internal/config"
	"voip-server/internal/proto"
	"voip-server/internal/session"
)

// peer is a fake client: a UDP socket that the server sends to, plus the
// client's side of the session crypto (the mirror image of the server's).
type peer struct {
	conn *net.UDPConn
	addr netip.AddrPort
	sess *session.Session // the client's side
	c    *Client          // the server's record of this client
}

func listenLoopback(t *testing.T) (*net.UDPConn, netip.AddrPort) {
	t.Helper()
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	a := conn.LocalAddr().(*net.UDPAddr).AddrPort()
	return conn, netip.AddrPortFrom(a.Addr().Unmap(), a.Port())
}

func newTestRelay(t *testing.T) *Server {
	t.Helper()
	conn, _ := listenLoopback(t)
	return &Server{
		conn:  conn,
		table: NewTable(),
		cfg:   config.Config{Rooms: 4, MaxClients: 8},
	}
}

func randKey(t *testing.T) [32]byte {
	t.Helper()
	var k [32]byte
	if _, err := rand.Read(k[:]); err != nil {
		t.Fatal(err)
	}
	return k
}

// addPeer puts a client with real session keys into the server's table.
func addPeer(t *testing.T, s *Server, name string, room uint8) *peer {
	t.Helper()
	conn, addr := listenLoopback(t)
	up, down := randKey(t), randKey(t) // client to server, server to client
	serverSide, err := session.New(down, up)
	if err != nil {
		t.Fatal(err)
	}
	clientSide, err := session.New(up, down)
	if err != nil {
		t.Fatal(err)
	}
	c, err := s.table.Add(addr, name, room)
	if err != nil {
		t.Fatal(err)
	}
	c.sess = serverSide
	return &peer{conn: conn, addr: addr, sess: clientSide, c: c}
}

// packet seals a session packet from this client, with the id the server gave it.
func (p *peer) packet(t *testing.T, typ proto.Type, payload []byte) []byte {
	t.Helper()
	return p.packetWithID(t, typ, p.c.ID, payload)
}

func (p *peer) packetWithID(t *testing.T, typ proto.Type, id uint16, payload []byte) []byte {
	t.Helper()
	pkt, err := p.sess.Seal(nil, typ, id, payload)
	if err != nil {
		t.Fatal(err)
	}
	return pkt
}

func deliver(s *Server, pkt []byte, from netip.AddrPort) {
	s.handleSession(Inbound{Data: pkt, From: from})
}

// recvOn reads one packet from conn and opens it with this client's keys.
// ok is false if nothing arrives within a short time.
func (p *peer) recvOn(t *testing.T, conn *net.UDPConn) (typ proto.Type, id uint16, plain []byte, ok bool) {
	t.Helper()
	buf := make([]byte, 2048)
	conn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	n, err := conn.Read(buf)
	if err != nil {
		return 0, 0, nil, false
	}
	plain, err = p.sess.Open(nil, buf[:n])
	if err != nil {
		t.Fatalf("the server sent a packet this client cannot open: %v", err)
	}
	return proto.Type(buf[0]), binary.BigEndian.Uint16(buf[1:3]), plain, true
}

func (p *peer) recv(t *testing.T) (proto.Type, uint16, []byte, bool) {
	t.Helper()
	return p.recvOn(t, p.conn)
}

func (p *peer) expectSilence(t *testing.T, why string) {
	t.Helper()
	if typ, _, _, ok := p.recv(t); ok {
		t.Errorf("%s: got an unexpected packet of type %#x", why, byte(typ))
	}
}

// PING payload: token u32 | room u8
func pingPayload(token uint32, room uint8) []byte {
	p := make([]byte, 5)
	binary.BigEndian.PutUint32(p[0:4], token)
	p[4] = room
	return p
}

// VOICE payload: frame_seq u16 | flags u8 | opus bytes
var voicePayload = []byte{0x12, 0x34, 0x00, 0xDE, 0xAD, 0xBE, 0xEF}

func TestPingGetsPong(t *testing.T) {
	s := newTestRelay(t)
	p := addPeer(t, s, "alice", 1)

	for i, token := range []uint32{0xAABBCCDD, 0x01020304} {
		deliver(s, p.packet(t, proto.TypePing, pingPayload(token, 1)), p.addr)
		typ, id, plain, ok := p.recv(t)
		if !ok {
			t.Fatalf("ping %d: no PONG", i)
		}
		if typ != proto.TypePong {
			t.Errorf("ping %d: got type %#x, want PONG", i, byte(typ))
		}
		if id != 0 {
			t.Errorf("ping %d: header id = %d, want 0 (the server)", i, id)
		}
		want := make([]byte, 4)
		binary.BigEndian.PutUint32(want, token)
		if !bytes.Equal(plain, want) {
			t.Errorf("ping %d: PONG payload %x, want the token %x", i, plain, want)
		}
	}
}

func TestPingRoomChange(t *testing.T) {
	s := newTestRelay(t) // 4 rooms: 0..3
	p := addPeer(t, s, "alice", 1)

	// a valid change is applied, and the roster is marked dirty
	deliver(s, p.packet(t, proto.TypePing, pingPayload(1, 2)), p.addr)
	if _, _, _, ok := p.recv(t); !ok {
		t.Fatal("no PONG after a room change")
	}
	if p.c.Room != 2 {
		t.Errorf("room = %d, want 2", p.c.Room)
	}
	if !s.rosterDirty {
		t.Error("the roster was not marked dirty")
	}

	// a room that does not exist is ignored, but the PONG still comes
	s.rosterDirty = false
	deliver(s, p.packet(t, proto.TypePing, pingPayload(2, 9)), p.addr)
	if _, _, _, ok := p.recv(t); !ok {
		t.Error("a bad room number must not stop the PONG (it is also the keepalive)")
	}
	if p.c.Room != 2 {
		t.Errorf("room = %d, want it unchanged (2)", p.c.Room)
	}
	if s.rosterDirty {
		t.Error("the roster was marked dirty for a change that did not happen")
	}

	// the same room again changes nothing
	deliver(s, p.packet(t, proto.TypePing, pingPayload(3, 2)), p.addr)
	p.recv(t)
	if s.rosterDirty {
		t.Error("the roster was marked dirty although the room did not change")
	}
}

func TestUnknownIDIsDropped(t *testing.T) {
	s := newTestRelay(t)
	p := addPeer(t, s, "alice", 1)
	deliver(s, p.packetWithID(t, proto.TypePing, 999, pingPayload(1, 1)), p.addr)
	p.expectSilence(t, "unknown id")
	if s.table.Len() != 1 {
		t.Errorf("Len = %d: an unknown id must not create a client", s.table.Len())
	}
}

func TestWrongKeyIsDropped(t *testing.T) {
	s := newTestRelay(t)
	p := addPeer(t, s, "alice", 1)

	// an attacker who knows the id but not the key
	up, down := randKey(t), randKey(t)
	attacker, err := session.New(up, down)
	if err != nil {
		t.Fatal(err)
	}
	pkt, err := attacker.Seal(nil, proto.TypePing, p.c.ID, pingPayload(1, 3))
	if err != nil {
		t.Fatal(err)
	}
	other := netip.MustParseAddrPort("127.0.0.1:9")
	deliver(s, pkt, other)

	p.expectSilence(t, "wrong key")
	if p.c.Addr != p.addr || p.c.Room != 1 {
		t.Error("a packet that failed authentication changed the client")
	}
	if _, ok := s.table.Get(other); ok {
		t.Error("the attacker's address was added")
	}
}

func TestTamperedPacketDoesNotMoveClient(t *testing.T) {
	s := newTestRelay(t)
	p := addPeer(t, s, "alice", 1)
	pkt := p.packet(t, proto.TypePing, pingPayload(1, 1))
	pkt[len(pkt)-1] ^= 0x01 // damage the tag

	other := netip.MustParseAddrPort("127.0.0.1:9")
	deliver(s, pkt, other)

	p.expectSilence(t, "bad tag")
	if p.c.Addr != p.addr {
		t.Error("the client's address changed before the packet was authenticated")
	}
	if got, ok := s.table.Get(p.addr); !ok || got != p.c {
		t.Error("the client is no longer under its own address")
	}
}

func TestTamperedHeaderIsDropped(t *testing.T) {
	// turning a PING into a BYE must fail because the header is
	// authenticated data
	s := newTestRelay(t)
	p := addPeer(t, s, "alice", 1)
	pkt := p.packet(t, proto.TypePing, pingPayload(1, 1))
	pkt[0] = byte(proto.TypeBye)
	deliver(s, pkt, p.addr)
	if _, ok := s.table.Get(p.addr); !ok {
		t.Error("a PING rewritten as a BYE removed the client")
	}
}

func TestReplayIsDropped(t *testing.T) {
	s := newTestRelay(t)
	p := addPeer(t, s, "alice", 1)
	pkt := p.packet(t, proto.TypePing, pingPayload(1, 1))

	deliver(s, pkt, p.addr)
	if _, _, _, ok := p.recv(t); !ok {
		t.Fatal("the first copy got no PONG")
	}
	deliver(s, pkt, p.addr) // exact copy
	p.expectSilence(t, "replayed packet")
}

func TestAddressMovesAfterAuthentication(t *testing.T) {
	s := newTestRelay(t)
	p := addPeer(t, s, "alice", 1)
	moved, movedAddr := listenLoopback(t) // the client's new network

	deliver(s, p.packet(t, proto.TypePing, pingPayload(7, 1)), movedAddr)

	// the PONG goes to the new address
	if typ, _, _, ok := p.recvOn(t, moved); !ok || typ != proto.TypePong {
		t.Fatal("no PONG at the new address")
	}
	p.expectSilence(t, "old address")
	if p.c.Addr != movedAddr {
		t.Errorf("c.Addr = %v, want %v", p.c.Addr, movedAddr)
	}
	if _, ok := s.table.Get(p.addr); ok {
		t.Error("the old address still finds the client")
	}
	if got, ok := s.table.Get(movedAddr); !ok || got != p.c {
		t.Error("the new address does not find the same client")
	}
	if s.table.Len() != 1 {
		t.Errorf("Len = %d, want 1", s.table.Len())
	}
}

func TestServerOnlyTypesFromAClientAreDropped(t *testing.T) {
	s := newTestRelay(t)
	p := addPeer(t, s, "alice", 1)
	for _, typ := range []proto.Type{proto.TypePong, proto.TypeWelcome, proto.TypeRoster} {
		deliver(s, p.packet(t, typ, []byte{1, 2, 3, 4}), p.addr)
		p.expectSilence(t, "a server-only packet type")
	}
	if _, ok := s.table.Get(p.addr); !ok {
		t.Error("the client was removed")
	}
}

func TestVoiceIsRelayedWithTheSpeakersID(t *testing.T) {
	s := newTestRelay(t)
	a := addPeer(t, s, "a", 1)
	b := addPeer(t, s, "b", 1)
	c := addPeer(t, s, "c", 2) // another room

	deliver(s, a.packet(t, proto.TypeVoice, voicePayload), a.addr)

	typ, id, plain, ok := b.recv(t)
	if !ok {
		t.Fatal("b (same room) got nothing")
	}
	if typ != proto.TypeVoice {
		t.Errorf("type = %#x, want VOICE", byte(typ))
	}
	if id != a.c.ID {
		t.Errorf("header id = %d, want the speaker's id %d", id, a.c.ID)
	}
	if !bytes.Equal(plain, voicePayload) {
		t.Errorf("payload = %x, want %x", plain, voicePayload)
	}
	b.expectSilence(t, "b should get exactly one copy")
	a.expectSilence(t, "the speaker hears no echo")
	c.expectSilence(t, "another room")
}

func TestVoiceIsSealedPerRecipient(t *testing.T) {
	// b and c have different keys, so one must not be able to open the other's copy
	s := newTestRelay(t)
	a := addPeer(t, s, "a", 1)
	b := addPeer(t, s, "b", 1)
	c := addPeer(t, s, "c", 1)

	deliver(s, a.packet(t, proto.TypeVoice, voicePayload), a.addr)

	for _, p := range []*peer{b, c} {
		if _, id, plain, ok := p.recv(t); !ok || id != a.c.ID || !bytes.Equal(plain, voicePayload) {
			t.Errorf("%s did not get a correct copy", p.c.Name)
		}
	}
}

func TestByeRemovesTheClient(t *testing.T) {
	s := newTestRelay(t)
	a := addPeer(t, s, "a", 1)
	b := addPeer(t, s, "b", 1)

	deliver(s, b.packet(t, proto.TypeBye, nil), b.addr)

	if _, ok := s.table.Get(b.addr); ok {
		t.Error("b is still in the table after BYE")
	}
	if _, ok := s.table.GetByID(b.c.ID); ok {
		t.Error("b is still reachable by id after BYE")
	}
	if !s.rosterDirty {
		t.Error("the roster was not marked dirty")
	}
	if _, ok := s.table.Get(a.addr); !ok {
		t.Error("a was removed too")
	}
}

func TestByeAfterAddressChange(t *testing.T) {
	// BYE from a new address must remove the client under its CURRENT address
	s := newTestRelay(t)
	p := addPeer(t, s, "a", 1)
	_, movedAddr := listenLoopback(t)

	deliver(s, p.packet(t, proto.TypeBye, nil), movedAddr)

	if s.table.Len() != 0 {
		t.Errorf("Len = %d, want 0", s.table.Len())
	}
}
