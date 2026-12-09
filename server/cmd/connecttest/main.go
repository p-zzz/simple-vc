// connecttest: scratch tool that plays a client through the entire handshake:
// HELLO -> CHALLENGE -> CONNECT -> ACCEPT -> FINISH -> WELCOME (or REJECT),
//
//	go run ./cmd/connecttest -password <server password> [-addr 127.0.0.1:24682] [-slow]
//
// The server must be running with enrollment on. Every run uses fresh random
// identities, so it adds a few friends ("ct-xxxxxx") to clients.txt; delete
// them afterwards and send SIGHUP (or restart) for a clean list.
//
// After the handshake checks it runs real session traffic: encrypted PING and
// PONG, ROSTER, VOICE between clients, BYE, packets the server must ignore, and
// a client whose address changes. With -slow it also waits out the 10 s idle
// timeout.
package main

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"flag"
	"fmt"
	"net"
	"os"
	"time"

	"github.com/flynn/noise"
	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/blake2b"
	"golang.org/x/crypto/chacha20poly1305"
)

const (
	typeHello     = 0x01
	typeChallenge = 0x02
	typeReject    = 0x04
	typeConnect   = 0x05
	typeAccept    = 0x06
	typeFinish    = 0x07
	typeWelcome   = 0x15

	modeConnect = 0
	modeEnroll  = 1

	msg2Len   = 96
	saltLen   = 16
	minHello  = 128
	protoVer  = 1
	prologue  = "svc-voice-1"
	readLimit = 500 * time.Millisecond
)

var reasonNames = map[byte]string{
	1: "bad_version",
	2: "server_full",
	3: "not_enrolled",
	4: "banned",
	5: "enrollment_closed",
	6: "bad_password",
	7: "bad_name",
	8: "too_many_attempts",
	9: "try_again",
}

var failed bool

func check(name string, ok bool, detail string) {
	if ok {
		fmt.Printf("PASS  %s\n", name)
		return
	}
	failed = true
	fmt.Printf("FAIL  %s: %s\n", name, detail)
}

func die(format string, args ...any) {
	fmt.Printf("ABORT "+format+"\n", args...)
	os.Exit(2)
}

// describe turns a reply into something readable for failure messages.
func describe(p []byte) string {
	switch {
	case len(p) == 0:
		return "no reply"
	case len(p) == 2 && p[0] == typeReject:
		return "REJECT " + reasonNames[p[1]]
	}
	return fmt.Sprintf("%x", p)
}

// exchange sends pkt and waits briefly for one reply. Result is nil on timeout.
func exchange(conn *net.UDPConn, pkt []byte) []byte {
	if _, err := conn.Write(pkt); err != nil {
		die("write: %v", err)
	}
	conn.SetReadDeadline(time.Now().Add(readLimit))
	buf := make([]byte, 2048)
	n, err := conn.Read(buf)
	if err != nil {
		if ne, ok := err.(net.Error); ok && ne.Timeout() {
			return nil
		}
		die("read: %v", err)
	}
	return buf[:n]
}

// exchangeAll sends pkt and collects every reply until it has been quiet for a moment.
// Use it where more than one datagram can come back (the server sends a ROSTER
// right after a WELCOME).
func exchangeAll(conn *net.UDPConn, pkt []byte) [][]byte {
	if _, err := conn.Write(pkt); err != nil {
		die("write: %v", err)
	}
	var out [][]byte
	buf := make([]byte, 2048)
	for {
		conn.SetReadDeadline(time.Now().Add(readLimit))
		n, err := conn.Read(buf)
		if err != nil {
			return out
		}
		out = append(out, bytes.Clone(buf[:n]))
	}
}

func helloPacket() []byte {
	p := make([]byte, minHello)
	p[0] = typeHello
	p[1] = protoVer
	return p
}

// parseChallenge: type | cookie_len | cookie | salt(16)
func parseChallenge(p []byte) (cookie []byte, salt []byte, ok bool) {
	if len(p) < 2 || p[0] != typeChallenge {
		return nil, nil, false
	}
	n := int(p[1])
	if len(p) != 2+n+saltLen {
		return nil, nil, false
	}
	return p[2 : 2+n], p[2+n:], true
}

// connectPacket: type | cookie_len | cookie | msg1(32)
func connectPacket(cookie, msg1 []byte) []byte {
	p := []byte{typeConnect, byte(len(cookie))}
	p = append(p, cookie...)
	return append(p, msg1...)
}

// password proofs

func deriveKpw(password string, salt []byte) []byte {
	return argon2.IDKey([]byte(password), salt, 2, 64*1024, 1, 32)
}

// proofOf is BLAKE2b-256(key = kpw, label || h).
func proofOf(kpw []byte, label string, h []byte) []byte {
	m, err := blake2b.New256(kpw)
	if err != nil {
		die("blake2b: %v", err)
	}
	m.Write([]byte(label))
	m.Write(h)
	return m.Sum(nil)
}

// session packets (section 6)

// openSession decrypts one server-to-client session packet:
// type(1) | id(2) | counter(8, big-endian) | ciphertext+tag.
// Nonce = 4 zero bytes || counter (little-endian). Associated data = the 11 header bytes.
func openSession(key [32]byte, pkt []byte) (typ byte, id uint16, counter uint64, plain []byte, err error) {
	if len(pkt) < 27 {
		return 0, 0, 0, nil, fmt.Errorf("packet too short (%d bytes)", len(pkt))
	}
	aead, err := chacha20poly1305.New(key[:])
	if err != nil {
		return 0, 0, 0, nil, err
	}
	typ = pkt[0]
	id = binary.BigEndian.Uint16(pkt[1:3])
	counter = binary.BigEndian.Uint64(pkt[3:11])
	var nonce [12]byte
	binary.LittleEndian.PutUint64(nonce[4:], counter)
	plain, err = aead.Open(nil, nonce[:], pkt[11:], pkt[:11])
	return typ, id, counter, plain, err
}

// one handshake attempt

type attempt struct {
	conn    *net.UDPConn
	hs      *noise.HandshakeState
	salt    []byte
	h2      []byte // handshake hash after message 2
	connect []byte // the CONNECT sent
	accept  []byte // the ACCEPT gotten
}

// begin runs HELLO -> CHALLENGE -> CONNECT -> ACCEPT and aborts if any of it fails.
func begin(addr string, static noise.DHKey) *attempt {
	raddr, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		die("%v", err)
	}
	conn, err := net.DialUDP("udp", nil, raddr)
	if err != nil {
		die("%v", err)
	}

	got := exchange(conn, helloPacket())
	cookie, salt, ok := parseChallenge(got)
	if !ok {
		die("HELLO did not get a well-formed CHALLENGE: %s", describe(got))
	}

	suite := noise.NewCipherSuite(noise.DH25519, noise.CipherChaChaPoly, noise.HashBLAKE2b)
	hs, err := noise.NewHandshakeState(noise.Config{
		CipherSuite:   suite,
		Pattern:       noise.HandshakeXX,
		Initiator:     true,
		StaticKeypair: static,
		Prologue:      []byte(prologue),
	})
	if err != nil {
		die("handshake state: %v", err)
	}
	msg1, _, _, err := hs.WriteMessage(nil, nil)
	if err != nil {
		die("write msg1: %v", err)
	}

	connect := connectPacket(cookie, msg1)
	accept := exchange(conn, connect)
	if len(accept) != 1+msg2Len || accept[0] != typeAccept {
		die("CONNECT did not get a 97-byte ACCEPT: %s", describe(accept))
	}
	if _, _, _, err := hs.ReadMessage(nil, accept[1:]); err != nil {
		die("Noise rejects message 2: %v", err)
	}
	return &attempt{
		conn:    conn,
		hs:      hs,
		salt:    bytes.Clone(salt),
		h2:      bytes.Clone(hs.ChannelBinding()),
		connect: connect,
		accept:  accept,
	}
}

type outcome struct {
	pkt     []byte   // the FINISH sent
	reply   []byte   // what came back (nil: nothing)
	h3      []byte   // handshake hash after message 3
	recvKey [32]byte // key for server-to-client session packets
	sendKey [32]byte // key for client-to-server session packets
}

// finish sends FINISH and returns whatever the server answers.
// Payload of message 3: mode | name_len | name | proof (only for mode 1).
func (a *attempt) finish(mode byte, name string, proof []byte) outcome {
	payload := []byte{mode, byte(len(name))}
	payload = append(payload, name...)
	if mode == modeEnroll {
		payload = append(payload, proof...)
	}
	msg3, cs1, cs2, err := a.hs.WriteMessage(nil, payload)
	if err != nil {
		die("write msg3: %v", err)
	}
	if cs1 == nil || cs2 == nil {
		die("no cipher states after message 3")
	}
	pkt := append([]byte{typeFinish}, msg3...)
	o := outcome{
		pkt:     pkt,
		h3:      bytes.Clone(a.hs.ChannelBinding()),
		recvKey: cs2.UnsafeKey(), // state 2 is server to client
		sendKey: cs1.UnsafeKey(), // state 1 is client to server
	}
	o.reply = exchange(a.conn, pkt)
	return o
}

// checks on the answer

func checkWelcome(label string, o outcome, wantProof bool, kpw []byte) {
	if len(o.reply) == 0 || o.reply[0] == typeReject {
		check(label+": WELCOME arrives", false, describe(o.reply))
		return
	}
	typ, id, counter, plain, err := openSession(o.recvKey, o.reply)
	if err != nil {
		check(label+": WELCOME decrypts", false, err.Error())
		return
	}
	check(label+": WELCOME decrypts", true, "")
	check(label+": type is WELCOME (0x15)", typ == typeWelcome, fmt.Sprintf("type %#x", typ))
	check(label+": header id is 0 (the server)", id == 0, fmt.Sprintf("id %d", id))
	check(label+": counter is 0", counter == 0, fmt.Sprintf("counter %d", counter))

	wantLen := 8
	if wantProof {
		wantLen = 40
	}
	if len(plain) != wantLen {
		check(label+": WELCOME payload length", false, fmt.Sprintf("got %d, want %d", len(plain), wantLen))
		return
	}
	assigned := binary.BigEndian.Uint16(plain[0:2])
	check(label+": assigned id is not 0", assigned != 0, "id 0 is the server")
	fmt.Printf("      assigned id %d, max_bitrate %d, max_clients %d, rooms %d\n",
		assigned, binary.BigEndian.Uint32(plain[2:6]), plain[6], plain[7])
	if wantProof {
		want := proofOf(kpw, "server", o.h3)
		check(label+": server proof matches", bytes.Equal(plain[8:], want),
			fmt.Sprintf("got %x, want %x", plain[8:], want))
	}
}

func expectReject(label string, reply []byte, want byte) {
	ok := len(reply) == 2 && reply[0] == typeReject && reply[1] == want
	check(label, ok, fmt.Sprintf("got %s, want REJECT %s", describe(reply), reasonNames[want]))
}

// connectEdgeCases pokes at CONNECT on a connection that has completed message 2.
func connectEdgeCases(a *attempt) {
	again := exchange(a.conn, a.connect)
	check("repeated CONNECT gets the identical ACCEPT", bytes.Equal(again, a.accept), describe(again))

	bad := bytes.Clone(a.connect)
	bad[2] ^= 0x01 // first cookie byte (the timestamp)
	got := exchange(a.conn, bad)
	_, _, isChallenge := parseChallenge(got)
	check("CONNECT with a bad cookie gets a fresh CHALLENGE", isChallenge, describe(got))

	got = exchange(a.conn, a.connect[:len(a.connect)-1])
	check("truncated CONNECT is dropped", got == nil, describe(got))

	got = exchange(a.conn, a.connect)
	check("server still answers the good CONNECT", bytes.Equal(got, a.accept), describe(got))
}

func randHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		die("random: %v", err)
	}
	return fmt.Sprintf("%x", b)
}

func main() {
	addr := flag.String("addr", "127.0.0.1:24682", "server address")
	password := flag.String("password", "", "server password (must match password in server.conf)")
	slow := flag.Bool("slow", false, "also test the idle timeout (takes about 15 s more)")
	flag.Parse()

	newKey := func() noise.DHKey {
		k, err := noise.DH25519.GenerateKeypair(rand.Reader)
		if err != nil {
			die("keypair: %v", err)
		}
		return k
	}

	name := "ct-" + randHex(3)
	static := newKey()

	fmt.Println("== enroll (mode 1) with a new key")
	a := begin(*addr, static)
	defer a.conn.Close()
	connectEdgeCases(a)
	kpw := deriveKpw(*password, a.salt)
	o := a.finish(modeEnroll, name, proofOf(kpw, "client", a.h2))
	checkWelcome("enroll", o, true, kpw)
	same := false
	replies := exchangeAll(a.conn, o.pkt)
	for _, r := range replies {
		if bytes.Equal(r, o.reply) {
			same = true
		}
	}
	check("repeated FINISH gets the identical WELCOME", same,
		fmt.Sprintf("%d packets came back, none identical to the first WELCOME", len(replies)))

	fmt.Println("== login (mode 0) with the same key, new connection")
	b := begin(*addr, static)
	defer b.conn.Close()
	o = b.finish(modeConnect, "", nil)
	checkWelcome("login", o, false, nil)

	fmt.Println("== login with a key that is not enrolled")
	c := begin(*addr, newKey())
	defer c.conn.Close()
	o = c.finish(modeConnect, "", nil)
	expectReject("unknown key gets REJECT not_enrolled", o.reply, 3)

	fmt.Println("== enroll with the wrong password")
	d := begin(*addr, newKey())
	defer d.conn.Close()
	wrong := deriveKpw(*password+"x", d.salt)
	o = d.finish(modeEnroll, "ct-"+randHex(3), proofOf(wrong, "client", d.h2))
	expectReject("wrong password gets REJECT bad_password", o.reply, 6)

	fmt.Println("== enroll with a name that is already taken")
	e := begin(*addr, newKey())
	defer e.conn.Close()
	kpwE := deriveKpw(*password, e.salt)
	o = e.finish(modeEnroll, name, proofOf(kpwE, "client", e.h2))
	expectReject("taken name gets REJECT bad_name", o.reply, 7)

	fmt.Println("== enroll with a name that has a newline in it")
	f := begin(*addr, newKey())
	defer f.conn.Close()
	kpwF := deriveKpw(*password, f.salt)
	o = f.finish(modeEnroll, "bad\nname", proofOf(kpwF, "client", f.h2))
	expectReject("name with a newline gets REJECT bad_name", o.reply, 7)

	fmt.Println("== enroll with a name that cannot be accepted")
	for _, tc := range []struct{ label, name string }{
		{"an empty name", ""},
		{"a name that is not UTF-8", "\xff\xfe"},
	} {
		x := begin(*addr, newKey())
		defer x.conn.Close()
		kx := deriveKpw(*password, x.salt)
		o = x.finish(modeEnroll, tc.name, proofOf(kx, "client", x.h2))
		expectReject(tc.label+" gets REJECT bad_name", o.reply, 7)
	}

	fmt.Println("== FINISH that should be dropped silently")
	g := begin(*addr, newKey())
	defer g.conn.Close()
	got := exchange(g.conn, []byte{typeFinish, 1, 2, 3})
	check("truncated FINISH gets no reply", got == nil, describe(got))

	raddr, err := net.ResolveUDPAddr("udp", *addr)
	if err != nil {
		die("%v", err)
	}
	h, err := net.DialUDP("udp", nil, raddr)
	if err != nil {
		die("%v", err)
	}
	defer h.Close()
	stray := append([]byte{typeFinish}, make([]byte, 80)...)
	got = exchange(h, stray)
	check("FINISH from an address with no handshake gets no reply", got == nil, describe(got))

	trafficTests(*addr, *password, *slow)

	if failed {
		os.Exit(1)
	}
	fmt.Println("all checks passed")
}

// --- session traffic -------------------------------------------------------

const (
	typeVoice  = 0x10
	typePing   = 0x11
	typePong   = 0x12
	typeBye    = 0x13
	typeRoster = 0x14

	quiet = 250 * time.Millisecond // how long a drain waits for more packets
)

// peer is one enrolled client with a live session.
type peer struct {
	conn    *net.UDPConn
	name    string
	id      uint16
	rooms   int      // number of rooms the server has (from WELCOME)
	sendKey [32]byte // client to server
	recvKey [32]byte // server to client
	sendCtr uint64   // our next counter (the first packet we send is 0)
	lastCtr uint64   // highest server counter seen (WELCOME was 0)
	badOpen int      // server packets that did not decrypt
	badCtr  int      // server packets whose counter did not increase
}

type packet struct {
	typ     byte
	id      uint16
	counter uint64
	plain   []byte
}

type rosterEntry struct {
	id   uint16
	room uint8
	name string
}

// join enrolls a brand-new client and returns it with its session set up.
func join(addr, password string) *peer {
	static, err := noise.DH25519.GenerateKeypair(rand.Reader)
	if err != nil {
		die("keypair: %v", err)
	}
	name := "ct-" + randHex(3)
	a := begin(addr, static)
	kpw := deriveKpw(password, a.salt)
	o := a.finish(modeEnroll, name, proofOf(kpw, "client", a.h2))
	if len(o.reply) == 0 || o.reply[0] == typeReject {
		die("join %s: %s", name, describe(o.reply))
	}
	typ, _, counter, plain, err := openSession(o.recvKey, o.reply)
	if err != nil || typ != typeWelcome || len(plain) < 8 {
		die("join %s: bad WELCOME (type %#x, %d bytes, err %v)", name, typ, len(plain), err)
	}
	return &peer{
		conn:    a.conn,
		name:    name,
		id:      binary.BigEndian.Uint16(plain[0:2]),
		rooms:   int(plain[7]),
		sendKey: o.sendKey,
		recvKey: o.recvKey,
		lastCtr: counter,
	}
}

// build seals one client-to-server packet: type | id | counter | ciphertext+tag.
// Nonce = 4 zero bytes || counter (little-endian). Associated data = the header.
func (p *peer) build(typ byte, id uint16, payload []byte) []byte {
	aead, err := chacha20poly1305.New(p.sendKey[:])
	if err != nil {
		die("aead: %v", err)
	}
	hdr := make([]byte, 11)
	hdr[0] = typ
	binary.BigEndian.PutUint16(hdr[1:3], id)
	binary.BigEndian.PutUint64(hdr[3:11], p.sendCtr)
	var nonce [12]byte
	binary.LittleEndian.PutUint64(nonce[4:], p.sendCtr)
	p.sendCtr++
	return aead.Seal(bytes.Clone(hdr), nonce[:], payload, hdr)
}

func (p *peer) send(typ byte, payload []byte) {
	if _, err := p.conn.Write(p.build(typ, p.id, payload)); err != nil {
		die("write: %v", err)
	}
}

// drain reads from conn until it has been quiet for a moment, opening every
// packet with this client's receive key.
func (p *peer) drain(conn *net.UDPConn) []packet {
	var out []packet
	buf := make([]byte, 2048)
	for {
		conn.SetReadDeadline(time.Now().Add(quiet))
		n, err := conn.Read(buf)
		if err != nil {
			return out
		}
		typ, id, counter, plain, err := openSession(p.recvKey, buf[:n])
		if err != nil {
			p.badOpen++
			continue
		}
		if counter <= p.lastCtr {
			p.badCtr++
		} else {
			p.lastCtr = counter
		}
		out = append(out, packet{typ: typ, id: id, counter: counter, plain: bytes.Clone(plain)})
	}
}

func only(pp []packet, typ byte) []packet {
	var out []packet
	for _, p := range pp {
		if p.typ == typ {
			out = append(out, p)
		}
	}
	return out
}

// PING payload: token u32 | room u8
func pingPayload(token uint32, room uint8) []byte {
	p := make([]byte, 5)
	binary.BigEndian.PutUint32(p[0:4], token)
	p[4] = room
	return p
}

func tokenBytes(token uint32) []byte {
	b := make([]byte, 4)
	binary.BigEndian.PutUint32(b, token)
	return b
}

// parseRoster decodes: count u8, then per entry id u16 | room u8 | name_len u8 | name.
func parseRoster(p []byte) ([]rosterEntry, bool) {
	if len(p) < 1 {
		return nil, false
	}
	count, pos := int(p[0]), 1
	var out []rosterEntry
	for i := 0; i < count; i++ {
		if len(p)-pos < 4 {
			return nil, false
		}
		nl := int(p[pos+3])
		if len(p)-(pos+4) < nl {
			return nil, false
		}
		out = append(out, rosterEntry{
			id:   binary.BigEndian.Uint16(p[pos : pos+2]),
			room: p[pos+2],
			name: string(p[pos+4 : pos+4+nl]),
		})
		pos += 4 + nl
	}
	return out, pos == len(p)
}

// lastRoster returns the newest ROSTER among pp.
func lastRoster(pp []packet) ([]rosterEntry, bool) {
	rr := only(pp, typeRoster)
	if len(rr) == 0 {
		return nil, false
	}
	return parseRoster(rr[len(rr)-1].plain)
}

func rosterHas(r []rosterEntry, p *peer, room uint8) bool {
	for _, e := range r {
		if e.id == p.id && e.room == room && e.name == p.name {
			return true
		}
	}
	return false
}

func rosterLists(r []rosterEntry, id uint16) bool {
	for _, e := range r {
		if e.id == id {
			return true
		}
	}
	return false
}

func dialUDP(addr string) *net.UDPConn {
	raddr, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		die("%v", err)
	}
	conn, err := net.DialUDP("udp", nil, raddr)
	if err != nil {
		die("%v", err)
	}
	return conn
}

func trafficTests(addr, password string, slow bool) {
	var all []*peer
	newPeer := func() *peer {
		p := join(addr, password)
		all = append(all, p)
		return p
	}

	fmt.Println("== session traffic: PING, PONG and ROSTER")
	a, b, c := newPeer(), newPeer(), newPeer()
	fmt.Printf("      ids: a=%d b=%d c=%d, the server has %d rooms\n", a.id, b.id, c.id, a.rooms)
	if a.rooms < 4 {
		die("these checks use rooms 1 to 3: set rooms = 4 (or more) in server.conf")
	}

	// a and b go to room 1, c to room 2
	a.send(typePing, pingPayload(0xA0A0A0A0, 1))
	b.send(typePing, pingPayload(0xB0B0B0B0, 1))
	c.send(typePing, pingPayload(0xC0C0C0C0, 2))
	got := map[*peer][]packet{a: a.drain(a.conn), b: b.drain(b.conn), c: c.drain(c.conn)}

	for _, x := range []struct {
		p     *peer
		token uint32
	}{{a, 0xA0A0A0A0}, {b, 0xB0B0B0B0}, {c, 0xC0C0C0C0}} {
		pongs := only(got[x.p], typePong)
		check("ping from "+x.p.name+" gets exactly one PONG", len(pongs) == 1, fmt.Sprintf("got %d", len(pongs)))
		if len(pongs) == 1 {
			check(x.p.name+": PONG carries our token", bytes.Equal(pongs[0].plain, tokenBytes(x.token)),
				fmt.Sprintf("got %x", pongs[0].plain))
			check(x.p.name+": PONG header id is 0 (the server)", pongs[0].id == 0, fmt.Sprintf("id %d", pongs[0].id))
		}
	}

	r, ok := lastRoster(got[b])
	check("b gets a well-formed ROSTER", ok, "no ROSTER, or it does not parse")
	if ok {
		check("ROSTER lists a in room 1 with the stored name", rosterHas(r, a, 1), fmt.Sprintf("%+v", r))
		check("ROSTER lists b in room 1", rosterHas(r, b, 1), fmt.Sprintf("%+v", r))
		check("ROSTER lists c in room 2", rosterHas(r, c, 2), fmt.Sprintf("%+v", r))
	}

	c.send(typePing, pingPayload(0xC1C1C1C1, uint8(c.rooms))) // the first room that does not exist
	check("a PING for a room that does not exist is still answered (it is the keepalive)",
		len(only(c.drain(c.conn), typePong)) == 1, "no PONG")

	fmt.Println("== VOICE")
	voice := []byte{0x12, 0x34, 0x00, 0xDE, 0xAD, 0xBE, 0xEF}
	a.send(typeVoice, voice)
	vb := only(b.drain(b.conn), typeVoice)
	va := only(a.drain(a.conn), typeVoice)
	vc := only(c.drain(c.conn), typeVoice)
	check("b (same room) gets exactly one VOICE", len(vb) == 1, fmt.Sprintf("got %d", len(vb)))
	if len(vb) == 1 {
		check("the copy carries the speaker's id", vb[0].id == a.id, fmt.Sprintf("id %d, want %d", vb[0].id, a.id))
		check("the payload is unchanged", bytes.Equal(vb[0].plain, voice), fmt.Sprintf("got %x", vb[0].plain))
	}
	check("the speaker hears no echo", len(va) == 0, fmt.Sprintf("got %d", len(va)))
	check("c (another room) hears nothing", len(vc) == 0, fmt.Sprintf("got %d", len(vc)))

	fmt.Println("== packets the server must ignore")
	pkt := a.build(typePing, a.id, pingPayload(1, 1))
	a.conn.Write(pkt)
	a.conn.Write(pkt)
	check("a replayed packet is answered once", len(only(a.drain(a.conn), typePong)) == 1, "expected exactly one PONG")

	bad := a.build(typePing, a.id, pingPayload(2, 1))
	bad[len(bad)-1] ^= 0x01
	a.conn.Write(bad)
	check("a damaged tag gets no answer", len(only(a.drain(a.conn), typePong)) == 0, "got a PONG")

	rewritten := a.build(typePing, a.id, pingPayload(3, 1))
	rewritten[0] = typeBye // the header is authenticated: this must fail, not remove a
	a.conn.Write(rewritten)
	a.conn.Write(a.build(typePing, 0xFFFF, pingPayload(4, 1))) // an id nobody has
	a.conn.Write([]byte{typePing, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0})
	check("a PING rewritten as BYE, an unknown id and a short datagram get no answer",
		len(only(a.drain(a.conn), typePong)) == 0, "got a PONG")

	a.send(typePing, pingPayload(5, 1))
	check("a still works after all that", len(only(a.drain(a.conn), typePong)) == 1, "no PONG")

	fmt.Println("== the client's address changes (NAT rebinding)")
	attacker := dialUDP(addr)
	defer attacker.Close()
	forged := a.build(typePing, a.id, pingPayload(6, 1))
	forged[len(forged)-1] ^= 0x01
	attacker.Write(forged)
	check("a forged packet from another address does not hijack the client",
		len(only(a.drain(attacker), typePong)) == 0, "the attacker got a PONG")

	moved := dialUDP(addr)
	defer moved.Close()
	moved.Write(a.build(typePing, a.id, pingPayload(7, 1)))
	check("a valid packet from a new address gets its PONG there",
		len(only(a.drain(moved), typePong)) == 1, "no PONG at the new address")
	check("and nothing more arrives at the old address",
		len(only(a.drain(a.conn), typePong)) == 0, "the old address still got a PONG")
	a.conn.Close()
	a.conn = moved

	a.send(typeVoice, voice)
	check("VOICE from the new address still reaches b", len(only(b.drain(b.conn), typeVoice)) == 1, "b got no VOICE")

	fmt.Println("== BYE")
	d, e := newPeer(), newPeer()
	d.send(typePing, pingPayload(8, 3))
	e.send(typePing, pingPayload(9, 3))
	d.drain(d.conn)
	e.drain(e.conn)
	e.send(typeBye, nil)
	rd, ok := lastRoster(d.drain(d.conn))
	check("d gets a ROSTER after the BYE", ok, "no ROSTER")
	if ok {
		check("the ROSTER no longer lists e", !rosterLists(rd, e.id), fmt.Sprintf("%+v", rd))
		check("the ROSTER still lists d", rosterLists(rd, d.id), fmt.Sprintf("%+v", rd))
	}
	e.send(typePing, pingPayload(10, 3))
	check("a client that said BYE gets no PONG", len(only(e.drain(e.conn), typePong)) == 0, "got a PONG")
	d.send(typeVoice, voice)
	check("and receives no VOICE", len(only(e.drain(e.conn), typeVoice)) == 0, "got VOICE")

	if slow {
		fmt.Println("== idle timeout (takes about 15 s)")
		g, f := newPeer(), newPeer()
		for i := 0; i < 4; i++ { // g keeps talking, f stays silent
			time.Sleep(3 * time.Second)
			g.send(typePing, pingPayload(uint32(100+i), 0))
		}
		time.Sleep(time.Second)
		f.send(typePing, pingPayload(200, 0))
		check("a client silent for over 10 s is dropped: its PING gets no PONG",
			len(only(f.drain(f.conn), typePong)) == 0, "got a PONG")
		rg, ok := lastRoster(g.drain(g.conn))
		check("the active client gets a ROSTER", ok, "no ROSTER")
		if ok {
			check("the ROSTER no longer lists the silent one", !rosterLists(rg, f.id), fmt.Sprintf("%+v", rg))
			check("the ROSTER still lists the active one", rosterLists(rg, g.id), fmt.Sprintf("%+v", rg))
		}
	}

	badOpen, badCtr := 0, 0
	for _, p := range all {
		badOpen += p.badOpen
		badCtr += p.badCtr
		p.conn.Close()
	}
	check("every packet the server sent could be decrypted", badOpen == 0, fmt.Sprintf("%d did not", badOpen))
	check("the server's counters only ever went up", badCtr == 0, fmt.Sprintf("%d did not", badCtr))
}
