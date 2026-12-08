// connecttest: scratch tool that plays a client through the entire handshake:
// HELLO -> CHALLENGE -> CONNECT -> ACCEPT -> FINISH -> WELCOME (or REJECT),
//
//	go run ./cmd/connecttest -password <server password> [-addr 127.0.0.1:24682]
//
// The server must be running with enrollment on. Every run uses fresh random
// identities, so it adds a few friends ("ct-xxxxxx") to clients.txt; delete
// them afterwards and send SIGHUP (or restart) for a clean list.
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
	fmt.Printf("      salt %x\n      h2   %x\n", a.salt, a.h2)
	defer a.conn.Close()
	connectEdgeCases(a)
	kpw := deriveKpw(*password, a.salt)
	o := a.finish(modeEnroll, name, proofOf(kpw, "client", a.h2))
	checkWelcome("enroll", o, true, kpw)
	again := exchange(a.conn, o.pkt)
	check("repeated FINISH gets the identical WELCOME", len(again) > 0 && bytes.Equal(again, o.reply), describe(again))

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

	if failed {
		os.Exit(1)
	}
	fmt.Println("all checks passed")
}
