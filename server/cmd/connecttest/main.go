// connecttest: scratch tool that plays the client through
// HELLO -> CHALLENGE -> CONNECT -> ACCEPT, then pokes at the edge cases.
//
//	go run ./cmd/connecttest [addr]      (default 127.0.0.1:24682)
package main

import (
	"bytes"
	"crypto/rand"
	"fmt"
	"net"
	"os"
	"time"

	"github.com/flynn/noise"
)

const (
	typeHello     = 0x01
	typeChallenge = 0x02
	typeConnect   = 0x05
	typeAccept    = 0x06

	msg1Len   = 32
	msg2Len   = 96
	saltLen   = 16
	minHello  = 128
	protoVer  = 1
	prologue  = "svc-voice-1"
	readLimit = 500 * time.Millisecond
)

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

// exchange sends pkt and waits briefly for one reply. got is nil on timeout.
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

func main() {
	addr := "127.0.0.1:24682"
	if len(os.Args) > 1 {
		addr = os.Args[1]
	}
	raddr, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		die("%v", err)
	}
	conn, err := net.DialUDP("udp", nil, raddr)
	if err != nil {
		die("%v", err)
	}
	defer conn.Close()

	// HELLO -> CHALLENGE
	got := exchange(conn, helloPacket())
	cookie, salt, ok := parseChallenge(got)
	if !ok {
		check("HELLO gets a well-formed CHALLENGE", false, fmt.Sprintf("got %x", got))
		os.Exit(1)
	}
	check("HELLO gets a well-formed CHALLENGE", true, "")
	fmt.Printf("      cookie %x\n      salt   %x\n", cookie, salt)

	// Noise client side, message 1
	suite := noise.NewCipherSuite(noise.DH25519, noise.CipherChaChaPoly, noise.HashBLAKE2b)
	static, err := noise.DH25519.GenerateKeypair(rand.Reader)
	if err != nil {
		die("keypair: %v", err)
	}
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
	check("msg1 is 32 bytes", len(msg1) == msg1Len, fmt.Sprintf("len %d", len(msg1)))

	// CONNECT -> ACCEPT
	connect := connectPacket(cookie, msg1)
	accept := exchange(conn, connect)
	if len(accept) == 0 || accept[0] != typeAccept {
		check("CONNECT gets ACCEPT", false, fmt.Sprintf("got %d bytes: %x", len(accept), accept))
		os.Exit(1)
	}
	check("ACCEPT is 1+96 bytes", len(accept) == 1+msg2Len, fmt.Sprintf("len %d", len(accept)))

	payload, _, _, err := hs.ReadMessage(nil, accept[1:])
	check("Noise accepts message 2 (server key decrypts, DHs agree)", err == nil, fmt.Sprint(err))
	check("message 2 payload is empty", len(payload) == 0, fmt.Sprintf("%x", payload))
	if err == nil {
		fmt.Printf("      server static key: %x\n", hs.PeerStatic())
		fmt.Printf("      handshake hash h2: %x\n", hs.ChannelBinding())
	}

	// retransmit: same CONNECT again must give byte-identical ACCEPT
	again := exchange(conn, connect)
	check("repeated CONNECT gets the identical ACCEPT", bytes.Equal(again, accept),
		fmt.Sprintf("got %x", again))

	// bad cookie: must get a fresh CHALLENGE, not an ACCEPT
	bad := bytes.Clone(connect)
	bad[2] ^= 0x01 // first cookie byte (the timestamp)
	got = exchange(conn, bad)
	_, _, isChallenge := parseChallenge(got)
	check("CONNECT with a bad cookie gets a fresh CHALLENGE", isChallenge, fmt.Sprintf("got %x", got))

	// truncated CONNECT: dropped silently
	got = exchange(conn, connect[:len(connect)-1])
	check("truncated CONNECT is dropped", got == nil, fmt.Sprintf("got %x", got))

	// the server must still work after all that
	got = exchange(conn, connect)
	check("server still answers the good CONNECT", bytes.Equal(got, accept), fmt.Sprintf("got %x", got))

	if failed {
		os.Exit(1)
	}
}
