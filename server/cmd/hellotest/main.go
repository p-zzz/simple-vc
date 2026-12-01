// hellotest: scratch tool that checks the HELLO / CHALLENGE / REJECT exchange.
//
//	go run ./cmd/hellotest [addr]      (default 127.0.0.1:24682)
package main

import (
	"fmt"
	"net"
	"os"
	"time"
)

const (
	typeHello     = 0x01
	typeChallenge = 0x02
	typeReject    = 0x04

	reasonBadVersion = 0x01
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

func hello(version byte, size int) []byte {
	p := make([]byte, size)
	if size > 0 {
		p[0] = typeHello
	}
	if size > 1 {
		p[1] = version
	}
	return p
}

// exchange sends pkt and waits briefly for one reply. got is nil on timeout.
func exchange(conn *net.UDPConn, pkt []byte) (got []byte, err error) {
	if _, err = conn.Write(pkt); err != nil {
		return nil, err
	}
	conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	buf := make([]byte, 2048)
	n, err := conn.Read(buf)
	if err != nil {
		if ne, ok := err.(net.Error); ok && ne.Timeout() {
			return nil, nil
		}
		return nil, err
	}
	return buf[:n], nil
}

func main() {
	addr := "127.0.0.1:24682"
	if len(os.Args) > 1 {
		addr = os.Args[1]
	}
	raddr, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		fmt.Println(err)
		os.Exit(2)
	}
	conn, err := net.DialUDP("udp", nil, raddr)
	if err != nil {
		fmt.Println(err)
		os.Exit(2)
	}
	defer conn.Close()

	// 1. A valid HELLO gets a CHALLENGE: type | cookie_len | cookie | salt(16)
	got, err := exchange(conn, hello(1, 128))
	if err != nil {
		fmt.Println("socket error:", err)
		os.Exit(2)
	}
	switch {
	case got == nil:
		check("valid HELLO gets CHALLENGE", false, "no reply (timeout)")
	case got[0] != typeChallenge:
		check("valid HELLO gets CHALLENGE", false, fmt.Sprintf("type 0x%02x, bytes %x", got[0], got))
	default:
		n := int(got[1])
		check("CHALLENGE has exact length 2+cookie_len+16", len(got) == 2+n+16,
			fmt.Sprintf("len %d, cookie_len %d", len(got), n))
		check("CHALLENGE is smaller than 128 (no amplification)", len(got) < 128, fmt.Sprintf("len %d", len(got)))
		check("cookie_len is 20", n == 20, fmt.Sprintf("cookie_len %d", n))
		fmt.Printf("      challenge: %x\n", got)
	}

	// 2. Too short
	got, _ = exchange(conn, hello(1, 127))
	check("127-byte HELLO is dropped", got == nil, fmt.Sprintf("got %x", got))

	// 3. Unknown version: REJECT(bad_version) = 04 01
	got, _ = exchange(conn, hello(2, 128))
	check("version 2 gets REJECT(bad_version)",
		len(got) == 2 && got[0] == typeReject && got[1] == reasonBadVersion,
		fmt.Sprintf("got %x", got))

	// 4. Empty datagram must not crash the server...
	got, _ = exchange(conn, []byte{})
	check("empty datagram is dropped", got == nil, fmt.Sprintf("got %x", got))

	// 5. ...so a normal HELLO still works afterwards.
	got, _ = exchange(conn, hello(1, 128))
	check("server still answers after the empty datagram",
		len(got) > 0 && got[0] == typeChallenge, fmt.Sprintf("got %x", got))

	if failed {
		os.Exit(1)
	}
}
