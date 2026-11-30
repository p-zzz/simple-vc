// pingtest: throwaway tool that sends hand-built PING packets to the relay
// and prints whatever comes back (PONG and ROSTER). Not part of the server.
//
//	go run ./cmd/pingtest [room] [bye]
//
// With "bye" as the second argument it also sends a BYE after the pings
package main

import (
	"encoding/binary"
	"fmt"
	"log"
	"net"
	"os"
	"strconv"
	"time"
)

const (
	typePing   = 0x11
	typePong   = 0x12
	typeBye    = 0x13
	typeRoster = 0x14
	headerLen  = 11 // type(1) + id(2) + counter(8)
	tagLen     = 16 // dummy for now
)

func main() {
	room := byte(3)
	if len(os.Args) > 1 {
		r, err := strconv.Atoi(os.Args[1])
		if err != nil || r < 0 || r > 255 {
			log.Fatal("room must be 0..255")
		}
		room = byte(r)
	}

	conn, err := net.Dial("udp", "127.0.0.1:24682")
	if err != nil {
		log.Fatal(err)
	}
	defer conn.Close()

	// Two pings from the same socket (same source address): the server should
	// create one client. Reply counters count up per packet the server sends.
	for i := uint64(0); i < 2; i++ {
		pkt := make([]byte, headerLen+5+tagLen)
		pkt[0] = typePing
		binary.BigEndian.PutUint16(pkt[1:3], 0)            // id: none assigned yet
		binary.BigEndian.PutUint64(pkt[3:11], i)           // our send counter
		binary.BigEndian.PutUint32(pkt[11:15], 0xAABBCCDD) // PING token
		pkt[15] = room                                     // PING room
		// pkt[16:]

		fmt.Printf("-> sent PING #%d (%d bytes, room %d)\n", i, len(pkt), room)
		if _, err := conn.Write(pkt); err != nil {
			log.Fatal(err)
		}
		readAll(conn)
	}

	if len(os.Args) > 2 && os.Args[2] == "bye" {
		pkt := make([]byte, headerLen+tagLen)
		pkt[0] = typeBye
		binary.BigEndian.PutUint16(pkt[1:3], 0)
		binary.BigEndian.PutUint64(pkt[3:11], 2)

		fmt.Printf("-> sent BYE (%d bytes)\n", len(pkt))
		if _, err := conn.Write(pkt); err != nil {
			log.Fatal(err)
		}
	}
}

// readAll prints every packet that arrives within 500 ms of the last one.
func readAll(conn net.Conn) {
	buf := make([]byte, 1500)
	for {
		conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		n, err := conn.Read(buf)
		if err != nil {
			return // timeout
		}
		if n < headerLen+tagLen {
			fmt.Printf("<- short packet (%d bytes): %x\n", n, buf[:n])
			continue
		}
		typ := buf[0]
		fmt.Printf("<- %d bytes: type=0x%02X id=%d counter=%d\n",
			n, typ,
			binary.BigEndian.Uint16(buf[1:3]),
			binary.BigEndian.Uint64(buf[3:11]))
		payload := buf[headerLen : n-tagLen]
		switch typ {
		case typePong:
			fmt.Printf("   PONG token=%X\n", payload)
		case typeRoster:
			printRoster(payload)
		default:
			fmt.Printf("   payload=%X\n", payload)
		}
	}
}

// printRoster decodes: count(1) then per entry id(2) room(1) name_len(1) name.
func printRoster(p []byte) {
	if len(p) < 1 {
		fmt.Println("   ROSTER: empty payload")
		return
	}
	count := int(p[0])
	pos := 1
	fmt.Printf("   ROSTER: %d entries\n", count)
	for i := 0; i < count; i++ {
		if len(p)-pos < 4 {
			fmt.Println("   ROSTER: truncated entry header")
			return
		}
		id := binary.BigEndian.Uint16(p[pos : pos+2])
		room := p[pos+2]
		nl := int(p[pos+3])
		if len(p)-(pos+4) < nl {
			fmt.Println("   ROSTER: truncated name")
			return
		}
		name := p[pos+4 : pos+4+nl]
		fmt.Printf("     id=%d room=%d name=%q\n", id, room, name)
		pos += 4 + nl
	}
	if pos != len(p) {
		fmt.Printf("   ROSTER: %d trailing bytes\n", len(p)-pos)
	}
}
