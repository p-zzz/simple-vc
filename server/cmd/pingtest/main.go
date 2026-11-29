package main

import (
	"encoding/binary"
	"fmt"
	"log"
	"net"
	"time"
)

const (
	typePing  = 0x11
	headerLen = 11
	tagLen    = 16 // dummy for now
)

func main() {
	conn, err := net.Dial("udp", "127.0.0.1:24682")
	if err != nil {
		log.Fatal(err)
	}
	defer conn.Close()

	// Two pings from the same socket
	for i := uint64(0); i < 2; i++ {
		pkt := make([]byte, headerLen+5+tagLen)
		pkt[0] = typePing
		binary.BigEndian.PutUint16(pkt[1:3], 0)
		binary.BigEndian.PutUint64(pkt[3:11], i)
		binary.BigEndian.PutUint32(pkt[11:15], 0xAABBCCDD)
		pkt[15] = 3
		// pkt[16:] dummy tag

		fmt.Printf("-> sent PING #%d (%d bytes)\n", i, len(pkt))
		if _, err := conn.Write(pkt); err != nil {
			log.Fatal(err)
		}

		buf := make([]byte, 1500)
		conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, err := conn.Read(buf)
		if err != nil {
			fmt.Println("<- no reply:", err)
			continue
		}
		if n < headerLen+tagLen {
			fmt.Printf("<- short reply (%d bytes): %x\n", n, buf[:n])
			continue
		}
		fmt.Printf("<- %d bytes: type=0x%02X id=%d counter=%d\n",
			n, buf[0],
			binary.BigEndian.Uint16(buf[1:3]),
			binary.BigEndian.Uint64(buf[3:11]))
		fmt.Printf("   payload=%X  tag=%X\n", buf[headerLen:n-tagLen], buf[n-tagLen:n])
	}
}
