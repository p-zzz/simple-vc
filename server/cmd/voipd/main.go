package main

import (
	"log"
	"net"

	"voip-server/internal/relay"
)

func main() {
	conn, err := net.ListenUDP("udp", &net.UDPAddr{Port: 24682})
	if err != nil {
		log.Fatal(err)
	}
	defer conn.Close()
	log.Printf("listening on %s", conn.LocalAddr())

	s := relay.NewServer(conn)
	s.Run()
}
