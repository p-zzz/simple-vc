package main

import (
	"context"
	"log"
	"net"
	"os"
	"os/signal"
	"syscall"

	"voip-server/internal/relay"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	conn, err := net.ListenUDP("udp", &net.UDPAddr{Port: 24682})
	if err != nil {
		log.Fatal(err)
	}
	defer conn.Close()
	log.Printf("listening on %s", conn.LocalAddr())

	s := relay.NewServer(conn)
	go func() {
		<-ctx.Done()
		log.Print("shutting down")
		conn.Close()
	}()
	s.Run()
}
