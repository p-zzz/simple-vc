package main

import (
	"context"
	"log"
	"net"
	"os"
	"os/signal"
	"syscall"

	"voip-server/internal/config"
	"voip-server/internal/relay"
	"voip-server/internal/store"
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

	// TODO: replace with real config
	cfg, _ := config.Load("")
	st, _ := store.Open(cfg.ClientsFile)
	static, _ := store.LoadOrCreateKey(cfg.KeyFile)

	s, _ := relay.NewServer(conn, cfg, st, static)
	go func() {
		<-ctx.Done()
		log.Print("shutting down")
		conn.Close()
	}()
	s.Run()
}
