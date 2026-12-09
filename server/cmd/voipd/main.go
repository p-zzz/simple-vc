package main

import (
	"context"
	"flag"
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
	cfgPath := flag.String("config", "server.conf", "path to the config file")
	flag.Parse()

	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGHUP)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	defer signal.Stop(ch)

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		log.Fatalf("config %s: %v", *cfgPath, err)
	}
	log.Printf("config %s", *cfgPath)
	// weak password warning
	if len(cfg.Password) < 8 {
		log.Printf("warning: the server password is short or empty")
	}

	st, err := store.Open(cfg.ClientsFile)
	if err != nil {
		log.Fatalf("clients file %s: %v", cfg.ClientsFile, err)
	}
	static, err := store.LoadOrCreateKey(cfg.KeyFile)
	if err != nil {
		log.Fatalf("key file %s: %v", cfg.KeyFile, err)
	}
	log.Printf("server public key: %x", static.Public)

	laddr, err := net.ResolveUDPAddr("udp", cfg.Listen)
	if err != nil {
		log.Fatalf("listen address %q: %v", cfg.Listen, err)
	}
	conn, err := net.ListenUDP("udp", laddr)
	if err != nil {
		log.Fatal(err)
	}
	defer conn.Close()
	log.Printf("listening on %s", conn.LocalAddr())

	s, err := relay.NewServer(conn, cfg, st, static)
	if err != nil {
		log.Fatalf("server: %v", err)
	}

	go func() {
		<-ctx.Done()
		log.Print("shutting down")
		conn.Close()
	}()
	go func() {
		for range ch {
			s.RequestReload()
		}
	}()
	s.Run()
}
