package relay

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"
)

func newRunServer(t *testing.T, queue int) *Server {
	t.Helper()
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return &Server{
		conn:    conn,
		table:   NewTable(),
		in:      make(chan Inbound, queue),
		pending: newPendingTable(),
		limiter: newAttemptLimiter(),
		reload:  make(chan struct{}, 1),
	}
}

func waitDone(t *testing.T, done <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatalf("%s did not return in time", what)
	}
}

func TestRunReturnsAfterCancel(t *testing.T) {
	s := newRunServer(t, 256)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.Run(ctx)
	}()
	time.Sleep(20 * time.Millisecond) // let both loops start
	cancel()
	waitDone(t, done, "Run")
}

func TestRunClosesTheSocket(t *testing.T) {
	s := newRunServer(t, 256)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.Run(ctx)
	}()
	cancel()
	waitDone(t, done, "Run")
	_, err := s.conn.WriteToUDPAddrPort([]byte{1}, netip.MustParseAddrPort("127.0.0.1:9"))
	if !errors.Is(err, net.ErrClosed) {
		t.Fatalf("socket still open after Run returned, err = %v", err)
	}
}

// The reader is stuck handing a packet to a full queue, and nobody is
// reading the queue. Cancelling must still get it out.
func TestReadLoopStopsWhileBlockedOnFullQueue(t *testing.T) {
	s := newRunServer(t, 1)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.readLoop(ctx)
	}()

	c, err := net.DialUDP("udp", nil, s.conn.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	for i := 0; i < 3; i++ {
		if _, err := c.Write([]byte{0x00}); err != nil {
			t.Fatal(err)
		}
	}
	deadline := time.Now().Add(time.Second)
	for len(s.in) < cap(s.in) {
		if time.Now().After(deadline) {
			t.Fatal("the queue never filled")
		}
		time.Sleep(time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond) // reader is now blocked on the second packet

	cancel() // note: the socket is NOT closed here
	waitDone(t, done, "readLoop")
}

func TestRequestReloadNeverBlocks(t *testing.T) {
	s := &Server{reload: make(chan struct{}, 1)}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 10; i++ {
			s.RequestReload()
		}
	}()
	waitDone(t, done, "RequestReload")
	if len(s.reload) != 1 {
		t.Fatalf("queued reloads = %d, want 1", len(s.reload))
	}
}
