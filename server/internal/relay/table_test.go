package relay

import (
	"fmt"
	"net/netip"
	"testing"
	"time"
)

func TestAddAssignsSequentialIDs(t *testing.T) {
	tbl := NewTable()
	for i := 1; i <= 3; i++ {
		addr := netip.MustParseAddrPort(fmt.Sprintf("127.0.0.1:%d", 1000+i))
		c, err := tbl.Add(addr, "x", 0)
		if err != nil {
			t.Fatal(err)
		}
		if c.ID != uint16(i) {
			t.Fatalf("expected id %d, got %d", i, c.ID)
		}
	}
}

func TestIDReuse(t *testing.T) {
	tbl := NewTable()
	var addr []netip.AddrPort
	for i := 1; i <= 3; i++ {
		addr = append(addr, netip.MustParseAddrPort(fmt.Sprintf("127.0.0.1:%d", 1001+i)))
		c, err := tbl.Add(addr[len(addr)-1], "x", 0)
		if err != nil {
			t.Fatal(err)
		}
		if c.ID != uint16(i) {
			t.Fatalf("expected id %d, got %d", i, c.ID)
		}
	}
	tbl.Remove(addr[1])
	_, ok := tbl.Get(addr[1])
	if ok {
		t.Fatal("client should have been removed")
	}
	addr = append(addr, netip.MustParseAddrPort("127.0.0.1:1004"))
	c, err := tbl.Add(addr[3], "y", 0)
	if err != nil {
		t.Fatal(err)
	}
	if c.ID != uint16(2) {
		t.Fatalf("expected id %d, got %d", 2, c.ID)
	}
}

func TestExpireWithBoundary(t *testing.T) {
	base := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	tbl := NewTable()
	addr := netip.MustParseAddrPort("127.0.0.1:2000")
	c, err := tbl.Add(addr, "z", 0)
	if err != nil {
		t.Fatal(err)
	}
	c.lastSeen = base
	timeout := 10 * time.Second
	now := base.Add(timeout)
	expired := tbl.Expire(now, timeout)
	if len(expired) != 0 {
		t.Fatalf("expected no expiry, got %d", len(expired))
	}
	now = base.Add(timeout + time.Nanosecond)
	expired = tbl.Expire(now, timeout)
	if len(expired) != 1 {
		t.Fatalf("expected no expiry, got %d", len(expired))
	}
	_, ok := tbl.Get(addr)
	if ok {
		t.Fatal("client should have expired 2nd check")
	}
}

func TestInRoom(t *testing.T) {
	tbl := NewTable()
	for i := 1; i <= 3; i++ {
		addr := netip.MustParseAddrPort(fmt.Sprintf("127.0.0.1:%d", 3000+i))
		room := uint8(0)
		if i == 3 {
			room = 1
		}
		if _, err := tbl.Add(addr, "x", room); err != nil {
			t.Fatal(err)
		}
	}
	lenRoom0 := len(tbl.InRoom(0))
	lenRoom1 := len(tbl.InRoom(1))
	if lenRoom0 != 2 {
		t.Fatalf("room 0 got %d, expected 2", lenRoom0)
	}
	if lenRoom1 != 1 {
		t.Fatalf("room 1 got %d, expected 1", lenRoom1)
	}
}
