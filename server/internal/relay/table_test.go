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

func ap(s string) netip.AddrPort { return netip.MustParseAddrPort(s) }

func TestTableMove(t *testing.T) {
	tbl := NewTable()
	a, err := tbl.Add(ap("127.0.0.1:1001"), "alice", 1)
	if err != nil {
		t.Fatal(err)
	}
	b, err := tbl.Add(ap("127.0.0.1:1002"), "bob", 2)
	if err != nil {
		t.Fatal(err)
	}
	b.key[0] = 0x42
	oldID := b.ID

	newAddr := ap("127.0.0.1:2002")
	tbl.Move(b, newAddr)

	if _, ok := tbl.Get(ap("127.0.0.1:1002")); ok {
		t.Error("the old address still finds a client")
	}
	got, ok := tbl.Get(newAddr)
	if !ok || got != b {
		t.Fatal("the new address does not find the same *Client")
	}
	if b.Addr != newAddr {
		t.Errorf("c.Addr = %v, want %v", b.Addr, newAddr)
	}
	if b.ID != oldID || b.Name != "bob" || b.Room != 2 || b.key[0] != 0x42 {
		t.Error("Move changed something other than the address")
	}
	if tbl.Len() != 2 {
		t.Errorf("Len = %d, want 2", tbl.Len())
	}
	if byID, ok := tbl.GetByID(oldID); !ok || byID != b {
		t.Error("GetByID no longer finds the moved client")
	}
	if got, ok := tbl.Get(ap("127.0.0.1:1001")); !ok || got != a {
		t.Error("an unrelated client was disturbed")
	}
}

func TestTableMoveOntoStaleEntry(t *testing.T) {
	tbl := NewTable()
	x, _ := tbl.Add(ap("127.0.0.1:1001"), "x", 0)
	y, _ := tbl.Add(ap("127.0.0.1:1002"), "y", 0)
	yID := y.ID

	tbl.Move(x, ap("127.0.0.1:1002")) // x now owns y's old address

	if tbl.Len() != 1 {
		t.Errorf("Len = %d, want 1", tbl.Len())
	}
	if got, ok := tbl.Get(ap("127.0.0.1:1002")); !ok || got != x {
		t.Error("the address does not belong to the moved client")
	}
	if _, ok := tbl.GetByID(yID); ok {
		t.Error("the stale client is still reachable by id")
	}
}

func TestTableMoveToSameAddress(t *testing.T) {
	tbl := NewTable()
	c, _ := tbl.Add(ap("127.0.0.1:1001"), "c", 0)
	tbl.Move(c, c.Addr)
	if got, ok := tbl.Get(ap("127.0.0.1:1001")); !ok || got != c || tbl.Len() != 1 {
		t.Error("moving a client onto its own address lost it")
	}
}

func TestTableGetByID(t *testing.T) {
	tbl := NewTable()
	c, _ := tbl.Add(ap("127.0.0.1:1001"), "c", 0)
	if got, ok := tbl.GetByID(c.ID); !ok || got != c {
		t.Error("GetByID did not find an existing client")
	}
	if _, ok := tbl.GetByID(c.ID + 1); ok {
		t.Error("GetByID found a client that does not exist")
	}
	if _, ok := tbl.GetByID(0); ok {
		t.Error("id 0 is the server and must never match a client")
	}
}
