package relay

import (
	"fmt"
	"net/netip"
	"testing"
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
