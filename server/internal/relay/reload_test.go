package relay

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"voip-server/internal/store"
)

func tkey(b byte) [32]byte {
	var k [32]byte
	k[0] = b
	return k
}

func clientsLine(k [32]byte, status, name string) string {
	return fmt.Sprintf("%x %s %s", k[:], status, name)
}

func writeClients(t *testing.T, path string, lines ...string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

func connected(s *Server, addr netip.AddrPort) bool {
	_, ok := s.table.Get(addr)
	return ok
}

// reloadSetup writes alice (key 1) and bob (key 2) as ok, opens the store
// and connects both. It returns the server, the file path and both clients.
func reloadSetup(t *testing.T) (*Server, string, *Client, *Client) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "clients.txt")
	writeClients(t, path,
		clientsLine(tkey(1), "ok", "alice"),
		clientsLine(tkey(2), "ok", "bob"))
	st, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{
		table:   NewTable(),
		pending: newPendingTable(),
		limiter: newAttemptLimiter(),
		store:   st,
	}
	a, err := s.table.Add(netip.MustParseAddrPort("10.0.0.1:5000"), "alice", 0)
	if err != nil {
		t.Fatal(err)
	}
	a.key = tkey(1)
	b, err := s.table.Add(netip.MustParseAddrPort("10.0.0.2:5000"), "bob", 0)
	if err != nil {
		t.Fatal(err)
	}
	b.key = tkey(2)
	return s, path, a, b
}

func TestReloadDropsBannedClient(t *testing.T) {
	s, path, a, b := reloadSetup(t)
	writeClients(t, path,
		clientsLine(tkey(1), "ok", "alice"),
		clientsLine(tkey(2), "banned", "bob"))
	s.reloadClients()
	if connected(s, b.Addr) {
		t.Fatal("the banned client is still connected")
	}
	if !connected(s, a.Addr) {
		t.Fatal("the other client was removed")
	}
	if !s.rosterDirty {
		t.Fatal("the roster must be marked dirty")
	}
}

func TestReloadDropsClientRemovedFromFile(t *testing.T) {
	s, path, a, b := reloadSetup(t)
	writeClients(t, path, clientsLine(tkey(1), "ok", "alice"))
	s.reloadClients()
	if connected(s, b.Addr) {
		t.Fatal("a client that is no longer in the file is still connected")
	}
	if !connected(s, a.Addr) {
		t.Fatal("the other client was removed")
	}
	if !s.rosterDirty {
		t.Fatal("the roster must be marked dirty")
	}
}

func TestReloadAppliesRename(t *testing.T) {
	s, path, a, _ := reloadSetup(t)
	writeClients(t, path,
		clientsLine(tkey(1), "ok", "alicia"),
		clientsLine(tkey(2), "ok", "bob"))
	s.reloadClients()
	if a.Name != "alicia" {
		t.Fatalf("name = %q, want alicia", a.Name)
	}
	if s.table.Len() != 2 {
		t.Fatal("a rename must not remove anyone")
	}
	if !s.rosterDirty {
		t.Fatal("the roster must be marked dirty")
	}
}

func TestReloadUnchangedFileChangesNothing(t *testing.T) {
	s, _, _, _ := reloadSetup(t)
	s.reloadClients()
	if s.table.Len() != 2 {
		t.Fatalf("len = %d, want 2", s.table.Len())
	}
	if s.rosterDirty {
		t.Fatal("nothing changed, the roster must stay clean")
	}
}

func TestReloadBrokenFileKeepsEverything(t *testing.T) {
	s, path, a, b := reloadSetup(t)
	writeClients(t, path, "this is not a valid line")
	s.reloadClients()
	if !connected(s, a.Addr) || !connected(s, b.Addr) {
		t.Fatal("a broken file must not remove anyone")
	}
	if s.rosterDirty {
		t.Fatal("a failed reload must not touch the roster")
	}
	if _, known := s.store.Lookup(tkey(1)); !known {
		t.Fatal("a failed reload must keep the old records in the store")
	}
}

func TestReloadMissingFileKeepsEverything(t *testing.T) {
	s, path, a, b := reloadSetup(t)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	s.reloadClients()
	if !connected(s, a.Addr) || !connected(s, b.Addr) {
		t.Fatal("a missing file must not kick everyone")
	}
	if _, known := s.store.Lookup(tkey(1)); !known {
		t.Fatal("a missing file must not empty the store")
	}
}
