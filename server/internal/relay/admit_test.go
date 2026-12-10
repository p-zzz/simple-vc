package relay

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"voip-server/internal/auth"
	"voip-server/internal/config"
	"voip-server/internal/proto"
	"voip-server/internal/store"
)

func newTestServer(t *testing.T) *Server {
	t.Helper()
	path := filepath.Join(t.TempDir(), "clients.txt")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	var kpw [32]byte
	for i := range kpw {
		kpw[i] = byte(i)
	}
	return &Server{
		table:   NewTable(),
		store:   st,
		cfg:     config.Config{Enrollment: true, MaxClients: 4},
		kpw:     kpw,
		limiter: newAttemptLimiter(),
	}
}

func testKey(b byte) [32]byte {
	var k [32]byte
	for i := range k {
		k[i] = b
	}
	return k
}

func testH2() []byte {
	h := make([]byte, 64)
	for i := range h {
		h[i] = byte(i)
	}
	return h
}

// enroll puts a key in the store (and bans it if asked).
func enroll(t *testing.T, s *Server, key [32]byte, name string, banned bool) {
	t.Helper()
	if err := s.store.Add(store.Record{Key: key, Name: name}); err != nil { // adjust to your Add signature
		t.Fatal(err)
	}
	if banned {
		if err := s.store.SetBanned(key, true); err != nil { // adjust to your SetBanned signature
			t.Fatal(err)
		}
	}
}

// addClient makes key look connected: it puts a *Client with that key into s.table.
func addClient(s *Server, key [32]byte) {
	addr := netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 0, 0, key[0]}), 40000)
	s.table.clients[addr] = &Client{
		Addr: addr,
		ID:   uint16(len(s.table.clients) + 1),
		key:  key,
	}
}

func enrollPayload(s *Server, name string) proto.FinishPayload {
	return proto.FinishPayload{
		Mode:  proto.ModeEnroll,
		Name:  name,
		Proof: auth.ClientProof(s.kpw, testH2()),
	}
}

func TestAdmitConnectMode(t *testing.T) {
	s := newTestServer(t)
	enroll(t, s, testKey(1), "alice", false)
	enroll(t, s, testKey(2), "bob", true)

	tests := []struct {
		name string
		key  [32]byte
		want proto.Reason
	}{
		{"enrolled", testKey(1), proto.Accepted},
		{"banned", testKey(2), proto.Banned},
		{"unknown", testKey(3), proto.NotEnrolled},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			p := proto.FinishPayload{Mode: proto.ModeConnect}
			if got := s.admit(tc.key, p, testH2()); got != tc.want {
				t.Errorf("got %v, want %v", got, tc.want)
			}
		})
	}
}

func TestAdmitEnrollNewKey(t *testing.T) {
	s := newTestServer(t)
	enroll(t, s, testKey(9), "taken", false)
	key := testKey(1)

	if got := s.admit(key, enrollPayload(s, "alice"), testH2()); got != proto.Accepted {
		t.Errorf("good enrollment: got %v, want Accepted", got)
	}

	// wrong proof
	p := enrollPayload(s, "alice")
	p.Proof[0] ^= 1
	if got := s.admit(key, p, testH2()); got != proto.BadPassword {
		t.Errorf("wrong proof: got %v, want BadPassword", got)
	}

	// proof made for a different handshake (other h2)
	other := testH2()
	other[0] ^= 1
	if got := s.admit(key, enrollPayload(s, "alice"), other); got != proto.BadPassword {
		t.Errorf("proof for another handshake: got %v, want BadPassword", got)
	}

	// enrollment closed
	s.cfg.Enrollment = false
	if got := s.admit(key, enrollPayload(s, "alice"), testH2()); got != proto.EnrollmentClosed {
		t.Errorf("enrollment off: got %v, want EnrollmentClosed", got)
	}
}

func TestAdmitBadNames(t *testing.T) {
	s := newTestServer(t)
	enroll(t, s, testKey(9), "taken", false)

	names := map[string]string{
		"empty":         "",
		"newline":       "al\nice",
		"too long":      strings.Repeat("a", proto.MaxNameLen+1),
		"leading space": " alice",
		"taken":         "taken",
	}
	for label, name := range names {
		t.Run(label, func(t *testing.T) {
			got := s.admit(testKey(1), enrollPayload(s, name), testH2())
			if got != proto.BadName {
				t.Errorf("got %v, want BadName", got)
			}
		})
	}

	// a name of exactly the maximum length is fine
	max := strings.Repeat("a", proto.MaxNameLen)
	if got := s.admit(testKey(1), enrollPayload(s, max), testH2()); got != proto.Accepted {
		t.Errorf("max length name: got %v, want Accepted", got)
	}
}

func TestAdmitEnrollWithKnownKeyIsALogin(t *testing.T) {
	s := newTestServer(t)
	enroll(t, s, testKey(1), "alice", false)
	enroll(t, s, testKey(2), "bob", true)
	s.cfg.Enrollment = false

	// wrong proof and a bad name are ignored for a key that is already enrolled
	p := proto.FinishPayload{Mode: proto.ModeEnroll, Name: "", Proof: [32]byte{}}
	if got := s.admit(testKey(1), p, testH2()); got != proto.Accepted {
		t.Errorf("known key, mode enroll: got %v, want Accepted", got)
	}
	if got := s.admit(testKey(2), p, testH2()); got != proto.Banned {
		t.Errorf("banned key, mode enroll: got %v, want Banned", got)
	}
}

func TestAdmitServerFull(t *testing.T) {
	s := newTestServer(t) // MaxClients = 4
	// four connected clients with keys 10..13, all enrolled
	for i := byte(10); i < 14; i++ {
		enroll(t, s, testKey(i), "user"+string('a'+rune(i)), false)
		addClient(s, testKey(i))
	}
	enroll(t, s, testKey(1), "alice", false) // enrolled but not connected

	// a new key enrolling is refused
	if got := s.admit(testKey(2), enrollPayload(s, "newbie"), testH2()); got != proto.ServerFull {
		t.Errorf("new key at limit: got %v, want ServerFull", got)
	}
	// so is an enrolled key connecting
	connect := proto.FinishPayload{Mode: proto.ModeConnect}
	if got := s.admit(testKey(1), connect, testH2()); got != proto.ServerFull {
		t.Errorf("enrolled key at limit: got %v, want ServerFull", got)
	}
	// but a key that is already connected gets back in (reconnect after a crash)
	if got := s.admit(testKey(10), connect, testH2()); got != proto.Accepted {
		t.Errorf("reconnect at limit: got %v, want Accepted", got)
	}
	// a banned key is told it is banned even when the server is full
	enroll(t, s, testKey(3), "carol", true)
	if got := s.admit(testKey(3), connect, testH2()); got != proto.Banned {
		t.Errorf("banned at limit: got %v, want Banned", got)
	}
}

func TestAdmitBelowLimit(t *testing.T) {
	s := newTestServer(t)
	for i := byte(10); i < 13; i++ { // three of four slots used
		enroll(t, s, testKey(i), "user"+string('a'+rune(i)), false)
		addClient(s, testKey(i))
	}
	enroll(t, s, testKey(1), "alice", false)
	if got := s.admit(testKey(1), proto.FinishPayload{Mode: proto.ModeConnect}, testH2()); got != proto.Accepted {
		t.Errorf("one slot free: got %v, want Accepted", got)
	}
}

func TestAdmitUnknownModeIsRefused(t *testing.T) {
	s := newTestServer(t)
	enroll(t, s, testKey(1), "alice", false)
	p := proto.FinishPayload{Mode: proto.ModeEnroll + 1}
	if got := s.admit(testKey(1), p, testH2()); got == proto.Accepted {
		t.Error("an unknown mode was accepted")
	}
}

func TestAdmitChangesNothing(t *testing.T) {
	s := newTestServer(t)
	key := testKey(1)
	before := s.table.Len()

	if got := s.admit(key, enrollPayload(s, "alice"), testH2()); got != proto.Accepted {
		t.Fatalf("got %v, want Accepted", got)
	}
	if _, ok := s.store.Lookup(key); ok {
		t.Error("admit enrolled the key; only handleFinish should do that")
	}
	if s.table.Len() != before {
		t.Error("admit changed the client table")
	}
}

// Once the global budget of bad proofs is used up, only new enrollments are
// refused. Enrolled keys still get in, in either mode.
func TestAdmitGlobalLimitOnlyBlocksNewEnrollments(t *testing.T) {
	s := newTestServer(t)
	enroll(t, s, testKey(1), "alice", false)
	now := time.Now()
	for i := 0; i < maxBadProofsAll; i++ {
		s.limiter.Fail(netip.AddrFrom4([4]byte{10, 2, 0, byte(i)}), now)
	}

	if got := s.admit(testKey(2), enrollPayload(s, "bob"), testH2()); got != proto.TooManyAttempts {
		t.Errorf("new enrollment: got %v, want TooManyAttempts", got)
	}
	if got := s.admit(testKey(1), proto.FinishPayload{Mode: proto.ModeConnect}, testH2()); got != proto.Accepted {
		t.Errorf("enrolled key, mode 0: got %v, want Accepted", got)
	}
	if got := s.admit(testKey(1), enrollPayload(s, "alice"), testH2()); got != proto.Accepted {
		t.Errorf("enrolled key, mode 1: got %v, want Accepted", got)
	}
}
