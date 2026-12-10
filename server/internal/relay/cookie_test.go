package relay

import (
	"bytes"
	"net"
	"net/netip"
	"slices"
	"testing"
	"time"

	"voip-server/internal/proto"
)

var (
	testNow  = time.Unix(1_700_000_000, 0)
	testAddr = netip.MustParseAddrPort("203.0.113.7:24682")
)

func newTestMaker(t *testing.T) *CookieMaker {
	t.Helper()
	c, err := NewCookieMaker()
	if err != nil {
		t.Fatalf("NewCookieMaker: %v", err)
	}
	return c
}

func TestCookieLength(t *testing.T) {
	c := newTestMaker(t)
	if got := len(c.Make(testAddr, testNow)); got != 20 {
		t.Fatalf("cookie length = %d, want 20", got)
	}
}

func TestCookieDeterministic(t *testing.T) {
	c := newTestMaker(t)
	a := c.Make(testAddr, testNow)
	b := c.Make(testAddr, testNow)
	if !bytes.Equal(a, b) {
		t.Fatal("same inputs gave different cookies")
	}
	if bytes.Equal(a, c.Make(testAddr, testNow.Add(time.Second))) {
		t.Fatal("different times gave the same cookie")
	}
}

func TestCookieAge(t *testing.T) {
	c := newTestMaker(t)
	cookie := c.Make(testAddr, testNow)
	cases := []struct {
		name  string
		delta time.Duration
		want  bool
	}{
		{"same second", 0, true},
		{"one second old", time.Second, true},
		{"exactly 30s old", 30 * time.Second, true},
		{"31s old", 31 * time.Second, false},
		{"from the future", -time.Second, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := c.Check(cookie, testAddr, testNow.Add(tc.delta)); got != tc.want {
				t.Errorf("Check = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestCookieWrongAddress(t *testing.T) {
	c := newTestMaker(t)
	cookie := c.Make(testAddr, testNow)
	others := []string{
		"203.0.113.8:24682", // different IP
		"203.0.113.7:24683", // different port
		"[2001:db8::1]:24682",
	}
	for _, s := range others {
		if c.Check(cookie, netip.MustParseAddrPort(s), testNow) {
			t.Errorf("cookie accepted from %s", s)
		}
	}
}

func TestCookieTampered(t *testing.T) {
	c := newTestMaker(t)
	cookie := c.Make(testAddr, testNow)
	for i := range cookie {
		bad := slices.Clone(cookie)
		bad[i] ^= 0x01
		if c.Check(bad, testAddr, testNow) {
			t.Errorf("cookie accepted with byte %d changed", i)
		}
	}
}

func TestCookieWrongLength(t *testing.T) {
	c := newTestMaker(t)
	cookie := c.Make(testAddr, testNow)
	cases := map[string][]byte{
		"nil":       nil,
		"empty":     {},
		"too short": cookie[:19],
		"too long":  append(slices.Clone(cookie), 0),
	}
	for name, bad := range cases {
		if c.Check(bad, testAddr, testNow) {
			t.Errorf("%s: cookie accepted", name)
		}
	}
}

func TestCookieOtherSecret(t *testing.T) {
	a, b := newTestMaker(t), newTestMaker(t)
	cookie := a.Make(testAddr, testNow)
	if b.Check(cookie, testAddr, testNow) {
		t.Fatal("cookie from another server secret accepted")
	}
}

func TestCookieCheckDoesNotModify(t *testing.T) {
	c := newTestMaker(t)
	// spare capacity, so a careless append would write into it
	cookie := append(make([]byte, 0, 64), c.Make(testAddr, testNow)...)
	before := slices.Clone(cookie)
	c.Check(cookie, testAddr, testNow)
	if !bytes.Equal(cookie, before) {
		t.Fatal("Check modified the cookie")
	}
	if !bytes.Equal(cookie[:cap(cookie)][len(cookie):], make([]byte, cap(cookie)-len(cookie))) {
		t.Fatal("Check wrote past the end of the cookie")
	}
}

// An unverified address must never get back more bytes than it sent.
// A CONNECT is answered with a CHALLENGE only if its cookie has the full
// length; anything else is dropped without a reply.
func TestConnectReplyIsNeverLarger(t *testing.T) {
	s := newTestRelay(t)
	s.cookies = newTestMaker(t)
	s.limiter = newAttemptLimiter()
	s.pending = newPendingTable()
	conn, addr := listenLoopback(t)
	msg1 := make([]byte, proto.Msg1Len)

	for _, n := range []int{0, 1, CookieLen - 1, CookieLen + 1, 255} {
		req, err := proto.AppendConnect(nil, make([]byte, n), msg1)
		if err != nil {
			t.Fatal(err)
		}
		s.handleHandshake(Inbound{Data: req, From: addr})
		if got, ok := readRaw(conn); ok {
			t.Errorf("cookie of %d bytes: got a %d-byte reply, want none", n, len(got))
		}
	}

	// a stale cookie of the right length gets a fresh CHALLENGE
	stale := s.cookies.Make(addr, time.Now().Add(-time.Hour))
	req, _ := proto.AppendConnect(nil, stale, msg1)
	s.handleHandshake(Inbound{Data: req, From: addr})
	got, ok := readRaw(conn)
	if !ok || proto.Type(got[0]) != proto.TypeChallenge {
		t.Fatalf("stale cookie: want a CHALLENGE, got %x (ok %v)", got, ok)
	}
	if len(got) > len(req) {
		t.Errorf("stale cookie: sent %d bytes, got %d back", len(req), len(got))
	}
}

func readRaw(conn *net.UDPConn) ([]byte, bool) {
	buf := make([]byte, 2048)
	conn.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	n, err := conn.Read(buf)
	if err != nil {
		return nil, false
	}
	return buf[:n], true
}
