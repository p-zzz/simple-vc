package relay

import (
	"net/netip"
	"testing"
	"time"
)

var limT0 = time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)

func mustIP(s string) netip.Addr { return netip.MustParseAddr(s) }

func failN(l *attemptLimiter, ip netip.Addr, n int, now time.Time) {
	for i := 0; i < n; i++ {
		l.Fail(ip, now)
	}
}

func TestLimiterNewIPIsNotBlocked(t *testing.T) {
	l := newAttemptLimiter()
	if l.Blocked(mustIP("10.0.0.1"), limT0) {
		t.Fatal("an IP that never failed must not be blocked")
	}
}

func TestLimiterBlocksAtTheLimit(t *testing.T) {
	l := newAttemptLimiter()
	ip := mustIP("10.0.0.1")
	failN(l, ip, maxBadProofsIP-1, limT0)
	if l.Blocked(ip, limT0) {
		t.Fatal("one below the limit must not be blocked")
	}
	l.Fail(ip, limT0)
	if !l.Blocked(ip, limT0) {
		t.Fatal("at the limit must be blocked")
	}
}

func TestLimiterOtherIPIsNotBlocked(t *testing.T) {
	l := newAttemptLimiter()
	failN(l, mustIP("10.0.0.1"), maxBadProofsIP, limT0)
	if l.Blocked(mustIP("10.0.0.2"), limT0) {
		t.Fatal("blocking one IP must not block another")
	}
}

func TestLimiterWindowBoundary(t *testing.T) {
	l := newAttemptLimiter()
	ip := mustIP("10.0.0.1")
	failN(l, ip, maxBadProofsIP, limT0)
	if !l.Blocked(ip, limT0.Add(badProofWindow-time.Nanosecond)) {
		t.Fatal("still blocked just before the window ends")
	}
	if l.Blocked(ip, limT0.Add(badProofWindow)) {
		t.Fatal("no longer blocked once the window has passed")
	}
}

func TestLimiterFailAfterExpiryStartsAFreshWindow(t *testing.T) {
	l := newAttemptLimiter()
	ip := mustIP("10.0.0.1")
	failN(l, ip, maxBadProofsIP, limT0)
	later := limT0.Add(badProofWindow)
	l.Fail(ip, later)
	if l.Blocked(ip, later) {
		t.Fatal("a failure after the window must count as 1, not continue the old count")
	}
	failN(l, ip, maxBadProofsIP-1, later)
	if !l.Blocked(ip, later) {
		t.Fatal("the fresh window must reach the limit again")
	}
}

func TestLimiterGlobalLimit(t *testing.T) {
	l := newAttemptLimiter()
	for i := 0; i < maxBadProofsAll-1; i++ {
		l.Fail(netip.AddrFrom4([4]byte{10, 2, byte(i >> 8), byte(i)}), limT0)
	}
	if l.GlobalBlocked(limT0) {
		t.Fatal("one below the global limit must not block")
	}
	l.Fail(netip.AddrFrom4([4]byte{10, 3, 0, 0}), limT0)
	if !l.GlobalBlocked(limT0) {
		t.Fatal("the global limit must block")
	}
}

// The global budget only guards password proofs: a fresh IP is not blocked
// from handshaking, so enrolled clients can still connect.
func TestLimiterGlobalLimitDoesNotBlockOtherIPs(t *testing.T) {
	l := newAttemptLimiter()
	for i := 0; i < maxBadProofsAll; i++ {
		l.Fail(netip.AddrFrom4([4]byte{10, 2, byte(i >> 8), byte(i)}), limT0)
	}
	if l.Blocked(mustIP("192.168.1.1"), limT0) {
		t.Fatal("the global limit must not block a fresh IP")
	}
}

func TestLimiterGlobalWindowExpires(t *testing.T) {
	l := newAttemptLimiter()
	for i := 0; i < maxBadProofsAll; i++ {
		l.Fail(netip.AddrFrom4([4]byte{10, 2, byte(i >> 8), byte(i)}), limT0)
	}
	if l.GlobalBlocked(limT0.Add(badProofWindow)) {
		t.Fatal("the global block must end with its window")
	}
}

func TestLimiterIPv6SharesOneSlash64(t *testing.T) {
	l := newAttemptLimiter()
	a, b := mustIP("2001:db8:1:2::1"), mustIP("2001:db8:1:2::2")
	for i := 0; i < maxBadProofsIP; i++ {
		if i%2 == 0 {
			l.Fail(a, limT0)
		} else {
			l.Fail(b, limT0)
		}
	}
	if !l.Blocked(mustIP("2001:db8:1:2:ffff::9"), limT0) {
		t.Fatal("any address in the same /64 must be blocked")
	}
	if l.Blocked(mustIP("2001:db8:1:3::1"), limT0) {
		t.Fatal("a different /64 must not be blocked")
	}
}

func TestLimiterTreats4In6AsIPv4(t *testing.T) {
	l := newAttemptLimiter()
	failN(l, mustIP("::ffff:10.0.0.1"), maxBadProofsIP, limT0)
	if !l.Blocked(mustIP("10.0.0.1"), limT0) {
		t.Fatal("4-in-6 and plain IPv4 must share one counter")
	}
}

func TestLimiterExpireRemovesOnlyClosedWindows(t *testing.T) {
	l := newAttemptLimiter()
	l.Fail(mustIP("10.0.0.1"), limT0)
	l.Fail(mustIP("10.0.0.2"), limT0.Add(30*time.Second))
	l.Expire(limT0.Add(badProofWindow))
	if len(l.perIP) != 1 {
		t.Fatalf("got %d windows, want 1", len(l.perIP))
	}
	if _, ok := l.perIP[limitKey(mustIP("10.0.0.2"))]; !ok {
		t.Fatal("the window that is still open was removed")
	}
}
