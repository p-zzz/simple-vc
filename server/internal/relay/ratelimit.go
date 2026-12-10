package relay

import (
	"net/netip"
	"time"
)

// The global budget caps online password guessing from many sources at
// once. Anyone can use it up and block new enrollments for a minute, so it
// is only checked before a password proof, never for keys already enrolled.
const (
	badProofWindow  = time.Minute
	maxBadProofsIP  = 5
	maxBadProofsAll = 30
)

type failWindow struct {
	start time.Time
	n     int
}

type attemptLimiter struct {
	perIP  map[netip.Addr]*failWindow
	global failWindow
}

func newAttemptLimiter() *attemptLimiter {
	return &attemptLimiter{perIP: make(map[netip.Addr]*failWindow)}
}

// maps an address to the rate-limit criterion: the IPv4 address,
// or the /64 prefix for IPv6.
func limitKey(a netip.Addr) netip.Addr {
	a = a.Unmap()
	if a.Is4() {
		return a
	}
	return netip.PrefixFrom(a, 64).Masked().Addr()
}

// reports wether this window is still open
func (w *failWindow) open(now time.Time) bool {
	return w != nil && now.Before(w.start.Add(badProofWindow))
}

// reports whether this window is still open and has reached limit.
func (w *failWindow) full(now time.Time, limit int) bool {
	return w.open(now) && w.n >= limit
}

// true if this IP's window is still open
// (now less than start+badProofWindow) and its count has reached the limit.
func (a *attemptLimiter) Blocked(ip netip.Addr, now time.Time) bool {
	return a.perIP[limitKey(ip)].full(now, maxBadProofsIP)
}

// true if the global window is still open and its count has reached the limit.
func (a *attemptLimiter) GlobalBlocked(now time.Time) bool {
	return a.global.full(now, maxBadProofsAll)
}

// if the window for the IP (and the global one)
// is missing or has expired, start a new one with start = now, n = 0. Then n++.
func (a *attemptLimiter) Fail(ip netip.Addr, now time.Time) {
	if !a.global.open(now) {
		a.global = failWindow{start: now} // value assignment, so n is 0 again
	}
	key := limitKey(ip)
	w := a.perIP[key]
	if !w.open(now) {
		w = &failWindow{start: now}
		a.perIP[key] = w
	}
	a.global.n++
	w.n++
}

// delete per-IP windows older than the window length.
func (a *attemptLimiter) Expire(now time.Time) {
	for key, w := range a.perIP {
		if !w.open(now) {
			delete(a.perIP, key)
		}
	}
}
