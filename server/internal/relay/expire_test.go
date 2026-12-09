package relay

import (
	"testing"
	"time"
)

func newExpiryServer() *Server {
	return &Server{table: NewTable(), pending: newPendingTable(), limiter: newAttemptLimiter()}
}

func TestExpireRemovesOldEntriesOnly(t *testing.T) {
	s := newExpiryServer()
	now := time.Unix(1_700_000_000, 0)

	old, _ := s.table.Add(ap("127.0.0.1:1001"), "old", 0)
	old.lastSeen = now.Add(-clientTimeout - time.Second)
	fresh, _ := s.table.Add(ap("127.0.0.1:1002"), "fresh", 0)
	fresh.lastSeen = now.Add(-time.Second)

	s.pending.Put(addrA, &pendingHandshake{created: now.Add(-pendingTimeout - time.Second)})
	s.pending.Put(addrB, &pendingHandshake{created: now.Add(-time.Second)})

	s.expire(now)

	if _, ok := s.table.Get(old.Addr); ok {
		t.Error("the old client is still in the table")
	}
	if got, ok := s.table.Get(fresh.Addr); !ok || got != fresh {
		t.Error("the fresh client was removed")
	}
	if _, ok := s.pending.Get(addrA); ok {
		t.Error("the old pending handshake is still there")
	}
	if _, ok := s.pending.Get(addrB); !ok {
		t.Error("the fresh pending handshake was removed")
	}
	if !s.rosterDirty {
		t.Error("a client timed out but the roster was not marked dirty")
	}
}

func TestExpireWithNothingOldLeavesEverything(t *testing.T) {
	s := newExpiryServer()
	now := time.Unix(1_700_000_000, 0)

	c, _ := s.table.Add(ap("127.0.0.1:1001"), "c", 0)
	c.lastSeen = now.Add(-time.Second)
	s.pending.Put(addrA, &pendingHandshake{created: now.Add(-time.Second)})

	s.expire(now)

	if s.table.Len() != 1 || s.pending.Len() != 1 {
		t.Errorf("table %d, pending %d: want 1 and 1", s.table.Len(), s.pending.Len())
	}
	if s.rosterDirty {
		t.Error("the roster was marked dirty although nobody timed out")
	}
}

func TestExpiredPendingHandshakeDoesNotDirtyTheRoster(t *testing.T) {
	// a handshake that never finished was never on the roster
	s := newExpiryServer()
	now := time.Unix(1_700_000_000, 0)
	s.pending.Put(addrA, &pendingHandshake{created: now.Add(-time.Hour)})

	s.expire(now)

	if s.pending.Len() != 0 {
		t.Error("the old pending handshake is still there")
	}
	if s.rosterDirty {
		t.Error("an expired handshake marked the roster dirty")
	}
}

func TestExpireTimeoutBoundary(t *testing.T) {
	// exactly at the limit is kept
	s := newExpiryServer()
	now := time.Unix(1_700_000_000, 0)

	atLimit, _ := s.table.Add(ap("127.0.0.1:1001"), "at", 0)
	atLimit.lastSeen = now.Add(-clientTimeout)
	past, _ := s.table.Add(ap("127.0.0.1:1002"), "past", 0)
	past.lastSeen = now.Add(-clientTimeout - time.Nanosecond)

	s.pending.Put(addrA, &pendingHandshake{created: now.Add(-pendingTimeout)})
	s.pending.Put(addrB, &pendingHandshake{created: now.Add(-pendingTimeout - time.Nanosecond)})

	s.expire(now)

	if _, ok := s.table.Get(atLimit.Addr); !ok {
		t.Error("a client exactly at the timeout was removed")
	}
	if _, ok := s.table.Get(past.Addr); ok {
		t.Error("a client past the timeout was kept")
	}
	if _, ok := s.pending.Get(addrA); !ok {
		t.Error("a pending handshake exactly at the limit was removed")
	}
	if _, ok := s.pending.Get(addrB); ok {
		t.Error("a pending handshake past the limit was kept")
	}
}

func TestFinishedHandshakeIsKeptUntilItsOwnTimeout(t *testing.T) {
	// handleFinish sets created to the time of the WELCOME, so a finished
	// handshake lives pendingTimeout from then (the spec's "10 more seconds")
	s := newExpiryServer()
	finishedAt := time.Unix(1_700_000_000, 0)
	s.pending.Put(addrA, &pendingHandshake{welcome: []byte{1}, created: finishedAt})

	s.expire(finishedAt.Add(pendingTimeout - time.Second))
	if _, ok := s.pending.Get(addrA); !ok {
		t.Error("the finished handshake was removed before its timeout")
	}
	s.expire(finishedAt.Add(pendingTimeout + time.Second))
	if _, ok := s.pending.Get(addrA); ok {
		t.Error("the finished handshake was kept past its timeout")
	}
}

func TestExpireUsesTheClockItIsGiven(t *testing.T) {
	// Add stamps lastSeen with the real clock. Asking expire about a time
	// an hour from now must remove the client: the method may not call
	// time.Now() itself.
	s := newExpiryServer()
	s.table.Add(ap("127.0.0.1:1001"), "c", 0)
	s.pending.Put(addrA, &pendingHandshake{created: time.Now()})

	s.expire(time.Now().Add(time.Hour))

	if s.table.Len() != 0 {
		t.Error("expire ignored the time it was given for the client table")
	}
	if s.pending.Len() != 0 {
		t.Error("expire ignored the time it was given for the pending table")
	}
}
