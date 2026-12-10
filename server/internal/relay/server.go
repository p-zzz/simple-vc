package relay

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"errors"
	"log"
	"net"
	"net/netip"
	"slices"
	"time"
	"voip-server/internal/auth"
	"voip-server/internal/config"
	"voip-server/internal/proto"
	"voip-server/internal/session"
	"voip-server/internal/store"

	"github.com/flynn/noise"
)

const (
	expireEvery     = 1 * time.Second
	rosterEvery     = 5 * time.Second
	clientTimeout   = 10 * time.Second
	pendingTimeout  = 10 * time.Second
	maxPending      = 128
	maxPendingPerIP = 4
	maxClients      = proto.MaxRosterClients
)

// the suite the protocol is defined with
var suite = noise.NewCipherSuite(noise.DH25519, noise.CipherChaChaPoly, noise.HashBLAKE2b)

type Inbound struct {
	Data []byte
	From netip.AddrPort
}

type Server struct {
	conn        *net.UDPConn
	table       *Table
	in          chan Inbound
	rosterDirty bool
	cookies     *CookieMaker
	salt        [16]byte
	static      noise.DHKey
	pending     *pendingTable
	limiter     *attemptLimiter
	cfg         config.Config
	store       *store.Store
	kpw         [32]byte
	reload      chan struct{}
}

func NewServer(conn *net.UDPConn, cfg config.Config, st *store.Store, static noise.DHKey) (*Server, error) {
	c, err := NewCookieMaker()
	if err != nil {
		return nil, err
	}
	var salt [16]byte
	rand.Read(salt[:])
	return &Server{
		conn:    conn,
		table:   NewTable(),
		in:      make(chan Inbound, 256),
		cookies: c,
		salt:    salt,
		static:  static,
		pending: newPendingTable(),
		limiter: newAttemptLimiter(),
		cfg:     cfg,
		store:   st,
		kpw:     auth.DeriveKey(cfg.Password, salt),
		reload:  make(chan struct{}, 1),
	}, nil
}

func (s *Server) sendRaw(addr netip.AddrPort, data []byte) {
	if len(data) == 0 {
		log.Printf("sendRaw: refusing to send an empty packet to %v", addr)
		return
	}
	_, err := s.conn.WriteToUDPAddrPort(data, addr)
	if err != nil {
		log.Println(err)
	}
}

func (s *Server) sendChallenge(addr netip.AddrPort) {
	out, err := proto.AppendChallenge(nil, s.cookies.Make(addr, time.Now()), s.salt)
	if err != nil {
		log.Printf("error appending challenge: %v", err)
		return
	}
	s.sendRaw(addr, out)
}

func (s *Server) handleHandshake(in Inbound) {
	if in.Data[0] < 0x10 {
		switch proto.Type(in.Data[0]) {
		// HELLO
		case proto.TypeHello:
			v, err := proto.ParseHello(in.Data)
			if err != nil {
				return // drop silently
			}
			if v != 1 {
				s.sendRaw(in.From, proto.AppendReject(nil, proto.BadVersion))
				return
			}
			s.sendChallenge(in.From)
			// CONNECT
		case proto.TypeConnect:
			if s.limiter.Blocked(in.From.Addr(), time.Now()) {
				return
			}
			cookie, msg1, err := proto.ParseConnect(in.Data)
			if err != nil {
				log.Printf("error ParseConnect: %v", err)
				return
			}
			// A CONNECT with a real cookie is longer than a CHALLENGE.
			// Without one it can be shorter, so answering it would send
			// an unverified address more than it sent: drop it.
			if len(cookie) != CookieLen {
				return
			}
			if !s.cookies.Check(cookie, in.From, time.Now()) {
				s.sendChallenge(in.From)
				return
			}
			ph, ok := s.pending.Get(in.From)
			if ok && bytes.Equal(ph.msg1, msg1) {
				s.sendRaw(in.From, ph.reply)
				return
			}

			if s.pending.Full(in.From) {
				return
			}

			hs, err := noise.NewHandshakeState(noise.Config{
				CipherSuite:   suite,
				Pattern:       noise.HandshakeXX,
				Initiator:     false,
				StaticKeypair: s.static,
				Prologue:      []byte("svc-voice-1"),
			})
			if err != nil {
				log.Printf("error setting new handshake state: %v", err)
				return
			}
			if _, _, _, err = hs.ReadMessage(nil, msg1); err != nil {
				log.Printf("error reading msg1: %v", err)
				return
			}
			msg2, _, _, err := hs.WriteMessage(nil, nil)
			if err != nil {
				log.Printf("error writing msg2: %v", err)
				return
			}
			h2 := bytes.Clone(hs.ChannelBinding())
			reply, err := proto.AppendAccept(nil, msg2)
			if err != nil {
				log.Printf("error building accept: %v", err)
				return
			}

			s.pending.Put(in.From, &pendingHandshake{
				hs:      hs,
				msg1:    msg1,
				reply:   reply,
				h2:      h2,
				created: time.Now(),
			})

			s.sendRaw(in.From, reply)
			//FINISH
		case proto.TypeFinish:
			s.handleFinish(in)
		}
	}
}

func (s *Server) reject(addr netip.AddrPort, r proto.Reason) {
	s.pending.Remove(addr)
	pkt := proto.AppendReject(nil, r)
	s.sendRaw(addr, pkt)
}

func (s *Server) handleFinish(in Inbound) {
	now := time.Now()
	ph, ok := s.pending.Get(in.From)
	if !ok {
		return
	}
	if ph.welcome != nil {
		s.sendRaw(in.From, ph.welcome)
		return
	}

	if s.limiter.Blocked(in.From.Addr(), now) {
		s.pending.Remove(in.From)
		return
	}

	msg3, err := proto.ParseFinish(in.Data)
	if err != nil {
		s.pending.Remove(in.From)
		return
	}
	payload, cs1, cs2, err := ph.hs.ReadMessage(nil, msg3)
	if err != nil {
		s.pending.Remove(in.From)
		return
	}

	h3 := bytes.Clone(ph.hs.ChannelBinding())
	ps := ph.hs.PeerStatic()
	len_ps := len(ps)
	if len_ps != 32 {
		log.Printf("error PeerStatic length got %d, expected 32", len_ps)
		s.pending.Remove(in.From)
		return
	}
	key := [32]byte(ps)

	fp, err := proto.ParseFinishPayload(payload)
	if err != nil {
		if errors.Is(err, proto.ErrBadName) {
			s.reject(in.From, proto.BadName)
		} else {
			s.reject(in.From, proto.TryAgain)
		}
		return
	}

	if r := s.admit(key, fp, ph.h2); r != proto.Accepted {
		if r == proto.BadPassword {
			s.limiter.Fail(in.From.Addr(), now)
		}
		s.reject(in.From, r)
		return
	}

	sess, err := session.New(cs2.UnsafeKey(), cs1.UnsafeKey())
	if err != nil {
		log.Printf("session: %v", err)
		s.reject(in.From, proto.TryAgain)
		return
	}

	if _, known := s.store.Lookup(key); !known {
		if err := s.store.Add(store.Record{Key: key, Name: fp.Name}); err != nil {
			log.Printf("enroll %q: %v", fp.Name, err)
			s.reject(in.From, proto.TryAgain)
			return
		}
	}
	rec, _ := s.store.Lookup(key)

	// remove stale entries
	if old, ok := s.findByKey(key); ok {
		s.table.Remove(old.Addr)
	}
	s.table.Remove(in.From)

	c, err := s.table.Add(in.From, rec.Name, 0)
	if err != nil {
		s.reject(in.From, proto.ServerFull)
		return
	}
	s.rosterDirty = true
	c.key = key
	c.sess = sess

	w := proto.Welcome{
		ID:         c.ID,
		MaxBitrate: uint32(s.cfg.MaxBitrate),
		MaxClients: uint8(s.cfg.MaxClients),
		Rooms:      uint8(s.cfg.Rooms),
	}

	if fp.Mode == proto.ModeEnroll {
		w.HasProof = true
		w.Proof = auth.ServerProof(s.kpw, h3)
	}
	pkt, err := sess.Seal(nil, proto.TypeWelcome, 0, proto.AppendWelcome(nil, w))
	if err != nil {
		log.Printf("seal: %v", err)
		s.table.Remove(in.From)
		s.reject(in.From, proto.TryAgain)
		return
	}
	ph.welcome = pkt
	ph.created = now
	s.sendRaw(in.From, pkt)
}

func (s *Server) send(c *Client, t proto.Type, speakerID uint16, payload []byte) {
	pkt, err := c.sess.Seal(nil, t, speakerID, payload)
	if err != nil { // counter exhausted
		log.Printf("seal for client %d: %v", c.ID, err)
		s.table.Remove(c.Addr)
		return
	}
	if len(pkt) > proto.MaxDatagram {
		log.Printf("err: too many bites (%d, max=%d)", len(pkt), proto.MaxDatagram)
		return
	}
	if _, err := s.conn.WriteToUDPAddrPort(pkt, c.Addr); err != nil {
		log.Printf("send to %s: %v", c.Addr, err)
	}
}

func (s *Server) broadcastRoster() {
	cc := s.table.All()
	if len(cc) == 0 {
		s.rosterDirty = false
		return
	}
	slices.SortFunc(cc, func(a, b *Client) int {
		return cmp.Compare(a.ID, b.ID)
	})
	entries := make([]proto.RosterEntry, 0, len(cc))
	for _, c := range cc {
		e := proto.RosterEntry{
			ID:   c.ID,
			Room: c.Room,
			Name: c.Name,
		}
		entries = append(entries, e)
	}
	payload, err := proto.AppendRoster(nil, entries)
	if err != nil {
		log.Printf("error appending roster: %v", err)
		return
	}
	for _, c := range cc {
		s.send(c, proto.TypeRoster, 0, payload)
	}
	s.rosterDirty = false
}

func (s *Server) handle(in Inbound) {
	if len(in.Data) == 0 {
		return
	}
	if in.Data[0] < 0x10 {
		s.handleHandshake(in)
		return
	}
	s.handleSession(in)
}

func (s *Server) findByKey(key [32]byte) (*Client, bool) {
	for _, c := range s.table.clients {
		if c.key == key {
			return c, true
		}
	}
	return nil, false
}

func (s *Server) admit(key [32]byte, p proto.FinishPayload, h2 []byte) proto.Reason {
	r, known := s.store.Lookup(key)

	switch p.Mode {
	case proto.ModeConnect:
		if !known {
			return proto.NotEnrolled
		}
	case proto.ModeEnroll:
		if !known {
			if !s.cfg.Enrollment {
				return proto.EnrollmentClosed
			}
			if s.limiter.GlobalBlocked(time.Now()) {
				return proto.TooManyAttempts
			}
			if !auth.Equal(auth.ClientProof(s.kpw, h2), p.Proof) {
				return proto.BadPassword
			}
			if !store.ValidName(p.Name) || s.store.NameTaken(p.Name) {
				return proto.BadName
			}
		}
	default:
		return proto.BadVersion
	}

	if known && r.Banned {
		return proto.Banned
	}
	_, ok := s.findByKey(key)
	if !ok && s.table.Len() >= s.cfg.MaxClients {
		return proto.ServerFull
	}
	return proto.Accepted
}

func (s *Server) expire(now time.Time) {
	expired := s.table.Expire(now, clientTimeout)
	for _, c := range expired {
		log.Printf("client %d (%s) timed out", c.ID, c.Name)
	}
	if len(expired) > 0 {
		s.rosterDirty = true
	}
	s.pending.Expire(now, pendingTimeout)
	s.limiter.Expire(now)
}

func (s *Server) RequestReload() {
	select {
	case s.reload <- struct{}{}:
	default:
	}
}

func (s *Server) reloadClients() {
	if err := s.store.Reload(); err != nil {
		log.Printf("reload clients: %v (keeping the old list)", err)
		return
	}
	for _, c := range s.table.All() {
		r, known := s.store.Lookup(c.key)
		if !known || r.Banned {
			why := "removed from the list"
			if known {
				why = "banned"
			}
			log.Printf("client %d (%s) %s: dropped", c.ID, c.Name, why)
			s.table.Remove(c.Addr)
			s.rosterDirty = true
			continue
		}
		if r.Name != c.Name {
			c.Name = r.Name
			s.rosterDirty = true
		}
	}
	log.Print("clients reloaded")
}

func (s *Server) readLoop(ctx context.Context) {
	defer close(s.in)
	buf := make([]byte, proto.MaxDatagram+1)
	for {
		n, addr, err := s.conn.ReadFromUDPAddrPort(buf)
		addr = netip.AddrPortFrom(addr.Addr().Unmap(), addr.Port())
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			log.Printf("read error: %v", err)
			continue
		}
		pkt := make([]byte, n)
		copy(pkt, buf[:n])
		select {
		case s.in <- Inbound{Data: pkt, From: addr}:
		case <-ctx.Done():
			return
		}
	}
}

func (s *Server) loop(ctx context.Context) {
	expire := time.NewTicker(expireEvery)
	roster := time.NewTicker(rosterEvery)
	defer expire.Stop()
	defer roster.Stop()
	for {
		select {
		case msg, ok := <-s.in:
			if !ok {
				return
			}
			s.handle(msg)

		case <-expire.C:
			s.expire(time.Now())
		case <-roster.C:
			s.broadcastRoster()
		case <-s.reload:
			s.reloadClients()
		case <-ctx.Done():
			return
		}
		if s.rosterDirty {
			s.broadcastRoster()
		}
	}
}

func (s *Server) Run(ctx context.Context) {
	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		s.readLoop(ctx)
	}()
	go func() {
		<-ctx.Done()
		s.conn.Close()
	}()
	s.loop(ctx)
	<-readDone
}
