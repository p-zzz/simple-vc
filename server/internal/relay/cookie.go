package relay

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"net/netip"
	"time"

	"golang.org/x/crypto/blake2b"
)

var ErrGenSecret = errors.New("error generating secret")

const (
	CookieLen    = 20
	CookieMaxAge = 30
)

type CookieMaker struct{ secret [32]byte }

func NewCookieMaker() (*CookieMaker, error) {
	c := &CookieMaker{}
	if _, err := rand.Read(c.secret[:]); err != nil {
		return nil, ErrGenSecret
	}
	return c, nil
}

func (c *CookieMaker) mac(addr netip.AddrPort, t uint32) []byte {
	h, err := blake2b.New(16, c.secret[:])
	if err != nil {
		panic(err)
	}
	as := addr.Addr().As16()
	h.Write(as[:])
	h.Write(binary.BigEndian.AppendUint16(nil, addr.Port()))
	h.Write(binary.BigEndian.AppendUint32(nil, t))
	return h.Sum(nil)
}

func (c *CookieMaker) Make(addr netip.AddrPort, now time.Time) []byte {
	t := uint32(now.Unix())
	cookie := binary.BigEndian.AppendUint32(nil, t)
	cookie = append(cookie, c.mac(addr, t)...)
	return cookie
}

func (c *CookieMaker) Check(cookie []byte, addr netip.AddrPort, now time.Time) bool {
	if len(cookie) != CookieLen {
		return false
	}
	t := binary.BigEndian.Uint32(cookie[0:4])
	cookieCheck := binary.BigEndian.AppendUint32(nil, t)
	cookieCheck = append(cookieCheck, c.mac(addr, t)...)
	age := now.Unix() - int64(t)
	return subtle.ConstantTimeCompare(cookie, cookieCheck) == 1 && age >= 0 && age <= CookieMaxAge
}
