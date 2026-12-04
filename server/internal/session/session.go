package session

import (
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"math"
	"voip-server/internal/proto"

	"golang.org/x/crypto/chacha20poly1305"
)

var ErrCounterExhausted = errors.New("error counter exhausted")
var ErrAuth = errors.New("error bad authorization")

type Session struct {
	sendAEAD cipher.AEAD // from "crypto/cipher"
	recvAEAD cipher.AEAD
	sendCtr  uint64
	window   ReplayWindow
}

// Not safe for concurrent use. Server's single goroutine owns all the sessions
func New(sendKey, recvKey [32]byte) (*Session, error) {
	send, err := chacha20poly1305.New(sendKey[:])
	if err != nil {
		return nil, err
	}
	recv, err := chacha20poly1305.New(recvKey[:])
	if err != nil {
		return nil, err
	}
	return &Session{sendAEAD: send, recvAEAD: recv}, nil
}

func nonce(counter uint64) [12]byte {
	n := [12]byte{}
	binary.LittleEndian.PutUint64(n[4:], counter)
	return n
}

func (s *Session) Seal(dst []byte, t proto.Type, id uint16, plaintext []byte) ([]byte, error) {
	c := s.sendCtr
	if c == math.MaxUint64 {
		return nil, ErrCounterExhausted
	}
	s.sendCtr++
	var hdr [11]byte
	proto.PutHeader(hdr[:], proto.Header{Type: t, ID: id, Counter: c})
	dst = append(dst, hdr[:]...)
	n := nonce(c)
	dst = s.sendAEAD.Seal(dst, n[:], plaintext, hdr[:])
	return dst, nil
}

func (s *Session) Open(dst, packet []byte) ([]byte, error) {
	if len(packet) < 27 {
		return nil, proto.ErrTooShort
	}
	counter := binary.BigEndian.Uint64(packet[3:11])
	if !s.window.Check(counter) {
		return nil, ErrReplay
	}
	n := nonce(counter)
	plain, err := s.recvAEAD.Open(dst, n[:], packet[11:], packet[:11])
	if err != nil {
		return nil, ErrAuth
	}
	s.window.Accept(counter)
	return plain, nil
}
