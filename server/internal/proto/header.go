package proto

import (
	"encoding/binary"
	"errors"
)

type Type uint8

const (
	TypeHello     Type = 0x01
	TypeChallenge Type = 0x02
	//	TypeWelcome   Type = 0x03		unused for now
	TypeReject  Type = 0x04
	TypeConnect Type = 0x05
	TypeAccept  Type = 0x06
	TypeFinish  Type = 0x07
	TypeVoice   Type = 0x10
	TypePing    Type = 0x11
	TypePong    Type = 0x12
	TypeBye     Type = 0x13
	TypeRoster  Type = 0x14
	TypeWelcome Type = 0x15
)

const (
	HeaderLen     = 11
	TagLen        = 16
	MinSessionLen = HeaderLen + TagLen

	FirstSessionType Type = 0x10
)

var ErrTooShort = errors.New("packet too short")
var ErrTooLong = errors.New("packet too long")
var ErrNotSession = errors.New("not a session type")

type Header struct {
	Type    Type
	ID      uint16
	Counter uint64
}

func ParseHeader(pkt []byte) (Header, []byte, error) {
	if len(pkt) < MinSessionLen {
		return Header{}, nil, ErrTooShort
	}
	if len(pkt) > MaxDatagram {
		return Header{}, nil, ErrTooLong
	}
	if Type(pkt[0]) < FirstSessionType {
		return Header{}, nil, ErrNotSession
	}
	h := Header{
		Type:    Type(pkt[0]),
		ID:      binary.BigEndian.Uint16(pkt[1:3]),
		Counter: binary.BigEndian.Uint64(pkt[3:11]),
	}
	return h, pkt[HeaderLen:], nil
}

func PutHeader(dst []byte, h Header) {
	_ = dst[HeaderLen-1] // panic if dst too short
	dst[0] = byte(h.Type)
	binary.BigEndian.PutUint16(dst[1:3], h.ID)
	binary.BigEndian.PutUint64(dst[3:11], h.Counter)
}
