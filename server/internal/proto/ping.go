package proto

import "encoding/binary"

type Ping struct {
	Token uint32
	Room  uint8
}

type Pong struct {
	Token uint32
}

const (
	PingLen = 5
	PongLen = 4
)

func ParsePing(plain []byte) (Ping, error) {
	if len(plain) < PingLen {
		return Ping{}, ErrTooShort
	}
	if len(plain) > PingLen {
		return Ping{}, ErrTooLong
	}
	p := Ping{
		Token: binary.BigEndian.Uint32(plain[0:4]),
		Room:  plain[4],
	}
	return p, nil
}

func ParsePong(plain []byte) (Pong, error) {
	if len(plain) < PongLen {
		return Pong{}, ErrTooShort
	}
	if len(plain) > PongLen {
		return Pong{}, ErrTooLong
	}
	p := Pong{Token: binary.BigEndian.Uint32(plain[0:4])}
	return p, nil
}

func AppendPing(dst []byte, p Ping) []byte {
	dst = binary.BigEndian.AppendUint32(dst, p.Token)
	dst = append(dst, p.Room)
	return dst
}

func AppendPong(dst []byte, p Pong) []byte {
	dst = binary.BigEndian.AppendUint32(dst, p.Token)
	return dst
}
