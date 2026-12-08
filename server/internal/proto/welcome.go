package proto

import (
	"encoding/binary"
)

type Welcome struct {
	ID         uint16
	MaxBitrate uint32
	MaxClients uint8
	Rooms      uint8
	Proof      [32]byte
	HasProof   bool // server proof is only present for mode 1
}

func ParseWelcome(data []byte) (Welcome, error) {
	var w Welcome
	switch len(data) {
	// no proof
	case 8:
	case 40:
		w.HasProof = true
		w.Proof = [32]byte(data[8:40])
	default:
		return Welcome{}, ErrBadLength
	}
	w.ID = binary.BigEndian.Uint16(data[0:2])
	w.MaxBitrate = binary.BigEndian.Uint32(data[2:6])
	w.MaxClients = data[6]
	w.Rooms = data[7]
	return w, nil
}

func AppendWelcome(dst []byte, w Welcome) []byte {
	dst = binary.BigEndian.AppendUint16(dst, w.ID)
	dst = binary.BigEndian.AppendUint32(dst, w.MaxBitrate)
	dst = append(dst, w.MaxClients, w.Rooms)
	if w.HasProof {
		dst = append(dst, w.Proof[:]...)
	}
	return dst
}
