package proto

import (
	"encoding/binary"
	"errors"
)

type Flags uint8

const (
	VoiceHeaderLen = 3

	FlagEnd Flags = 0x01
)

var ErrEmptyFrame = errors.New("END not set and empty frame")

type Voice struct {
	FrameSeq uint16
	Flags    Flags
	Opus     []byte
}

func ParseVoice(plain []byte) (Voice, error) {
	if len(plain) < VoiceHeaderLen {
		return Voice{}, ErrTooShort
	}
	v := Voice{
		FrameSeq: binary.BigEndian.Uint16(plain[0:2]),
		Flags:    Flags(plain[2]),
		Opus:     plain[VoiceHeaderLen:], // only valid as long as buffer is
	}
	if len(v.Opus) == 0 && v.Flags&FlagEnd == 0 {
		return Voice{}, ErrEmptyFrame
	}
	return v, nil
}
