// FINISH has two layers, so it needs two pairs of functions.
// The outer layer is the packet, type | Noise message 3,
// which is opaque bytes until Noise decrypts it.
// The inner layer is the payload mode | name_len | name | proof,
// which only exists after the server runs message 3.
// They're parsed at different moments, so keep them separate.

package proto

import (
	"errors"
	"unicode/utf8"
)

var ErrNotFinish = errors.New("error not finish type")
var ErrBadMode = errors.New("error bad mode")

const (
	ModeConnect = 0
	ModeEnroll  = 1
	//	MaxNameLen  = 32
	ProofLen = 32

	// // client key 48 bytes + 16 byte tag + payload
	// payload min 2 bytes (mode 0) and at most 2 + 32 + 32 (longest name)
	MinMsg3Len = 66
	MaxMsg3Len = 130
)

type FinishPayload struct {
	Mode  uint8
	Name  string
	Proof [ProofLen]byte // only meaningful when Mode == ModeEnroll
}

// outer layer
func AppendFinish(dst, msg3 []byte) ([]byte, error) {
	if len(msg3) > MaxMsg3Len || len(msg3) < MinMsg3Len {
		return nil, ErrBadLength
	}
	dst = append(dst, byte(TypeFinish))
	dst = append(dst, msg3...)
	return dst, nil
}

func ParseFinish(data []byte) (msg3 []byte, err error) {
	if len(data) < 1 || len(data)-1 < MinMsg3Len {
		return nil, ErrTooShort
	}
	if len(data)-1 > MaxMsg3Len {
		return nil, ErrTooLong
	}
	if Type(data[0]) != TypeFinish {
		return nil, ErrNotFinish
	}
	msg3 = append(msg3, data[1:]...)
	return msg3, nil
}

// inner layer
func AppendFinishPayload(dst []byte, p FinishPayload) ([]byte, error) {
	nameLen := len(p.Name)
	switch p.Mode {
	case ModeConnect:
		if nameLen != 0 {
			return nil, ErrBadName
		}
		dst = append(dst, p.Mode, byte(len(p.Name)))
		dst = append(dst, p.Name...)
		return dst, nil
	case ModeEnroll:
		if nameLen < 1 || nameLen > 32 || !utf8.Valid([]byte(p.Name)) {
			return nil, ErrBadName
		}
		dst = append(dst, p.Mode, byte(nameLen))
		dst = append(dst, p.Name...)
		dst = append(dst, p.Proof[:]...)
		return dst, nil
	default:
		return nil, ErrBadMode
	}
}

func ParseFinishPayload(data []byte) (FinishPayload, error) {
	if len(data) < 2 {
		return FinishPayload{}, ErrTooShort
	}
	mode := data[0]
	nameLen := int(data[1])
	switch mode {
	case ModeConnect:
		if nameLen != 0 {
			return FinishPayload{}, ErrBadName
		}
		if len(data) != 2 {
			return FinishPayload{}, ErrBadLength
		}
		return FinishPayload{Mode: mode}, nil
	case ModeEnroll:
		if nameLen < 1 || nameLen > MaxNameLen {
			return FinishPayload{}, ErrBadName
		}
		if len(data) != 2+nameLen+ProofLen {
			return FinishPayload{}, ErrBadLength
		}
		name := data[2 : 2+nameLen]
		if !utf8.Valid(name) {
			return FinishPayload{}, ErrBadName
		}
		p := FinishPayload{Mode: mode, Name: string(name)}
		copy(p.Proof[:], data[2+nameLen:])
		return p, nil
	default:
		return FinishPayload{}, ErrBadMode
	}
}
