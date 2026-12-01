package proto

import "errors"

const Msg2Len = 96

var ErrNotAccept = errors.New("error not accept type")

func ParseAccept(data []byte) (msg2 []byte, err error) {
	if len(data) < 1 {
		return nil, ErrTooShort
	}
	if data[0] != byte(TypeAccept) {
		return nil, ErrNotAccept
	}
	if len(data) != Msg2Len+1 {
		return nil, ErrBadLength
	}
	msg2 = append(msg2, data[1:]...)
	return msg2, nil
}

func AppendAccept(dst, msg2 []byte) ([]byte, error) {
	if len(msg2) != Msg2Len {
		return nil, ErrBadLength
	}
	dst = append(dst, byte(TypeAccept))
	dst = append(dst, msg2...)
	return dst, nil
}
