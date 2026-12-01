package proto

import (
	"errors"
)

const Msg1Len = 32

var ErrNotConnect = errors.New("error not connection type")

func ParseConnect(data []byte) (cookie, msg1 []byte, err error) {
	if len(data) < 2 {
		return nil, nil, ErrTooShort
	}
	if data[0] != byte(TypeConnect) {
		return nil, nil, ErrNotConnect
	}
	n := int(data[1])
	if len(data) != 2+n+Msg1Len {
		return nil, nil, ErrBadLength
	}
	cookie = data[2 : 2+n]
	msg1 = append(msg1, data[2+n:]...)
	return cookie, msg1, nil
}

func AppendConnect(dst, cookie, msg1 []byte) ([]byte, error) {
	if len(cookie) > 255 {
		return nil, ErrCookieTooLong
	}
	if len(msg1) != Msg1Len {
		return nil, ErrBadLength
	}
	dst = append(dst, byte(TypeConnect), byte(len(cookie)))
	dst = append(dst, cookie...)
	dst = append(dst, msg1...)
	return dst, nil
}
