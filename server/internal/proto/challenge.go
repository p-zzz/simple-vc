package proto

import "errors"

var ErrCookieTooLong = errors.New("cookie too long")
var ErrBadLength = errors.New("length too short or too long")
var ErrNotChallenge = errors.New("not a challenge type")

// Only for tests
func ParseChallenge(data []byte) (cookie []byte, salt [16]byte, err error) {
	if len(data) < 2 {
		return nil, [16]byte{}, ErrTooShort
	}
	if data[0] != byte(TypeChallenge) {
		return nil, [16]byte{}, ErrNotChallenge
	}
	n := int(data[1])
	if len(data) != 2+n+16 {
		return nil, [16]byte{}, ErrBadLength
	}
	cookie = data[2 : 2+n]
	copy(salt[:], data[2+n:])
	return cookie, salt, nil
}

func AppendChallenge(dst, cookie []byte, salt [16]byte) ([]byte, error) {
	if len(cookie) > 255 {
		return nil, ErrCookieTooLong
	}
	dst = append(dst, byte(TypeChallenge), byte(len(cookie)))
	dst = append(dst, cookie...)
	dst = append(dst, salt[:]...)
	return dst, nil
}
