package proto

import "errors"

const MinHelloLen = 128

var ErrNotHello = errors.New("not a hello type")

func ParseHello(data []byte) (version uint8, err error) {
	if len(data) < MinHelloLen {
		return 0, ErrTooShort // return version 0 as error
	}
	if data[0] != byte(TypeHello) {
		return 0, ErrNotHello
	}
	return data[1], nil
}
