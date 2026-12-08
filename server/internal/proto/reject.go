package proto

import "errors"

type Reason uint8

var ErrNotReject = errors.New("not a reject type")

const (
	Accepted         Reason = 0x00
	BadVersion       Reason = 0x01
	ServerFull       Reason = 0x02
	NotEnrolled      Reason = 0x03
	Banned           Reason = 0x04
	EnrollmentClosed Reason = 0x05
	BadPassword      Reason = 0x06
	BadName          Reason = 0x07
	TooManyAttempts  Reason = 0x08
	TryAgain         Reason = 0x09
)

// Only for tests
func ParseReject(data []byte) (Reason, error) {
	if len(data) != 2 {
		return 0, ErrBadLength
	}
	if data[0] != byte(TypeReject) {
		return 0, ErrNotReject
	}
	return Reason(data[1]), nil
}

func AppendReject(dst []byte, r Reason) []byte {
	dst = append(dst, byte(TypeReject), byte(r))
	return dst
}
