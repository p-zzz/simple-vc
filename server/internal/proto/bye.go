package proto

func ParseBye(plain []byte) error {
	if len(plain) > 0 {
		return ErrTooLong
	}
	return nil
}
