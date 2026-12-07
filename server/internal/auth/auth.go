package auth

import "golang.org/x/crypto/argon2"

const (
	argonTime    = 2
	argonMemory  = 64 * 1024 // 64 MiB
	argonThreads = 1
	keyLen       = 32
)

func DeriveKey(password string, salt [16]byte) [32]byte {
	b := argon2.IDKey([]byte(password), salt[:], argonTime, argonMemory, argonThreads, keyLen)
	return [32]byte(b)
}
