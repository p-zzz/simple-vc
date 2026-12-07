package auth

import (
	"crypto/subtle"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/blake2b"
)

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

func proof(label string, kpw [32]byte, h []byte) [32]byte {
	hash, err := blake2b.New(32, kpw[:])
	if err != nil {
		panic(err)
	}
	hash.Write([]byte(label))
	hash.Write(h)
	return [32]byte(hash.Sum(nil))
}

// BLAKE2b-256(key = kpw, "client" || h)   with h = h2
func ClientProof(kpw [32]byte, h []byte) [32]byte {
	return proof("client", kpw, h)
}

// BLAKE2b-256(key = kpw, "server" || h)   with h = h3
func ServerProof(kpw [32]byte, h []byte) [32]byte {
	return proof("server", kpw, h)
}

// constant-time comparison
func Equal(a, b [32]byte) bool {
	return subtle.ConstantTimeCompare(a[:], b[:]) == 1
}
