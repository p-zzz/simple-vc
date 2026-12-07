package auth

import (
	"bytes"
	"encoding/hex"
	"testing"
)

// test inputs: the key is the bytes 0..31, the handshake hash is the bytes 0..63
func testKpw() [32]byte {
	var k [32]byte
	for i := range k {
		k[i] = byte(i)
	}
	return k
}

func testHash() []byte {
	h := make([]byte, 64)
	for i := range h {
		h[i] = byte(i)
	}
	return h
}

func hex32(p [32]byte) string { return hex.EncodeToString(p[:]) }

// Reference values from Python's hashlib.blake2b(label + h, key=kpw, digest_size=32).
func TestProofReferenceValues(t *testing.T) {
	kpw, h := testKpw(), testHash()

	if got, want := hex32(ClientProof(kpw, h)), "2453890b8cc927eda3245ea8adaca98b72e35158eadaf7371e0d2eddc34143e2"; got != want {
		t.Errorf("client proof:\n got %s\nwant %s", got, want)
	}
	if got, want := hex32(ServerProof(kpw, h)), "f40d02d074bb493284307e1d76cec348d0d5facc49f2ff872fad393755cb1569"; got != want {
		t.Errorf("server proof:\n got %s\nwant %s", got, want)
	}

	// one byte different in the handshake hash: bound to this handshake
	h2 := make([]byte, 64)
	for i := range h2 {
		h2[i] = byte(i + 1)
	}
	if got, want := hex32(ClientProof(kpw, h2)), "fe4c31e4c648a81134d070b84045d6560c6d11b318d5564833db1184dec920c2"; got != want {
		t.Errorf("client proof, other hash:\n got %s\nwant %s", got, want)
	}

	// a different password key
	var kpw2 [32]byte
	for i := range kpw2 {
		kpw2[i] = byte(i + 1)
	}
	if got, want := hex32(ClientProof(kpw2, h)), "6bd7985cc2a6aa9b8c1579a34a3a40e7258129732915e0c33bcf276862596a3a"; got != want {
		t.Errorf("client proof, other key:\n got %s\nwant %s", got, want)
	}
}

func TestClientAndServerProofsDiffer(t *testing.T) {
	// same key, same hash: only the label separates them, so one cannot be replayed as the other
	kpw, h := testKpw(), testHash()
	if ClientProof(kpw, h) == ServerProof(kpw, h) {
		t.Error("client and server proofs are identical for the same inputs")
	}
}

func TestProofDoesNotChangeItsInput(t *testing.T) {
	kpw, h := testKpw(), testHash()
	before := bytes.Clone(h)
	ClientProof(kpw, h)
	ServerProof(kpw, h)
	if !bytes.Equal(h, before) {
		t.Error("a proof function modified the handshake hash it was given")
	}
}

func TestProofIsDeterministic(t *testing.T) {
	kpw, h := testKpw(), testHash()
	if ClientProof(kpw, h) != ClientProof(kpw, h) {
		t.Error("the same inputs gave different proofs")
	}
}

func TestEqual(t *testing.T) {
	kpw, h := testKpw(), testHash()
	a := ClientProof(kpw, h)
	b := ClientProof(kpw, h)
	if !Equal(a, b) {
		t.Error("equal proofs compared as different")
	}
	for i := range b {
		c := b
		c[i] ^= 0x01 // arrays are copied by value, so b is untouched
		if Equal(a, c) {
			t.Errorf("proofs differing in byte %d compared as equal", i)
		}
	}
}
