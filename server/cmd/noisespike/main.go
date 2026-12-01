package main

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"os"

	"github.com/flynn/noise"
	"golang.org/x/crypto/chacha20poly1305"
)

const (
	typ           = 0x01
	version uint8 = 1
)

func main() {
	suite := noise.NewCipherSuite(noise.DH25519, noise.CipherChaChaPoly, noise.HashBLAKE2b)

	serverKey, err := noise.DH25519.GenerateKeypair(rand.Reader)
	if err != nil {
		fmt.Printf("error generating server key: %v", err)
		os.Exit(1)
	}
	clientKey, err := noise.DH25519.GenerateKeypair(rand.Reader)
	if err != nil {
		fmt.Printf("error generating client key: %v", err)
		os.Exit(1)
	}

	c := noise.Config{
		CipherSuite:   suite,
		Pattern:       noise.HandshakeXX,
		Initiator:     false,
		StaticKeypair: serverKey,
		Prologue:      []byte("svc-voice-1"),
	}
	ssServer, err := noise.NewHandshakeState(c)
	if err != nil {
		fmt.Printf("error setting new handshake state (server): %v", err)
		os.Exit(1)
	}

	c.Initiator = true
	c.StaticKeypair = clientKey
	ssClient, err := noise.NewHandshakeState(c)
	if err != nil {
		fmt.Printf("error setting new handshake state (client): %v", err)
		os.Exit(1)
	}

	msg1, _, _, err := ssClient.WriteMessage(nil, nil)
	if err != nil {
		fmt.Printf("error writing msg1: %v", err)
		os.Exit(1)
	}
	fmt.Printf("msg1: %d bytes\n", len(msg1))

	_, _, _, err = ssServer.ReadMessage(nil, msg1)
	if err != nil {
		fmt.Printf("error reading msg1: %v", err)
		os.Exit(1)
	}

	msg2, _, _, err := ssServer.WriteMessage(nil, nil)
	if err != nil {
		fmt.Printf("error writing msg2: %v", err)
		os.Exit(1)
	}
	fmt.Printf("msg2: %d bytes\n", len(msg2))

	_, _, _, err = ssClient.ReadMessage(nil, msg2)
	if err != nil {
		fmt.Printf("error reading msg2: %v", err)
		os.Exit(1)
	}

	resC := ssClient.ChannelBinding()
	resS := ssServer.ChannelBinding()
	if len(resC) == len(resS) {
		for i, _ := range resC {
			if resC[i] != resS[i] {
				fmt.Print("bad channel binding\n")
				os.Exit(1)
			}
		}
	} else {
		fmt.Print("bad channel binding\n")
		os.Exit(1)
	}
	fmt.Print("good channel binding\n")

	payload := []byte{0, 0} // mode 0, name_len 0
	msg3, csC1, csC2, err := ssClient.WriteMessage(nil, payload)
	if err != nil {
		fmt.Printf("error writing msg3: %v", err)
		os.Exit(1)
	}
	fmt.Printf("msg3: %d bytes\n", len(msg3)) // expect 66
	fmt.Println(csC1 != nil, csC2 != nil)

	out, csS1, csS2, err := ssServer.ReadMessage(nil, msg3)
	if err != nil {
		fmt.Printf("error reading msg3: %v", err)
		os.Exit(1)
	}
	fmt.Println(csS1 != nil, csS2 != nil)
	fmt.Printf("%s", out)

	keyCheck := ssServer.PeerStatic()
	if len(keyCheck) == len(clientKey.Public) {
		for i, _ := range keyCheck {
			if keyCheck[i] != clientKey.Public[i] {
				fmt.Print("bad keys\n")
				os.Exit(1)
			}
		}
	} else {
		fmt.Print("bad keys\n")
		os.Exit(1)
	}
	fmt.Print("good keys\n")

	ct, _ := csC1.Encrypt(nil, nil, []byte("hello"))
	pt, err := csS1.Decrypt(nil, nil, ct)
	fmt.Println(string(pt))

	key := csC1.UnsafeKey()
	const counter uint64 = 0x0102030405060708

	csC1.SetNonce(counter)
	ct, _ = csC1.Encrypt(nil, nil, []byte("hello"))

	nonceL := make([]byte, 12)
	nonceB := make([]byte, 12)
	binary.LittleEndian.PutUint64(nonceL[4:], counter)
	binary.BigEndian.PutUint64(nonceB[4:], counter)

	aead, err := chacha20poly1305.New(key[:])
	if err != nil {
		fmt.Printf("error generating chachakey")
		os.Exit(1)
	}

	for name, n := range map[string][]byte{"little": nonceL, "big": nonceB} {
		pt, err := aead.Open(nil, n, ct, nil)
		fmt.Printf("%s: %q err=%v\n", name, pt, err)
	}

	//plainB, err
}
