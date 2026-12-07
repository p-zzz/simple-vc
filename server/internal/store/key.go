package store

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"

	"github.com/flynn/noise"
	"golang.org/x/crypto/curve25519"
)

func LoadOrCreateKey(path string) (noise.DHKey, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return createKey(path)
	}
	if err != nil {
		return noise.DHKey{}, err
	}
	return parseKey(path, data)
}

func parseKey(path string, data []byte) (noise.DHKey, error) {
	private, err := hex.DecodeString(strings.TrimSpace(string(data)))
	if err != nil || len(private) != 32 {
		return noise.DHKey{}, fmt.Errorf("%s: expected 64 hex characters", path)
	}
	public, err := curve25519.X25519(private, curve25519.Basepoint)
	if err != nil {
		return noise.DHKey{}, err
	}
	return noise.DHKey{Private: private, Public: public}, nil
}

func createKey(path string) (noise.DHKey, error) {
	kp, err := noise.DH25519.GenerateKeypair(rand.Reader)
	if err != nil {
		return noise.DHKey{}, err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return noise.DHKey{}, err
	}
	if _, err := fmt.Fprintf(f, "%x\n", kp.Private); err != nil {
		f.Close()
		os.Remove(path)
		return noise.DHKey{}, err
	}
	if err := f.Close(); err != nil {
		os.Remove(path)
		return noise.DHKey{}, err
	}
	return kp, nil
}
