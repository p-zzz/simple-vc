package store

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"slices"
	"strings"

	"github.com/flynn/noise"
	"golang.org/x/crypto/curve25519"
)

var ErrIO = errors.New("error opening file")
var ErrNameTaken = errors.New("error duplicate name")
var ErrDuplicateKey = errors.New("error duplicate key")
var ErrNotKey = errors.New("error key doesn't exist")

type Record struct {
	Key    [32]byte
	Name   string
	Banned bool
}

type Store struct {
	m    map[[32]byte]*Record
	path string
}

func newStore() *Store {
	return &Store{m: make(map[[32]byte]*Record), path: ""}
}

func Open(path string) (*Store, error) {
	s := newStore()
	s.path = path

	f, err := os.Open(path)
	if errors.Is(err, fs.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		keyHex, rest, _ := strings.Cut(line, " ")
		status, name, _ := strings.Cut(strings.TrimSpace(rest), " ")
		name = strings.TrimSpace(name)

		raw, err := hex.DecodeString(keyHex)
		if err != nil || len(raw) != 32 {
			return nil, fmt.Errorf("%s:%d: key must be 64 hex characters", path, lineNo)
		}
		if name == "" {
			return nil, fmt.Errorf("%s:%d: missing name", path, lineNo)
		}
		var banned bool
		switch status {
		case "ok":
		case "banned":
			banned = true
		default:
			return nil, fmt.Errorf("%s:%d: status must be ok or banned, got %q", path, lineNo, status)
		}

		var key [32]byte
		copy(key[:], raw)
		// TODO: refuse a duplicate key or name (case-insensitive) with the line number
		if _, ok := s.m[key]; ok {
			return nil, fmt.Errorf("%s:%d: duplicate key, %x", path, lineNo, key)
		}
		if s.NameTaken(name) {
			return nil, fmt.Errorf("%s:%d: duplicate name %q", path, lineNo, name)
		}
		s.m[key] = &Record{Key: key, Name: name, Banned: banned}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Store) save() error {
	recs := make([]*Record, 0, len(s.m))
	for _, r := range s.m {
		recs = append(recs, r)
	}
	slices.SortFunc(recs, func(a, b *Record) int {
		return strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name))
	})

	tmp := s.path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	w := bufio.NewWriter(f)
	fmt.Fprintln(w, "# key (hex)                                                       status  name")
	for _, r := range recs {
		status := "ok"
		if r.Banned {
			status = "banned"
		}
		fmt.Fprintf(w, "%x  %-6s  %s\n", r.Key, status, r.Name)
	}
	if err := w.Flush(); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, s.path)
}

func (s *Store) Lookup(key [32]byte) (Record, bool) {
	elem, ok := s.m[key]
	if !ok {
		return Record{}, false
	}
	return *elem, true
}

func (s *Store) NameTaken(name string) bool {
	for _, r := range s.m {
		if strings.EqualFold(r.Name, name) {
			return true
		}
	}
	return false
}

func (s *Store) Add(r Record) error {
	if _, ok := s.m[r.Key]; ok {
		return ErrDuplicateKey
	}
	if s.NameTaken(r.Name) {
		return ErrNameTaken
	}
	s.m[r.Key] = &r
	if err := s.save(); err != nil {
		delete(s.m, r.Key)
		return err
	}
	return nil
}

func (s *Store) SetBanned(key [32]byte, banned bool) error {
	rec, ok := s.m[key]
	if !ok {
		return ErrNotKey
	}
	old := rec.Banned
	rec.Banned = banned
	if err := s.save(); err != nil {
		rec.Banned = old
		return err
	}
	return nil
}

// re-read the file (for SIGHUP)
func (s *Store) Reload() error {
	if _, err := os.Stat(s.path); err != nil {
		return err
	}
	fresh, err := Open(s.path)
	if err != nil {
		return err
	}
	s.m = fresh.m
	return nil
}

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

//func DeriveKey(password string, salt [16]byte) [32]byte   // argon2.IDKey with t=2, m=64 MiB, p=1
