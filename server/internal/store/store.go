package store

import (
	"bufio"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
	"voip-server/internal/proto"
)

var ErrIO = errors.New("error opening file")
var ErrNameTaken = errors.New("error duplicate name")
var ErrDuplicateKey = errors.New("error duplicate key")
var ErrNotKey = errors.New("error key doesn't exist")
var ErrChanged = errors.New("clients file changed on disk since it was read: reload first (SIGHUP)")

type Record struct {
	Key    [32]byte
	Name   string
	Banned bool
}

type Store struct {
	m     map[[32]byte]*Record
	path  string
	stamp stamp // the file as it was when last read or written
}

// stamp identifies one version of the clients file, so that save can tell
// whether someone edited it by hand since the store last read or wrote it.
type stamp struct {
	exists bool
	mod    time.Time
	size   int64
}

func stampOf(fi fs.FileInfo) stamp {
	return stamp{exists: true, mod: fi.ModTime(), size: fi.Size()}
}

func (a stamp) same(b stamp) bool {
	return a.exists == b.exists && a.mod.Equal(b.mod) && a.size == b.size
}

// stampPath stamps the file at path. A missing file gives the zero stamp.
func stampPath(path string) (stamp, error) {
	fi, err := os.Stat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return stamp{}, nil
	}
	if err != nil {
		return stamp{}, err
	}
	return stampOf(fi), nil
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
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	s.stamp = stampOf(fi)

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
		// the roster cannot carry a bad name, so refuse it here
		if !ValidName(name) {
			return nil, fmt.Errorf("%s:%d: bad name %q: at most %d bytes of UTF-8, no control characters",
				path, lineNo, name, proto.MaxNameLen)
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

// save writes the whole list. It refuses if the file was changed since the
// store last read or wrote it, because writing would undo those hand edits.
func (s *Store) save() error {
	cur, err := stampPath(s.path)
	if err != nil {
		return err
	}
	if !cur.same(s.stamp) {
		return ErrChanged
	}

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
	if err := os.Rename(tmp, s.path); err != nil {
		return err
	}
	// If this fails the stamp no longer matches the file, so the next save
	// refuses until a reload: safe, and only after a failing stat.
	s.stamp, _ = stampPath(s.path)
	return nil
}

func (s *Store) Lookup(key [32]byte) (Record, bool) {
	elem, ok := s.m[key]
	if !ok {
		return Record{}, false
	}
	return *elem, true
}

func ValidName(name string) bool {
	nameLen := len(name)
	if nameLen < 1 || nameLen > proto.MaxNameLen {
		return false
	}
	if !utf8.ValidString(name) {
		return false
	}
	for _, r := range name {
		if unicode.IsControl(r) {
			return false
		}
	}
	if name != strings.TrimSpace(name) {
		return false
	}
	return true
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
	if !ValidName(r.Name) {
		return proto.ErrBadName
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
	s.stamp = fresh.stamp
	return nil
}
