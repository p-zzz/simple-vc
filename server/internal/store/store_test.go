package store

import (
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func testKey(b byte) [32]byte {
	var k [32]byte
	for i := range k {
		k[i] = b
	}
	return k
}

func keyHex(b byte) string {
	k := testKey(b)
	return hex.EncodeToString(k[:])
}

func tempPath(t *testing.T) string {
	t.Helper()
	return filepath.Join(t.TempDir(), "clients.txt")
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("writing %s: %v", path, err)
	}
}

func mustOpen(t *testing.T, path string) *Store {
	t.Helper()
	s, err := Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	return s
}

func mustAdd(t *testing.T, s *Store, r Record) {
	t.Helper()
	if err := s.Add(r); err != nil {
		t.Fatalf("Add(%q): %v", r.Name, err)
	}
}

// Open

func TestOpenMissingFile(t *testing.T) {
	s := mustOpen(t, tempPath(t))
	if _, ok := s.Lookup(testKey(1)); ok {
		t.Error("empty store found a key")
	}
}

func TestOpenEmptyFile(t *testing.T) {
	path := tempPath(t)
	writeFile(t, path, "")
	s := mustOpen(t, path)
	if _, ok := s.Lookup(testKey(1)); ok {
		t.Error("empty store found a key")
	}
}

func TestOpenReadsRecords(t *testing.T) {
	path := tempPath(t)
	writeFile(t, path, "# a comment\n\n"+
		keyHex(1)+"  ok      john\n"+
		"   \n"+
		keyHex(2)+"  banned  john doe\n"+
		"# another comment\n"+
		keyHex(3)+" ok søren\n")
	s := mustOpen(t, path)

	cases := []struct {
		key    byte
		name   string
		banned bool
	}{
		{1, "john", false},
		{2, "john doe", true}, // spaces in a name
		{3, "søren", false},   // multi-byte name, single space separator
	}
	for _, tc := range cases {
		r, ok := s.Lookup(testKey(tc.key))
		if !ok {
			t.Errorf("key %d not found", tc.key)
			continue
		}
		if r.Name != tc.name || r.Banned != tc.banned || r.Key != testKey(tc.key) {
			t.Errorf("key %d = %+v, want name %q banned %v", tc.key, r, tc.name, tc.banned)
		}
	}
}

func TestOpenErrors(t *testing.T) {
	cases := []struct {
		name    string
		content string
		line    int // the line number the error must mention
	}{
		{"key too short", "abcd  ok  john\n", 1},
		{"key not hex", strings.Repeat("zz", 32) + "  ok  john\n", 1},
		{"key too long", keyHex(1) + "00  ok  john\n", 1},
		{"missing name", keyHex(1) + "  ok\n", 1},
		{"key only", keyHex(1) + "\n", 1},
		{"unknown status", keyHex(1) + "  bnaned  john\n", 1},
		{"duplicate key", keyHex(1) + " ok john\n" + keyHex(1) + " ok other\n", 2},
		{"duplicate name, other case", keyHex(1) + " ok john\n" + keyHex(2) + " ok JOHN\n", 2},
		{"name too long", keyHex(1) + " ok " + strings.Repeat("a", 33) + "\n", 1},
		{"name too long in bytes, not characters", keyHex(1) + " ok Ελληνικά-ονόματα-μακριά\n", 1},
		{"name not UTF-8", keyHex(1) + " ok jo\xffhn\n", 1},
		{"name with a control character", keyHex(1) + " ok jo\thn\n", 1},
		{"line numbers count comments and blanks", "# c\n\n" + keyHex(1) + " nope john\n", 3},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := tempPath(t)
			writeFile(t, path, tc.content)
			_, err := Open(path)
			if err == nil {
				t.Fatal("Open accepted a bad file")
			}
			if want := fmt.Sprintf(":%d:", tc.line); !strings.Contains(err.Error(), want) {
				t.Errorf("error %q does not mention line %d", err, tc.line)
			}
		})
	}
}

// Lookup and NameTaken

func TestLookupUnknownKey(t *testing.T) {
	s := mustOpen(t, tempPath(t))
	r, ok := s.Lookup(testKey(9)) // must not panic
	if ok || r != (Record{}) {
		t.Errorf("Lookup(unknown) = %+v, %v", r, ok)
	}
}

func TestLookupReturnsACopy(t *testing.T) {
	s := mustOpen(t, tempPath(t))
	mustAdd(t, s, Record{Key: testKey(1), Name: "john"})
	r, _ := s.Lookup(testKey(1))
	r.Banned = true // changing the copy...
	again, _ := s.Lookup(testKey(1))
	if again.Banned {
		t.Error("changing a looked-up record changed the store")
	}
}

func TestNameTakenIgnoresCase(t *testing.T) {
	s := mustOpen(t, tempPath(t))
	mustAdd(t, s, Record{Key: testKey(1), Name: "John"})
	for name, want := range map[string]bool{
		"John": true, "john": true, "JOHN": true, "johnny": false, "jon": false, "": false,
	} {
		if got := s.NameTaken(name); got != want {
			t.Errorf("NameTaken(%q) = %v, want %v", name, got, want)
		}
	}
}

// Add

func TestAddPersists(t *testing.T) {
	path := tempPath(t) // does not exist yet: Add must create it
	s := mustOpen(t, path)
	mustAdd(t, s, Record{Key: testKey(1), Name: "john"})
	mustAdd(t, s, Record{Key: testKey(2), Name: "john doe", Banned: true})
	mustAdd(t, s, Record{Key: testKey(3), Name: "søren"})

	again := mustOpen(t, path) // a fresh store, read from the file
	for _, want := range []Record{
		{testKey(1), "john", false},
		{testKey(2), "john doe", true},
		{testKey(3), "søren", false},
	} {
		got, ok := again.Lookup(want.Key)
		if !ok || got != want {
			t.Errorf("after reopening: got %+v (found %v), want %+v", got, ok, want)
		}
	}
}

func TestSaveFileHygiene(t *testing.T) {
	path := tempPath(t)
	s := mustOpen(t, path)
	mustAdd(t, s, Record{Key: testKey(1), Name: "john"})

	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("file mode = %o, want 600", info.Mode().Perm())
	}
	if _, err := os.Stat(path + ".tmp"); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("temporary file left behind: %v", err)
	}
}

func TestAddRejectsDuplicates(t *testing.T) {
	path := tempPath(t)
	s := mustOpen(t, path)
	mustAdd(t, s, Record{Key: testKey(1), Name: "john"})

	if err := s.Add(Record{Key: testKey(1), Name: "other"}); !errors.Is(err, ErrDuplicateKey) {
		t.Errorf("same key: err = %v, want ErrDuplicateKey", err)
	}
	if err := s.Add(Record{Key: testKey(2), Name: "JOHN"}); !errors.Is(err, ErrNameTaken) {
		t.Errorf("same name, other case: err = %v, want ErrNameTaken", err)
	}
	if _, ok := s.Lookup(testKey(2)); ok {
		t.Error("a refused Add left the record in memory")
	}
	if _, ok := mustOpen(t, path).Lookup(testKey(2)); ok {
		t.Error("a refused Add reached the file")
	}
}

func TestAddRollsBackWhenSaveFails(t *testing.T) {
	// the directory does not exist, so saving must fail
	path := filepath.Join(t.TempDir(), "no-such-dir", "clients.txt")
	s := mustOpen(t, path)
	if err := s.Add(Record{Key: testKey(1), Name: "john"}); err == nil {
		t.Fatal("Add succeeded although the file cannot be written")
	}
	if _, ok := s.Lookup(testKey(1)); ok {
		t.Error("memory and file are out of step: record kept after a failed save")
	}
}

// SetBanned

func TestSetBannedPersists(t *testing.T) {
	path := tempPath(t)
	s := mustOpen(t, path)
	mustAdd(t, s, Record{Key: testKey(1), Name: "john"})

	if err := s.SetBanned(testKey(1), true); err != nil {
		t.Fatalf("SetBanned(true): %v", err)
	}
	if r, _ := mustOpen(t, path).Lookup(testKey(1)); !r.Banned {
		t.Error("ban not saved")
	}
	if err := s.SetBanned(testKey(1), false); err != nil {
		t.Fatalf("SetBanned(false): %v", err)
	}
	if r, _ := mustOpen(t, path).Lookup(testKey(1)); r.Banned {
		t.Error("unban not saved")
	}
}

func TestSetBannedUnknownKey(t *testing.T) {
	s := mustOpen(t, tempPath(t))
	if err := s.SetBanned(testKey(9), true); !errors.Is(err, ErrNotKey) {
		t.Errorf("err = %v, want ErrNotKey", err)
	}
}

// Reload

func TestReloadPicksUpEdits(t *testing.T) {
	path := tempPath(t)
	s := mustOpen(t, path)
	mustAdd(t, s, Record{Key: testKey(1), Name: "john"})

	// someone edits the file by hand: bans john, adds a friend
	writeFile(t, path, keyHex(1)+"  banned  john\n"+keyHex(2)+"  ok      anna\n")
	if err := s.Reload(); err != nil {
		t.Fatalf("Reload: %v", err)
	}
	if r, _ := s.Lookup(testKey(1)); !r.Banned {
		t.Error("the ban in the edited file was not picked up")
	}
	if r, ok := s.Lookup(testKey(2)); !ok || r.Name != "anna" {
		t.Errorf("the new friend was not picked up: %+v, %v", r, ok)
	}
}

func TestReloadBrokenFileKeepsOldData(t *testing.T) {
	path := tempPath(t)
	s := mustOpen(t, path)
	mustAdd(t, s, Record{Key: testKey(1), Name: "john"})

	writeFile(t, path, "this is not a valid line\n")
	if err := s.Reload(); err == nil {
		t.Fatal("Reload accepted a broken file")
	}
	if r, ok := s.Lookup(testKey(1)); !ok || r.Name != "john" {
		t.Errorf("a failed Reload damaged the live data: %+v, %v", r, ok)
	}
}

func TestReloadMissingFileKeepsOldData(t *testing.T) {
	path := tempPath(t)
	s := mustOpen(t, path)
	mustAdd(t, s, Record{Key: testKey(1), Name: "john"})

	if err := os.Remove(path); err != nil {
		t.Fatalf("remove: %v", err)
	}
	if err := s.Reload(); err == nil {
		t.Fatal("Reload succeeded without a file")
	}
	if _, ok := s.Lookup(testKey(1)); !ok {
		t.Error("a failed Reload emptied the store")
	}
}

// A hand edit that was not reloaded yet must not be undone by the next save.
func TestSaveRefusesWhenFileChangedOnDisk(t *testing.T) {
	path := tempPath(t)
	s := mustOpen(t, path)
	mustAdd(t, s, Record{Key: testKey(1), Name: "john"})

	edited := keyHex(1) + "  banned  john\n"
	writeFile(t, path, edited) // the admin bans john, but does not reload

	if err := s.Add(Record{Key: testKey(2), Name: "anna"}); !errors.Is(err, ErrChanged) {
		t.Fatalf("Add after a hand edit: err = %v, want ErrChanged", err)
	}
	if err := s.SetBanned(testKey(1), false); !errors.Is(err, ErrChanged) {
		t.Fatalf("SetBanned after a hand edit: err = %v, want ErrChanged", err)
	}
	if got, _ := os.ReadFile(path); string(got) != edited {
		t.Errorf("the hand edit was overwritten:\n%s", got)
	}
	if _, ok := s.Lookup(testKey(2)); ok {
		t.Error("a refused Add left the record in memory")
	}

	// after a reload, saving works again and keeps the edit
	if err := s.Reload(); err != nil {
		t.Fatalf("Reload: %v", err)
	}
	mustAdd(t, s, Record{Key: testKey(2), Name: "anna"})
	if r, _ := mustOpen(t, path).Lookup(testKey(1)); !r.Banned {
		t.Error("the ban was lost after reload and save")
	}
}

// A file created by hand after the store found none is also a change.
func TestSaveRefusesWhenFileAppeared(t *testing.T) {
	path := tempPath(t)
	s := mustOpen(t, path) // no file yet
	writeFile(t, path, keyHex(1)+"  ok  john\n")
	if err := s.Add(Record{Key: testKey(2), Name: "anna"}); !errors.Is(err, ErrChanged) {
		t.Fatalf("err = %v, want ErrChanged", err)
	}
}
