package store

import (
	"bytes"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/curve25519"
)

func readFile(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading %s: %v", path, err)
	}
	return b
}

func TestKeyIsCreatedOnFirstRun(t *testing.T) {
	path := tempPath(t)
	key, err := LoadOrCreateKey(path)
	if err != nil {
		t.Fatalf("LoadOrCreateKey: %v", err)
	}
	if len(key.Private) != 32 || len(key.Public) != 32 {
		t.Fatalf("key sizes: private %d, public %d, want 32 and 32", len(key.Private), len(key.Public))
	}

	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("key file not created: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("file mode = %o, want 600", info.Mode().Perm())
	}
	want := hex.EncodeToString(key.Private) + "\n"
	if got := string(readFile(t, path)); got != want {
		t.Errorf("file contents = %q, want %q", got, want)
	}
	if len(want) != 65 {
		t.Errorf("expected 64 hex characters plus a newline, got %d bytes", len(want))
	}
}

func TestKeyIsStableAcrossRuns(t *testing.T) {
	// the property clients rely on when they pin the server's key
	path := tempPath(t)
	first, err := LoadOrCreateKey(path)
	if err != nil {
		t.Fatalf("first call: %v", err)
	}
	for i := 0; i < 3; i++ {
		again, err := LoadOrCreateKey(path)
		if err != nil {
			t.Fatalf("call %d: %v", i+2, err)
		}
		if !bytes.Equal(first.Private, again.Private) || !bytes.Equal(first.Public, again.Public) {
			t.Fatalf("call %d returned a different key", i+2)
		}
	}
}

func TestPublicKeyBelongsToPrivateKey(t *testing.T) {
	key, err := LoadOrCreateKey(tempPath(t))
	if err != nil {
		t.Fatalf("LoadOrCreateKey: %v", err)
	}
	want, err := curve25519.X25519(key.Private, curve25519.Basepoint)
	if err != nil {
		t.Fatalf("X25519: %v", err)
	}
	if !bytes.Equal(key.Public, want) {
		t.Errorf("public key %x does not match the private key (want %x)", key.Public, want)
	}
}

func TestKeysDifferBetweenFiles(t *testing.T) {
	a, err := LoadOrCreateKey(tempPath(t))
	if err != nil {
		t.Fatal(err)
	}
	b, err := LoadOrCreateKey(tempPath(t))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(a.Private, b.Private) {
		t.Error("two fresh keys are identical")
	}
}

func TestParseKeyKnownVector(t *testing.T) {
	// RFC 7748, section 6.1 (Alice): independent of our own code
	const private = "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"
	const public = "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"

	key, err := parseKey("test", []byte(private+"\n"))
	if err != nil {
		t.Fatalf("parseKey: %v", err)
	}
	if got := hex.EncodeToString(key.Private); got != private {
		t.Errorf("private = %s, want %s", got, private)
	}
	if got := hex.EncodeToString(key.Public); got != public {
		t.Errorf("public = %s, want %s", got, public)
	}
}

func TestParseKeyAcceptsHarmlessFormatting(t *testing.T) {
	const private = "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"
	cases := map[string]string{
		"no trailing newline": private,
		"unix newline":        private + "\n",
		"windows newline":     private + "\r\n",
		"surrounding spaces":  "  " + private + "  \n",
		"uppercase":           strings.ToUpper(private) + "\n",
	}
	for name, content := range cases {
		t.Run(name, func(t *testing.T) {
			key, err := parseKey("test", []byte(content))
			if err != nil {
				t.Fatalf("parseKey: %v", err)
			}
			if got := hex.EncodeToString(key.Private); got != private {
				t.Errorf("private = %s, want %s", got, private)
			}
		})
	}
}

func TestCorruptKeyFileIsRefusedAndLeftAlone(t *testing.T) {
	good := strings.Repeat("ab", 32)
	cases := map[string]string{
		"empty file":      "",
		"only a newline":  "\n",
		"not hex":         "this is not a key\n",
		"non-hex letters": strings.Repeat("zz", 32) + "\n",
		"63 characters":   good[:63] + "\n",
		"65 characters":   good + "a\n",
		"66 characters":   good + "ab\n", // valid hex, 33 bytes
		"two keys":        good + "\n" + good + "\n",
	}
	for name, content := range cases {
		t.Run(name, func(t *testing.T) {
			path := tempPath(t)
			writeFile(t, path, content)

			if _, err := LoadOrCreateKey(path); err == nil {
				t.Fatal("a corrupt key file was accepted")
			}
			// never replace an existing file with a new identity
			if got := string(readFile(t, path)); got != content {
				t.Errorf("the corrupt file was modified: now %q", got)
			}
		})
	}
}

func TestCreateKeyNeverOverwrites(t *testing.T) {
	path := tempPath(t)
	writeFile(t, path, "precious")
	if _, err := createKey(path); err == nil {
		t.Fatal("createKey succeeded on an existing file")
	}
	if got := string(readFile(t, path)); got != "precious" {
		t.Errorf("existing file was overwritten: %q", got)
	}
}

func TestKeyInMissingDirectory(t *testing.T) {
	path := filepath.Join(t.TempDir(), "no-such-dir", "server.key")
	if _, err := LoadOrCreateKey(path); err == nil {
		t.Fatal("expected an error for a path in a missing directory")
	}
	if _, err := os.Stat(path); err == nil {
		t.Error("a file appeared although the call failed")
	}
}

func TestKeyPathIsADirectory(t *testing.T) {
	// not "file missing", so it must be an error and not a reason to create a key
	if _, err := LoadOrCreateKey(t.TempDir()); err == nil {
		t.Fatal("expected an error when the path is a directory")
	}
}
