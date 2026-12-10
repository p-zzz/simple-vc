package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeConf(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "voipd.conf")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("writing config: %v", err)
	}
	return path
}

func mustLoad(t *testing.T, content string) Config {
	t.Helper()
	c, err := Load(writeConf(t, content))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	return c
}

// The file paths are set to the development ones, so only the other fields
// fall back to their defaults.
func TestLoadDefaults(t *testing.T) {
	c := mustLoad(t, "password = x\nclients_file = clients.txt\nkey_file = server.key\n")
	want := Config{
		Listen:      ":24682",
		Password:    "x",
		Enrollment:  true,
		MaxClients:  32,
		Rooms:       8,
		MaxBitrate:  64000,
		ClientsFile: "clients.txt",
		KeyFile:     "server.key",
	}
	if c != want {
		t.Errorf("defaults:\n got %+v\nwant %+v", c, want)
	}
}

func TestLoadEmptyFileGivesDefaults(t *testing.T) {
	c := mustLoad(t, "")
	if c.Listen != ":24682" || c.Password != "" || !c.Enrollment {
		t.Errorf("unexpected defaults: %+v", c)
	}
}

func TestLoadFullFile(t *testing.T) {
	c := mustLoad(t, `# voipd.conf

listen       = 127.0.0.1:9000
password     = secret
enrollment   = off
max_clients  = 10
rooms        = 3
max_bitrate  = 48000
clients_file = /var/lib/voipd/clients.txt
key_file     = /var/lib/voipd/server.key
`)
	want := Config{
		Listen:      "127.0.0.1:9000",
		Password:    "secret",
		Enrollment:  false,
		MaxClients:  10,
		Rooms:       3,
		MaxBitrate:  48000,
		ClientsFile: "/var/lib/voipd/clients.txt",
		KeyFile:     "/var/lib/voipd/server.key",
	}
	if c != want {
		t.Errorf("\n got %+v\nwant %+v", c, want)
	}
}

func TestLoadSpacingAroundEquals(t *testing.T) {
	c := mustLoad(t, "rooms=5\nmax_clients\t=\t7\n   listen   =   :1234   \n")
	if c.Rooms != 5 || c.MaxClients != 7 || c.Listen != ":1234" {
		t.Errorf("got %+v", c)
	}
}

func TestPasswordIsTakenVerbatim(t *testing.T) {
	cases := []struct{ line, want string }{
		{"password = hunter2", "hunter2"},
		{"password = a=b", "a=b"},                                       // equals sign inside
		{"password = pa#ss # word", "pa#ss # word"},                     // # is not a comment here
		{"password = correct horse  battery", "correct horse  battery"}, // inner spaces kept
		{"password =", ""},                                              // empty is allowed
		{"password = ", ""},
	}
	for _, tc := range cases {
		t.Run(tc.line, func(t *testing.T) {
			if got := mustLoad(t, tc.line+"\n").Password; got != tc.want {
				t.Errorf("password = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestEnrollmentOnOff(t *testing.T) {
	if !mustLoad(t, "enrollment = on\n").Enrollment {
		t.Error("on did not enable enrollment")
	}
	if mustLoad(t, "enrollment = off\n").Enrollment {
		t.Error("off did not disable enrollment")
	}
}

func TestLoadAcceptsBoundaries(t *testing.T) {
	cases := []struct {
		key   string
		value int
	}{
		{"rooms", 1}, {"rooms", 255},
		{"max_clients", 1}, {"max_clients", 32},
		{"max_bitrate", 6000}, {"max_bitrate", 510000},
	}
	for _, tc := range cases {
		t.Run(fmt.Sprintf("%s=%d", tc.key, tc.value), func(t *testing.T) {
			mustLoad(t, fmt.Sprintf("%s = %d\n", tc.key, tc.value))
		})
	}
}

func TestLoadErrors(t *testing.T) {
	cases := []struct {
		name    string
		content string
		line    int // the line the error must mention
	}{
		{"unknown key", "max_client = 5\n", 1},
		{"no equals sign", "listen :24682\n", 1},
		{"empty value", "rooms =\n", 1},
		{"not a number", "rooms = four\n", 1},
		{"number with junk", "rooms = 4x\n", 1},
		{"rooms zero", "rooms = 0\n", 1},
		{"rooms too big", "rooms = 256\n", 1},
		{"max_clients zero", "max_clients = 0\n", 1},
		{"max_clients over the roster limit", "max_clients = 33\n", 1},
		{"max_bitrate too low", "max_bitrate = 5999\n", 1},
		{"max_bitrate too high", "max_bitrate = 510001\n", 1},
		{"enrollment neither on nor off", "enrollment = maybe\n", 1},
		{"enrollment nearly on", "enrollment = onn\n", 1},
		{"line numbers count comments and blanks", "# c\n\nrooms = x\n", 3},
		{"error after valid lines", "rooms = 4\nlisten = :1\nbogus = 1\n", 3},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, err := Load(writeConf(t, tc.content))
			if err == nil {
				t.Fatal("Load accepted a bad config")
			}
			if want := fmt.Sprintf(":%d:", tc.line); !strings.Contains(err.Error(), want) {
				t.Errorf("error %q does not mention line %d", err, tc.line)
			}
			if c != (Config{}) {
				t.Errorf("a failed Load returned a partly filled config: %+v", c)
			}
		})
	}
}

func TestLoadMissingFile(t *testing.T) {
	c, err := Load(filepath.Join(t.TempDir(), "does-not-exist.conf"))
	if err == nil {
		t.Fatal("Load succeeded without a file")
	}
	if c != (Config{}) {
		t.Errorf("got a non-empty config alongside the error: %+v", c)
	}
}
