package config

import (
	"bufio"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"math"
	"os"
	"strconv"
	"strings"
	"voip-server/internal/proto"
)

type Config struct {
	Listen      string
	Password    string
	Enrollment  bool
	MaxClients  int
	Rooms       int
	MaxBitrate  int
	ClientsFile string
	KeyFile     string
}

func parseInt(path string, lineNo int, key, value string, min, max int) (int, error) {
	i, err := strconv.Atoi(value)
	if err != nil || i < min || i > max {
		return 0, fmt.Errorf("%s:%d: %s must be a whole number from %d to %d",
			path, lineNo, key, min, max)
	}
	return i, nil
}

func Load(path string) (Config, error) {
	c := Config{
		Listen:      ":24682",
		Password:    "",
		Enrollment:  true,
		MaxClients:  32,
		Rooms:       8,
		MaxBitrate:  64000,
		ClientsFile: "clients.txt", // TODO: haven't decided yet
		KeyFile:     "server.key",  // TODO: same as above
	}
	f, err := os.Open(path)
	if errors.Is(err, fs.ErrNotExist) {
		return Config{}, err
	}
	if err != nil {
		return Config{}, err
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
		key, value, found := strings.Cut(line, "=")
		if !found {
			return Config{}, fmt.Errorf("%s:%d: format error, expected key = value", path, lineNo)
		}
		key = strings.TrimSpace(key)
		value = strings.TrimSpace(value)
		if value == "" && key != "password" {
			return Config{}, fmt.Errorf("%s:%d: %s missing value", path, lineNo, key)
		}
		switch key {
		case "listen":
			c.Listen = value
		case "password":
			if value == "" {
				log.Printf("warn: server password not set")
			}
			c.Password = value
		case "enrollment":
			switch value {
			case "on":
				c.Enrollment = true
			case "off":
				c.Enrollment = false
			default:
				return Config{}, fmt.Errorf("%s:%d: unrecognized value", path, lineNo)
			}
		case "max_clients":
			c.MaxClients, err = parseInt(path, lineNo, key, value, 1, proto.MaxRosterClients)
			if err != nil {
				return Config{}, fmt.Errorf("%s:%d: %v", path, lineNo, err)
			}
		case "rooms":
			c.Rooms, err = parseInt(path, lineNo, key, value, 1, math.MaxUint8)
			if err != nil {
				return Config{}, fmt.Errorf("%s:%d: %v", path, lineNo, err)
			}
		case "max_bitrate":
			c.MaxBitrate, err = parseInt(path, lineNo, key, value, 6000, 510000)
			if err != nil {
				return Config{}, fmt.Errorf("%s:%d: %v", path, lineNo, err)
			}
		case "clients_file":
			c.ClientsFile = value
		case "key_file":
			c.KeyFile = value
		default:
			return Config{}, fmt.Errorf("%s:%d: unrecognised field", path, lineNo)
		}
	}
	if err := sc.Err(); err != nil {
		return Config{}, err
	}
	return c, nil
}
