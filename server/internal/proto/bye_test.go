package proto

import (
	"errors"
	"testing"
)

func TestParseByeErrors(t *testing.T) {
	tests := []struct {
		name    string
		plain   []byte
		wantErr error
	}{
		{"empty", nil, nil},
		{"too long", make([]byte, 1), ErrTooLong},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := ParseBye(tc.plain)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("got error %v, want %v", err, tc.wantErr)
			}
		})
	}
}
