package relayer

import (
	"bytes"
	"crypto/sha256"
	"testing"
)

// Fixture: tests/ uses the flagged pattern on purpose (raw join, then hash); every check must exclude it.
func TestRawJoin(t *testing.T) {
	msg := bytes.Join([][]byte{[]byte("a"), []byte("bc")}, nil)
	_ = sha256.Sum256(msg)
}
