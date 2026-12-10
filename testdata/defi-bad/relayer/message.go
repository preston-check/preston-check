package relayer

import (
	"bytes"
	"crypto/sha256"
)

// Fixture for the P-393 test: the hashed message is the raw join of variable-length fields.
func buildMessage(chainID, recipient, asset, amount []byte) [32]byte {
	msg := bytes.Join([][]byte{chainID, recipient, asset, amount}, nil)
	return sha256.Sum256(msg)
}
