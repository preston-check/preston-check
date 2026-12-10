package relayer

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
)

// Fixture for the P-393 test: every field is length-prefixed before the join, so the splits are unambiguous.
func lengthPrefixed(b []byte) []byte {
	var l [4]byte
	binary.BigEndian.PutUint32(l[:], uint32(len(b)))
	return append(l[:], b...)
}

func buildMessage(chainID, recipient, asset, amount []byte) [32]byte {
	msg := bytes.Join([][]byte{lengthPrefixed(chainID), lengthPrefixed(recipient), lengthPrefixed(asset), lengthPrefixed(amount)}, nil)
	return sha256.Sum256(msg)
}
