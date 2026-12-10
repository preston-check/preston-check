package src

import "crypto/sha256"

// Fixture look-alike: a hash next to a single append is ordinary code, not an assembled message.
func etag(body []byte) [32]byte {
	buf := append([]byte("v1:"), body...)
	return sha256.Sum256(buf)
}
