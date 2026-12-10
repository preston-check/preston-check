package pqc

import "crypto/mlkem"

// Standard library ML-KEM-768 with fresh randomness.
func Encaps(ek *mlkem.EncapsulationKey768) ([]byte, []byte) {
	sharedKey, ciphertext := ek.Encapsulate()
	return sharedKey, ciphertext
}
