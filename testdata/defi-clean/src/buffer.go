package src

// Fixture look-alike: a run of appends that never reaches a hash or a signature.
func collect(a, b, c, d []byte) []byte {
	var out []byte
	out = append(out, a...)
	out = append(out, b...)
	out = append(out, c...)
	out = append(out, d...)
	return out
}
