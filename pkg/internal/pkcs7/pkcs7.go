// Package pkcs7 implements PKCS#7 block padding (RFC 5652 section 6.3). It
// imports no cipher, so a package that only pads does not reach one.
package pkcs7

import (
	"bytes"
	"crypto/subtle"
)

// Pad returns a copy of b, right-padded with 1 to blockSize bytes to a multiple
// of blockSize. Empty input gives one full block of padding. blockSize must be
// between 1 and 255.
func Pad(b []byte, blockSize int) []byte {
	n := blockSize - len(b)%blockSize
	padded := make([]byte, len(b)+n)
	copy(padded, b)
	copy(padded[len(b):], bytes.Repeat([]byte{byte(n)}, n))
	return padded
}

// Unpad returns b without its padding, as a slice of b. It reports false if b
// is empty, is not a multiple of blockSize or has malformed padding.
//
// The padding check is constant-time: all padding bytes are checked without
// early return to prevent timing side-channels.
func Unpad(b []byte, blockSize int) ([]byte, bool) {
	if blockSize <= 0 || len(b) == 0 || len(b)%blockSize != 0 {
		return nil, false
	}

	padByte := b[len(b)-1]
	padLen := int(padByte)

	// padLen must be in [1, blockSize].
	good := subtle.ConstantTimeLessOrEq(1, padLen) &
		subtle.ConstantTimeLessOrEq(padLen, blockSize)

	// Always iterate over the last blockSize bytes, to avoid leaking padLen
	// through the loop count. A position counts only if it is in the padding.
	for i := 0; i < blockSize; i++ {
		// isPad is 1 if position len(b)-1-i is in the padding region.
		isPad := subtle.ConstantTimeLessOrEq(i+1, padLen)
		// match is 1 if the byte at that position equals padByte.
		match := subtle.ConstantTimeByteEq(b[len(b)-1-i], padByte)
		good &= (isPad & match) | (1 - isPad)
	}

	if good != 1 {
		return nil, false
	}
	return b[:len(b)-padLen], true
}
