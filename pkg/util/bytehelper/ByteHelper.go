package bytehelper

import "math"

// SliceToArray will convert byte slice to a 32 byte array. Only the first 32
// bytes are copied; a shorter slice leaves the rest zero.
func SliceToArray(bytes []byte) [32]byte {
	var byteArray [32]byte
	copy(byteArray[:], bytes)
	return byteArray
}

// SliceToArray64 will convert byte slice to a 64 byte array. Only the first 64
// bytes are copied; a shorter slice leaves the rest zero.
func SliceToArray64(bytes []byte) [64]byte {
	var byteArray [64]byte
	copy(byteArray[:], bytes)
	return byteArray
}

// ArrayToSlice will convert a 32 byte array to byte slice
func ArrayToSlice(bytes [32]byte) []byte {
	return bytes[:]
}

// ArrayToSlice64 will convert a 64 byte array to byte slice
func ArrayToSlice64(bytes [64]byte) []byte {
	return bytes[:]
}

// Split copies the first firstLength bytes of input and the secondLength
// bytes after them into two new slices. Bytes after the second part are
// ignored. Returns *ErrNilInput for a nil input, *ErrNegativeLength for a
// negative length, or *ErrInputTooSmall when input is too short.
func Split(input []byte, firstLength, secondLength int) ([][]byte, error) {
	return splitParts(input, firstLength, secondLength)
}

// SplitThree is Split with three parts of firstLength, secondLength and
// thirdLength bytes, and the same errors.
func SplitThree(input []byte, firstLength, secondLength, thirdLength int) ([][]byte, error) {
	return splitParts(input, firstLength, secondLength, thirdLength)
}

// splitParts copies consecutive parts of the given lengths out of input. Bytes
// of input after the last part are ignored.
func splitParts(input []byte, lengths ...int) ([][]byte, error) {
	if input == nil {
		return nil, &ErrNilInput{}
	}
	for _, length := range lengths {
		if length < 0 {
			return nil, &ErrNegativeLength{Lengths: lengths}
		}
	}
	required := 0
	for _, length := range lengths {
		// Guard against int overflow before adding each length.
		if length > math.MaxInt-required {
			return nil, &ErrInputTooSmall{Required: math.MaxInt, Got: len(input)}
		}
		required += length
	}
	if len(input) < required {
		return nil, &ErrInputTooSmall{Required: required, Got: len(input)}
	}

	parts := make([][]byte, len(lengths))
	for i, length := range lengths {
		parts[i] = make([]byte, length)
		copy(parts[i], input)
		input = input[length:]
	}
	return parts, nil
}

// Trim returns a copy of input truncated to length bytes. If length is
// negative it is clamped to 0; if length exceeds len(input) it is clamped
// to len(input). Trim never panics on out-of-range arguments.
func Trim(input []byte, length int) []byte {
	if length < 0 {
		length = 0
	}
	if length > len(input) {
		length = len(input)
	}
	result := make([]byte, length)
	copy(result, input[:length])

	return result
}

// Bytes5ToInt64 converts five consecutive big-endian bytes starting at offset
// to an int64.
// Returns 0 if offset is negative or offset+5 exceeds len(bytes).
func Bytes5ToInt64(bytes []byte, offset int) int64 {
	if offset < 0 || offset+5 > len(bytes) {
		return 0
	}

	value := (int64(bytes[offset]&0xff) << 32) |
		(int64(bytes[offset+1]&0xff) << 24) |
		(int64(bytes[offset+2]&0xff) << 16) |
		(int64(bytes[offset+3]&0xff) << 8) |
		int64(bytes[offset+4]&0xff)

	return value
}

// CopySlice returns a copy of the given bytes.
func CopySlice(bytes []byte) []byte {
	cp := make([]byte, len(bytes))
	copy(cp, bytes)

	return cp
}
