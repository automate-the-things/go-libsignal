package pkcs7

import (
	"bytes"
	"testing"
)

func TestPadUnpad(t *testing.T) {
	for n := 0; n <= 33; n++ {
		// Spare capacity shows whether Pad writes into its input.
		data := bytes.Repeat([]byte{0xAA}, n+16)
		input := data[:n]

		padded := Pad(input, 16)
		padLen := 16 - n%16
		want := append(bytes.Repeat([]byte{0xAA}, n), bytes.Repeat([]byte{byte(padLen)}, padLen)...)
		if !bytes.Equal(padded, want) {
			t.Fatalf("Pad(%d bytes) = %x, want %x", n, padded, want)
		}
		if !bytes.Equal(data, bytes.Repeat([]byte{0xAA}, n+16)) {
			t.Fatalf("Pad(%d bytes) changed the backing array of its input", n)
		}

		got, ok := Unpad(padded, 16)
		if !ok || !bytes.Equal(got, input) {
			t.Fatalf("Unpad = %x, %v, want %x, true", got, ok, input)
		}
	}
}

func TestUnpadRejects(t *testing.T) {
	block := func(tail ...byte) []byte {
		return append(make([]byte, 16-len(tail)), tail...)
	}
	tests := []struct {
		name      string
		data      []byte
		blockSize int
	}{
		{"empty", nil, 16},
		{"not aligned", make([]byte, 15), 16},
		{"zero block size", block(1), 0},
		{"zero padding byte", block(0), 16},
		{"padding longer than a block", bytes.Repeat([]byte{17}, 32), 16},
		{"inconsistent padding", block(2, 3, 3), 16},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got, ok := Unpad(tt.data, tt.blockSize); ok || got != nil {
				t.Errorf("Unpad = %x, %v, want nil, false", got, ok)
			}
		})
	}
}
