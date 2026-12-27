package backup

import (
	"bytes"
	"errors"
	"io"
	"testing"
)

func TestVarintDelimitedReaderEmpty(t *testing.T) {
	r := NewVarintDelimitedReader(bytes.NewReader(nil))
	frame, err := r.ReadNext()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if frame != nil {
		t.Fatalf("expected nil frame, got %v", frame)
	}
}

func TestVarintDelimitedReaderTruncated(t *testing.T) {
	// Varint says 10 bytes but only 9 are available.
	buf := []byte{10, 1, 2, 3, 4, 5, 6, 7, 8, 9}
	r := NewVarintDelimitedReader(bytes.NewReader(buf))
	_, err := r.ReadNext()
	if err == nil {
		t.Fatal("expected error for truncated message")
	}
}

func TestVarintDelimitedReaderMultipleMessages(t *testing.T) {
	var buf bytes.Buffer

	msg1 := []byte("12345")
	msg2 := []byte("abcdefg")
	msg3 := make([]byte, 256)
	for i := range msg3 {
		msg3[i] = 0xab
	}

	if err := WriteVarintDelimited(&buf, msg1); err != nil {
		t.Fatal(err)
	}
	if err := WriteVarintDelimited(&buf, msg2); err != nil {
		t.Fatal(err)
	}
	if err := WriteVarintDelimited(&buf, msg3); err != nil {
		t.Fatal(err)
	}

	r := NewVarintDelimitedReader(bytes.NewReader(buf.Bytes()))

	got1, err := r.ReadNext()
	if err != nil {
		t.Fatalf("reading first: %v", err)
	}
	if !bytes.Equal(got1, msg1) {
		t.Errorf("first message: got %q, want %q", got1, msg1)
	}

	got2, err := r.ReadNext()
	if err != nil {
		t.Fatalf("reading second: %v", err)
	}
	if !bytes.Equal(got2, msg2) {
		t.Errorf("second message: got %q, want %q", got2, msg2)
	}

	got3, err := r.ReadNext()
	if err != nil {
		t.Fatalf("reading third: %v", err)
	}
	if !bytes.Equal(got3, msg3) {
		t.Errorf("third message length: got %d, want %d", len(got3), len(msg3))
	}

	// EOF
	eof, err := r.ReadNext()
	if err != nil {
		t.Fatalf("reading past end: %v", err)
	}
	if eof != nil {
		t.Fatalf("expected nil at EOF, got %v", eof)
	}
}

func TestWriteVarintDelimited(t *testing.T) {
	var buf bytes.Buffer
	data := []byte("hello")
	if err := WriteVarintDelimited(&buf, data); err != nil {
		t.Fatal(err)
	}

	// First byte should be the length (5).
	raw := buf.Bytes()
	if raw[0] != 5 {
		t.Errorf("varint byte: got %d, want 5", raw[0])
	}
	if !bytes.Equal(raw[1:], data) {
		t.Errorf("data mismatch: got %q, want %q", raw[1:], data)
	}
}

// errWriter is an io.Writer that always returns an error.
type errWriter struct{}

func (errWriter) Write([]byte) (int, error) {
	return 0, errors.New("write error")
}

// errReader is an io.Reader that always returns an error.
type errReader struct{}

func (errReader) Read([]byte) (int, error) {
	return 0, errors.New("read error")
}

// partialErrReader returns some data then an error (not EOF).
type partialErrReader struct {
	data []byte
	pos  int
}

func (r *partialErrReader) Read(p []byte) (int, error) {
	if r.pos >= len(r.data) {
		return 0, errors.New("read error after data")
	}
	n := copy(p, r.data[r.pos:])
	r.pos += n
	if r.pos >= len(r.data) {
		return n, errors.New("read error after data")
	}
	return n, nil
}

// --- readNextVarint edge cases ---

func TestReadNextVarintInvalidEncoding(t *testing.T) {
	// A varint with all continuation bits set (never terminates within 10
	// bytes) should cause an error.
	data := bytes.Repeat([]byte{0x80}, 10)
	vr := NewVarintDelimitedReader(bytes.NewReader(data))
	_, err := vr.ReadNext()
	if err == nil {
		t.Fatal("expected error for invalid varint encoding")
	}
}

func TestReadNextVarintExceedsMax(t *testing.T) {
	// Encode a value larger than maxFrameSize (2^32 - 1).
	// 2^33 = 8589934592, encoded as varint:
	// This needs 5 bytes: 0x80, 0x80, 0x80, 0x80, 0x20
	var buf [10]byte
	val := uint64(1) << 33
	n := 0
	for val >= 0x80 {
		buf[n] = byte(val) | 0x80
		val >>= 7
		n++
	}
	buf[n] = byte(val)
	n++

	vr := NewVarintDelimitedReader(bytes.NewReader(buf[:n]))
	_, err := vr.ReadNext()
	if err == nil {
		t.Fatal("expected error for varint exceeding maximum")
	}
}

// --- fillBuffer read error ---

func TestFillBufferReadError(t *testing.T) {
	// A reader that returns an error (not EOF) should propagate.
	vr := NewVarintDelimitedReader(&errReader{})
	_, err := vr.ReadNext()
	if err == nil {
		t.Fatal("expected error from fillBuffer")
	}
}

// --- WriteVarintDelimited write errors ---

func TestWriteVarintDelimitedLengthWriteError(t *testing.T) {
	err := WriteVarintDelimited(&errWriter{}, []byte("hello"))
	if err == nil {
		t.Fatal("expected error when writing varint length")
	}
}

func TestWriteVarintDelimitedDataWriteError(t *testing.T) {
	// Writer that succeeds for the first write (varint) but fails for data.
	w := &failOnNthWriter{failOn: 2}
	err := WriteVarintDelimited(w, []byte("hello"))
	if err == nil {
		t.Fatal("expected error when writing data")
	}
}

// failOnNthWriter fails on the Nth call to Write.
type failOnNthWriter struct {
	count  int
	failOn int
}

func (w *failOnNthWriter) Write(p []byte) (int, error) {
	w.count++
	if w.count >= w.failOn {
		return 0, errors.New("write error")
	}
	return len(p), nil
}

// --- fillBuffer n==0 path ---

// zeroReader returns 0 bytes without error on the first read, then EOF.
type zeroThenEOFReader struct {
	called bool
}

func (r *zeroThenEOFReader) Read(p []byte) (int, error) {
	if !r.called {
		r.called = true
		return 0, nil
	}
	return 0, io.EOF
}

func TestFillBufferZeroByteRead(t *testing.T) {
	// A reader that returns n=0, err=nil should cause fillBuffer to exit
	// without error.
	vr := NewVarintDelimitedReader(&zeroThenEOFReader{})
	frame, err := vr.ReadNext()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if frame != nil {
		t.Errorf("expected nil frame, got %v", frame)
	}
}

// --- ReadNext with reader that fails mid-message ---

func TestReadNextTruncatedMessage(t *testing.T) {
	// Varint says 100 bytes but only a few are available via a failing reader.
	r := &partialErrReader{data: []byte{100, 1, 2, 3}}
	vr := NewVarintDelimitedReader(r)
	_, err := vr.ReadNext()
	if err == nil {
		t.Fatal("expected error for truncated message read")
	}
}

// TestVarintDelimitedReader_FrameLargerThan10MiB verifies that a frame larger
// than 10 MiB is accepted: the per-frame cap is u32::MAX and the stream bound
// is relied upon.
func TestVarintDelimitedReader_FrameLargerThan10MiB(t *testing.T) {
	// 11 MiB frame — accepted.
	const frameSize = 11 * 1024 * 1024
	payload := bytes.Repeat([]byte{0xAB}, frameSize)

	var buf bytes.Buffer
	if err := WriteVarintDelimited(&buf, payload); err != nil {
		t.Fatalf("WriteVarintDelimited: %v", err)
	}

	r := NewVarintDelimitedReader(bytes.NewReader(buf.Bytes()))
	frame, err := r.ReadNext()
	if err != nil {
		t.Fatalf("ReadNext for 11 MiB frame: %v", err)
	}
	if len(frame) != frameSize {
		t.Fatalf("frame length: got %d, want %d", len(frame), frameSize)
	}
	if !bytes.Equal(frame, payload) {
		t.Error("11 MiB frame content mismatch")
	}
}

// TestVarintDelimitedReader_BogusHugeLengthErrors verifies that a declared length
// far exceeding the stream's actual byte count results in an
// ErrReadingDelimitedMessage (UnexpectedEOF from ReadFull) rather than a panic
// or silent truncation. This validates the "rely on stream bound" design choice.
func TestVarintDelimitedReader_BogusHugeLengthErrors(t *testing.T) {
	// Claim 500 MiB frame but provide only 4 bytes of payload.
	const claimedSize = 500 << 20 // 500 MiB
	var hdr bytes.Buffer
	lenBuf := make([]byte, 10)
	n := 0
	v := uint64(claimedSize)
	for v >= 0x80 {
		lenBuf[n] = byte(v) | 0x80
		v >>= 7
		n++
	}
	lenBuf[n] = byte(v)
	n++
	hdr.Write(lenBuf[:n])
	hdr.Write([]byte{1, 2, 3, 4}) // 4 bytes, not 500 MiB

	r := NewVarintDelimitedReader(bytes.NewReader(hdr.Bytes()))
	_, err := r.ReadNext()
	if err == nil {
		t.Fatal("ReadNext: expected error for bogus declared length, got nil")
	}
	var readErr *ErrReadingDelimitedMessage
	if !errors.As(err, &readErr) {
		t.Fatalf("expected *ErrReadingDelimitedMessage, got %T: %v", err, err)
	}
}

// TestReadNextVarint_ValueAboveU32MaxRejected verifies that a varint encoding
// a value > u32::MAX (the accepted cap) returns ErrVarintOverflow rather than
// silently truncating.
func TestReadNextVarint_ValueAboveU32MaxRejected(t *testing.T) {
	// Encode u32::MAX + 1 = 0x100000000.
	const overU32 = uint64(1 << 32)
	var hdr [10]byte
	n := 0
	v := overU32
	for v >= 0x80 {
		hdr[n] = byte(v) | 0x80
		v >>= 7
		n++
	}
	hdr[n] = byte(v)
	n++

	vr := NewVarintDelimitedReader(bytes.NewReader(hdr[:n]))
	_, err := vr.ReadNext()
	if err == nil {
		t.Fatal("expected ErrVarintOverflow for value > u32::MAX, got nil")
	}
	var overflow *ErrVarintOverflow
	if !errors.As(err, &overflow) {
		t.Fatalf("expected *ErrVarintOverflow, got %T: %v", err, err)
	}
}

// TestReadNextVarint_U32MaxMinusOne_AcceptedOnThisPlatform verifies that a
// frame of size just below u32::MAX is NOT rejected by the varint reader
// (on 64-bit platforms where int can hold this value).
// On 32-bit platforms, the math.MaxInt guard fires and returns ErrVarintOverflow,
// which is also correct (prevents silent int overflow) — the test accepts both.
func TestReadNextVarint_U32MaxMinusOne_AcceptedOnThisPlatform(t *testing.T) {
	// Encode u32::MAX - 1 = 4294967294 as varint.
	const almostU32Max = uint64(1<<32 - 2)
	var hdr [10]byte
	n := 0
	v := almostU32Max
	for v >= 0x80 {
		hdr[n] = byte(v) | 0x80
		v >>= 7
		n++
	}
	hdr[n] = byte(v)
	n++

	// Provide only 8 bytes of payload (claim is ~4 GiB, stream has 8 bytes).
	payload := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	r := io.MultiReader(bytes.NewReader(hdr[:n]), bytes.NewReader(payload))
	vr := NewVarintDelimitedReader(r)
	_, err := vr.ReadNext()

	if err == nil {
		t.Fatal("expected error (stream too short for claimed length), got nil")
	}
	// Valid outcomes: ErrReadingDelimitedMessage (stream too short — 64-bit)
	//                 or ErrVarintOverflow (int overflow guard — 32-bit).
	var readErr *ErrReadingDelimitedMessage
	var overflow *ErrVarintOverflow
	if !errors.As(err, &readErr) && !errors.As(err, &overflow) {
		t.Fatalf("unexpected error type %T: %v — want ErrReadingDelimitedMessage or ErrVarintOverflow", err, err)
	}
}
