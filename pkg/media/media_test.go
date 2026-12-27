package media

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"reflect"
	"testing"

	mp4 "github.com/Eyevinn/mp4ff/mp4"
)

func TestDetectMediaType(t *testing.T) {
	tests := []struct {
		name     string
		data     []byte
		expected MediaType
	}{
		{
			name:     "WebP",
			data:     append([]byte("RIFF"), append([]byte{0x00, 0x00, 0x00, 0x00}, []byte("WEBP")...)...),
			expected: MediaTypeWebP,
		},
		{
			name:     "MP4",
			data:     []byte{0x00, 0x00, 0x00, 0x20, 'f', 't', 'y', 'p', 'i', 's', 'o', 'm'},
			expected: MediaTypeMP4,
		},
		{
			name:     "Unknown",
			data:     []byte{0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B},
			expected: MediaTypeUnknown,
		},
		{
			name:     "TooShort",
			data:     []byte{0x00},
			expected: MediaTypeUnknown,
		},
		{
			name:     "Empty",
			data:     []byte{},
			expected: MediaTypeUnknown,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := DetectMediaType(tc.data)
			if got != tc.expected {
				t.Errorf("DetectMediaType() = %v, want %v", got, tc.expected)
			}
		})
	}
}

func TestMediaTypeString(t *testing.T) {
	tests := []struct {
		mt   MediaType
		str  string
		mime string
	}{
		{MediaTypeMP4, "MP4", "video/mp4"},
		{MediaTypeWebP, "WebP", "image/webp"},
		{MediaTypeUnknown, "Unknown", "application/octet-stream"},
	}

	for _, tc := range tests {
		t.Run(tc.str, func(t *testing.T) {
			if got := tc.mt.String(); got != tc.str {
				t.Errorf("String() = %q, want %q", got, tc.str)
			}
			if got := tc.mt.MIMEType(); got != tc.mime {
				t.Errorf("MIMEType() = %q, want %q", got, tc.mime)
			}
		})
	}
}

func TestValidateMP4(t *testing.T) {
	t.Run("valid", func(t *testing.T) {
		// Use mp4ff to build a well-formed MP4 that DecodeFile accepts.
		ftyp := mp4.NewFtyp("isom", 0x200, []string{"isom", "avc1"})
		moov := mp4.NewMoovBox()
		moov.AddChild(mp4.CreateMvhd())

		var buf bytes.Buffer
		if err := ftyp.Encode(&buf); err != nil {
			t.Fatalf("ftyp encode: %v", err)
		}
		if err := moov.Encode(&buf); err != nil {
			t.Fatalf("moov encode: %v", err)
		}
		// Minimal mdat with explicit size.
		payload := []byte{0xAB, 0xCD}
		mdatSize := uint32(8 + len(payload))
		mdatRaw := make([]byte, mdatSize)
		binary.BigEndian.PutUint32(mdatRaw[0:4], mdatSize)
		copy(mdatRaw[4:8], "mdat")
		copy(mdatRaw[8:], payload)
		buf.Write(mdatRaw)

		if err := ValidateMP4(buf.Bytes()); err != nil {
			t.Errorf("ValidateMP4() returned error for valid MP4: %v", err)
		}
	})

	t.Run("missing ftyp", func(t *testing.T) {
		data := []byte{0x00, 0x00, 0x00, 0x08, 'm', 'd', 'a', 't'}
		if err := ValidateMP4(data); err == nil {
			t.Error("ValidateMP4() should fail without ftyp box")
		}
	})

	t.Run("too short", func(t *testing.T) {
		if err := ValidateMP4([]byte{0x00, 0x01}); err == nil {
			t.Error("ValidateMP4() should fail for short data")
		}
	})
}

func TestValidateWebP(t *testing.T) {
	t.Run("valid", func(t *testing.T) {
		data := make([]byte, 20)
		copy(data[0:4], "RIFF")
		binary.LittleEndian.PutUint32(data[4:8], 12)
		copy(data[8:12], "WEBP")
		copy(data[12:16], "VP8 ")
		binary.LittleEndian.PutUint32(data[16:20], 0)

		if err := ValidateWebP(data); err != nil {
			t.Errorf("ValidateWebP() returned error for valid WebP: %v", err)
		}
	})

	t.Run("missing WEBP", func(t *testing.T) {
		data := make([]byte, 12)
		copy(data[0:4], "RIFF")
		binary.LittleEndian.PutUint32(data[4:8], 4)
		copy(data[8:12], "XXXX")

		if err := ValidateWebP(data); err == nil {
			t.Error("ValidateWebP() should fail without WEBP signature")
		}
	})

	t.Run("too short", func(t *testing.T) {
		if err := ValidateWebP([]byte("RIFF")); err == nil {
			t.Error("ValidateWebP() should fail for short data")
		}
	})
}

func TestValidate_Errors(t *testing.T) {
	t.Run("too short", func(t *testing.T) {
		_, err := Validate([]byte{0x00})
		if err != ErrDataTooShort {
			t.Errorf("expected ErrDataTooShort, got %v", err)
		}
	})

	t.Run("unknown type", func(t *testing.T) {
		_, err := Validate(make([]byte, 20))
		if err != ErrUnsupportedMediaType {
			t.Errorf("expected ErrUnsupportedMediaType, got %v", err)
		}
	})
}

func TestValidate_MP4(t *testing.T) {
	// Build a well-formed MP4 (moov before mdat = no relocation needed).
	ftyp := mp4.NewFtyp("isom", 0x200, []string{"isom", "avc1"})
	moov := mp4.NewMoovBox()
	moov.AddChild(mp4.CreateMvhd())

	var buf bytes.Buffer
	if err := ftyp.Encode(&buf); err != nil {
		t.Fatalf("ftyp encode: %v", err)
	}
	if err := moov.Encode(&buf); err != nil {
		t.Fatalf("moov encode: %v", err)
	}
	payload := []byte{0x01, 0x02}
	mdatSize := uint32(8 + len(payload))
	mdatRaw := make([]byte, mdatSize)
	binary.BigEndian.PutUint32(mdatRaw[0:4], mdatSize)
	copy(mdatRaw[4:8], "mdat")
	copy(mdatRaw[8:], payload)
	buf.Write(mdatRaw)
	input := buf.Bytes()

	result, err := Validate(input)
	if err != nil {
		t.Fatalf("Validate(MP4) failed: %v", err)
	}
	if result.MediaType != MediaTypeMP4 {
		t.Errorf("MediaType = %v, want MP4", result.MediaType)
	}
	// moov precedes mdat in this fixture → no relocation → MetadataStripped=false.
	if result.MetadataStripped {
		t.Error("MetadataStripped should be false: moov was already before mdat")
	}
	if len(result.Validated) == 0 {
		t.Error("Validated data must be non-empty")
	}
}

func TestValidate_WebP(t *testing.T) {
	data := make([]byte, 20)
	copy(data[0:4], "RIFF")
	binary.LittleEndian.PutUint32(data[4:8], 12)
	copy(data[8:12], "WEBP")
	copy(data[12:16], "VP8 ")
	binary.LittleEndian.PutUint32(data[16:20], 0)

	result, err := Validate(data)
	if err != nil {
		t.Fatalf("Validate(WebP) failed: %v", err)
	}
	if result.MediaType != MediaTypeWebP {
		t.Errorf("MediaType = %v, want WebP", result.MediaType)
	}
	if result.MetadataStripped {
		t.Error("MetadataStripped should be false for WebP")
	}
}

func TestSanitize_BackwardCompat(t *testing.T) {
	// Sanitize is a deprecated wrapper around Validate; verify it still works.
	data := make([]byte, 20)
	copy(data[0:4], "RIFF")
	binary.LittleEndian.PutUint32(data[4:8], 12)
	copy(data[8:12], "WEBP")
	copy(data[12:16], "VP8 ")
	binary.LittleEndian.PutUint32(data[16:20], 0)

	result, err := Sanitize(data)
	if err != nil {
		t.Fatalf("Sanitize failed: %v", err)
	}
	if result.MetadataStripped {
		t.Error("Sanitize should always set MetadataStripped=false")
	}
	if result.MediaType != MediaTypeWebP {
		t.Errorf("MediaType = %v, want WebP", result.MediaType)
	}
}

func TestValidateReader(t *testing.T) {
	data := make([]byte, 20)
	copy(data[0:4], "RIFF")
	binary.LittleEndian.PutUint32(data[4:8], 12)
	copy(data[8:12], "WEBP")
	copy(data[12:16], "VP8 ")
	binary.LittleEndian.PutUint32(data[16:20], 0)

	result, err := ValidateReader(bytes.NewReader(data))
	if err != nil {
		t.Fatalf("ValidateReader failed: %v", err)
	}
	if result.MediaType != MediaTypeWebP {
		t.Errorf("MediaType = %v, want WebP", result.MediaType)
	}
}

func TestSanitizeReader_BackwardCompat(t *testing.T) {
	data := make([]byte, 20)
	copy(data[0:4], "RIFF")
	binary.LittleEndian.PutUint32(data[4:8], 12)
	copy(data[8:12], "WEBP")
	copy(data[12:16], "VP8 ")
	binary.LittleEndian.PutUint32(data[16:20], 0)

	result, err := SanitizeReader(bytes.NewReader(data))
	if err != nil {
		t.Fatalf("SanitizeReader failed: %v", err)
	}
	if result.MediaType != MediaTypeWebP {
		t.Errorf("MediaType = %v, want WebP", result.MediaType)
	}
}

func TestDetectMediaType_ShortData(t *testing.T) {
	// Data shorter than minDetectionSize returns Unknown.
	data := []byte{0x00, 0x01, 0x02, 0x03, 0x04}
	got := DetectMediaType(data)
	if got != MediaTypeUnknown {
		t.Errorf("expected Unknown for short data, got %v", got)
	}
}

func TestValidate_EmptyData(t *testing.T) {
	_, err := Validate([]byte{})
	if err != ErrDataTooShort {
		t.Errorf("expected ErrDataTooShort, got %v", err)
	}
}

func TestValidate_TwoBytes(t *testing.T) {
	_, err := Validate([]byte{0x00, 0x01})
	if err != ErrDataTooShort {
		t.Errorf("expected ErrDataTooShort, got %v", err)
	}
}

func TestValidateMP4_BoxSizeTooSmall(t *testing.T) {
	var buf bytes.Buffer
	ftypLen := make([]byte, 4)
	binary.BigEndian.PutUint32(ftypLen, 8)
	buf.Write(ftypLen)
	buf.WriteString("ftyp")
	// A box with size 4 (invalid, < 8)
	badLen := make([]byte, 4)
	binary.BigEndian.PutUint32(badLen, 4)
	buf.Write(badLen)
	buf.WriteString("mdat")

	if err := ValidateMP4(buf.Bytes()); err == nil {
		t.Fatal("expected error for box size too small")
	}
}

func TestValidateMP4_TruncatedBoxHeader(t *testing.T) {
	var buf bytes.Buffer
	ftypLen := make([]byte, 4)
	binary.BigEndian.PutUint32(ftypLen, 8)
	buf.Write(ftypLen)
	buf.WriteString("ftyp")
	buf.Write([]byte{0x00, 0x00, 0x00}) // only 3 bytes, need 8 for a box header

	if err := ValidateMP4(buf.Bytes()); err == nil {
		t.Fatal("expected error for truncated box header")
	}
}

func TestValidateWebP_MissingRIFF(t *testing.T) {
	data := make([]byte, 12)
	copy(data[0:4], "XXXX")
	if err := ValidateWebP(data); err == nil {
		t.Fatal("expected error for missing RIFF header")
	}
}

func TestValidateMP4_LargeBoxSize(t *testing.T) {
	var buf bytes.Buffer
	ftypLen := make([]byte, 4)
	binary.BigEndian.PutUint32(ftypLen, 8)
	buf.Write(ftypLen)
	buf.WriteString("ftyp")
	// Box with size 0xFFFFFFF0 should fail with "box extends beyond file".
	bigLen := make([]byte, 4)
	binary.BigEndian.PutUint32(bigLen, 0xFFFFFFF0)
	buf.Write(bigLen)
	buf.WriteString("moov")

	if err := ValidateMP4(buf.Bytes()); err == nil {
		t.Fatal("expected error for box size exceeding file length")
	}
}

func TestValidateMP4_ExtendedSize64(t *testing.T) {
	// mp4ff rejects 64-bit extended size on ftyp because no real-world MP4
	// file uses largesize for the mandatory ftyp box. ValidateMP4 must return
	// a non-nil error for this malformed input.
	var buf bytes.Buffer
	if err := binary.Write(&buf, binary.BigEndian, uint32(1)); err != nil {
		t.Fatal(err)
	}
	buf.WriteString("ftyp")
	if err := binary.Write(&buf, binary.BigEndian, uint64(24)); err != nil {
		t.Fatal(err)
	}
	buf.Write([]byte("isom\x00\x00\x02\x00"))

	if err := binary.Write(&buf, binary.BigEndian, uint32(8)); err != nil {
		t.Fatal(err)
	}
	buf.WriteString("moov")

	// Extended-size ftyp is not valid per mp4ff; expect an error.
	if err := ValidateMP4(buf.Bytes()); err == nil {
		t.Fatal("expected error for MP4 with 64-bit extended ftyp size (not supported)")
	}
}

func TestValidateMP4_ExtendedSizeTruncated(t *testing.T) {
	var buf bytes.Buffer
	if err := binary.Write(&buf, binary.BigEndian, uint32(1)); err != nil {
		t.Fatal(err)
	}
	buf.WriteString("ftyp")
	buf.Write([]byte{0x00, 0x00, 0x00, 0x18}) // only 4 of 8 extended size bytes

	if err := ValidateMP4(buf.Bytes()); err == nil {
		t.Fatal("expected error for truncated 64-bit extended size")
	}
}

func TestValidateMP4_ExtendedSizeTooSmall(t *testing.T) {
	var buf bytes.Buffer
	if err := binary.Write(&buf, binary.BigEndian, uint32(1)); err != nil {
		t.Fatal(err)
	}
	buf.WriteString("ftyp")
	if err := binary.Write(&buf, binary.BigEndian, uint64(8)); err != nil {
		t.Fatal(err)
	}

	if err := ValidateMP4(buf.Bytes()); err == nil {
		t.Fatal("expected error for 64-bit box size too small")
	}
}

func TestValidateWebP_LargeRIFFSize(t *testing.T) {
	data := make([]byte, 20)
	copy(data[0:4], "RIFF")
	binary.LittleEndian.PutUint32(data[4:8], 0xFFFFFFFF)
	copy(data[8:12], "WEBP")

	if err := ValidateWebP(data); err == nil {
		t.Fatal("expected error for WebP with RIFF size exceeding data")
	}
}

// TestValidateMP4_BoxSizeExactlyAtEnd verifies that box size arithmetic is
// correct when the last box's declared size is exactly the remaining buffer
// length. The fail-closed core (SanitizeMP4) requires ftyp+moov+mdat; we
// provide those three boxes and verify no boundary error occurs.
//
// Java oracle: Mp4Sanitizer.java — all three boxes are required.
func TestValidateMP4_BoxSizeExactlyAtEnd(t *testing.T) {
	// ftyp: size=20, major="isom", minor=0, compatible=["isom"]
	var buf bytes.Buffer
	binary.BigEndian.PutUint32(writeBytes(&buf, 4), 20)
	buf.WriteString("ftyp")
	buf.WriteString("isom") // major_brand
	binary.BigEndian.PutUint32(writeBytes(&buf, 4), 0)
	buf.WriteString("isom") // compatible_brand[0]

	// moov: minimal empty moov (8 bytes, size exactly at end of box)
	binary.BigEndian.PutUint32(writeBytes(&buf, 4), 8)
	buf.WriteString("moov")

	// mdat: 8 bytes, size exactly fills the remaining input
	binary.BigEndian.PutUint32(writeBytes(&buf, 4), 8)
	buf.WriteString("mdat")

	if err := ValidateMP4(buf.Bytes()); err != nil {
		t.Fatalf("expected valid MP4, got error: %v", err)
	}
}

// writeBytes appends n zero bytes to buf and returns the slice to write into.
func writeBytes(buf *bytes.Buffer, n int) []byte {
	start := buf.Len()
	buf.Write(make([]byte, n))
	return buf.Bytes()[start : start+n]
}

func TestValidateMP4_InvalidAfterFtyp(t *testing.T) {
	data := []byte{0x00, 0x00, 0x00, 0x08, 'f', 't', 'y', 'p'}
	// Add a truncated box after ftyp
	data = append(data, 0x00, 0x00, 0x00, 0x20)
	data = append(data, 'm', 'd', 'a', 't')
	_, err := Validate(data)
	if err == nil {
		t.Fatal("expected error for truncated MP4 box")
	}
}

func TestValidate_WebP_Invalid(t *testing.T) {
	data := make([]byte, 12)
	copy(data[0:4], "RIFF")
	binary.LittleEndian.PutUint32(data[4:8], 100) // declared size too large
	copy(data[8:12], "WEBP")

	_, err := Validate(data)
	if err == nil {
		t.Fatal("expected error for WebP with declared size exceeding actual")
	}
}

func TestValidateReaderError(t *testing.T) {
	r := &errorReader{}
	_, err := ValidateReader(r)
	if err == nil {
		t.Fatal("expected error from ValidateReader with failing reader")
	}
}

type errorReader struct{}

func (e *errorReader) Read(p []byte) (int, error) {
	return 0, io.ErrUnexpectedEOF
}

// TestErrorMethods verifies that each typed error's Error() method returns
// the expected message string.
func TestErrorMethods(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want string
	}{
		{
			name: "ErrUnsupportedMediaTypeError",
			err:  &ErrUnsupportedMediaTypeError{},
			want: "media: unsupported or unrecognized media type",
		},
		{
			name: "ErrDataTooShortError",
			err:  &ErrDataTooShortError{},
			want: "media: data too short for media detection",
		},
		{
			name: "ErrInvalidMP4Error",
			err:  &ErrInvalidMP4Error{},
			want: "media: invalid MP4 structure",
		},
		{
			name: "ErrInvalidWebPError",
			err:  &ErrInvalidWebPError{},
			want: "media: invalid WebP structure",
		},
		{
			name: "ErrMediaTooLarge",
			err:  &ErrMediaTooLarge{Size: 104857601},
			want: "media: input exceeds maximum allowed size",
		},
		{
			name: "ErrMediaTooLarge unknown size",
			err:  &ErrMediaTooLarge{Size: -1},
			want: "media: input exceeds maximum allowed size",
		},
		{
			name: "MediaValidationError",
			err:  &MediaValidationError{Detail: "test detail"},
			want: "media: test detail",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := tc.err.Error()
			if got != tc.want {
				t.Errorf("Error() = %q, want %q", got, tc.want)
			}
		})
	}
}

// TestSentinelErrorIdentity verifies that the sentinel error variables point
// to the correct typed error instances and that errors.As correctly identifies
// them.
func TestSentinelErrorIdentity(t *testing.T) {
	t.Run("ErrUnsupportedMediaType", func(t *testing.T) {
		var target *ErrUnsupportedMediaTypeError
		if !errors.As(ErrUnsupportedMediaType, &target) {
			t.Error("ErrUnsupportedMediaType should be *ErrUnsupportedMediaTypeError")
		}
	})

	t.Run("ErrDataTooShort", func(t *testing.T) {
		var target *ErrDataTooShortError
		if !errors.As(ErrDataTooShort, &target) {
			t.Error("ErrDataTooShort should be *ErrDataTooShortError")
		}
	})

	t.Run("ErrInvalidMP4", func(t *testing.T) {
		var target *ErrInvalidMP4Error
		if !errors.As(ErrInvalidMP4, &target) {
			t.Error("ErrInvalidMP4 should be *ErrInvalidMP4Error")
		}
	})

	t.Run("ErrInvalidWebP", func(t *testing.T) {
		var target *ErrInvalidWebPError
		if !errors.As(ErrInvalidWebP, &target) {
			t.Error("ErrInvalidWebP should be *ErrInvalidWebPError")
		}
	})
}

// largeFakeReader provides exactly n bytes of zeroes without allocating them.
type largeFakeReader struct {
	remaining int
}

func (r *largeFakeReader) Read(p []byte) (int, error) {
	if r.remaining <= 0 {
		return 0, io.EOF
	}
	n := len(p)
	if n > r.remaining {
		n = r.remaining
	}
	for i := range p[:n] {
		p[i] = 0
	}
	r.remaining -= n
	return n, nil
}

// TestValidateReader_ExceedsMaxSize verifies that ValidateReader returns
// ErrMediaTooLarge when the input stream exceeds 100 MiB.
func TestValidateReader_ExceedsMaxSize(t *testing.T) {
	r := &largeFakeReader{remaining: maxMediaSize + 1}

	_, err := ValidateReader(r)
	if err == nil {
		t.Fatal("expected ErrMediaTooLarge for oversized input, got nil")
	}

	var tooLarge *ErrMediaTooLarge
	if !errors.As(err, &tooLarge) {
		t.Fatalf("expected *ErrMediaTooLarge, got %T: %v", err, err)
	}

	if tooLarge.Size != maxMediaSize+1 {
		t.Errorf("ErrMediaTooLarge.Size = %d, want %d", tooLarge.Size, maxMediaSize+1)
	}
}

// limitedZeroReader returns exactly limit zero bytes then stops.
type limitedZeroReader struct {
	limit int
	read  int
}

func (r *limitedZeroReader) Read(p []byte) (int, error) {
	if r.read >= r.limit {
		return 0, io.EOF
	}
	n := len(p)
	if r.read+n > r.limit {
		n = r.limit - r.read
	}
	for i := range p[:n] {
		p[i] = 0
	}
	r.read += n
	return n, nil
}

// TestValidateReader_ExactlyAtLimit verifies that ValidateReader accepts input
// that is exactly at the 100 MiB limit (it will fail as unsupported type, not
// as too large).
func TestValidateReader_ExactlyAtLimit(t *testing.T) {
	exactReader := &limitedZeroReader{limit: maxMediaSize}
	_, err := ValidateReader(exactReader)

	var tooLarge *ErrMediaTooLarge
	if errors.As(err, &tooLarge) {
		t.Errorf("input at exactly maxMediaSize should not return ErrMediaTooLarge, got size=%d", tooLarge.Size)
	}
}

// TestSanitizeReader_ExceedsMaxSize verifies backward-compat SanitizeReader
// also returns ErrMediaTooLarge when oversized.
func TestSanitizeReader_ExceedsMaxSize(t *testing.T) {
	r := &largeFakeReader{remaining: maxMediaSize + 1}

	_, err := SanitizeReader(r)
	if err == nil {
		t.Fatal("expected ErrMediaTooLarge, got nil")
	}

	var tooLarge *ErrMediaTooLarge
	if !errors.As(err, &tooLarge) {
		t.Fatalf("expected *ErrMediaTooLarge, got %T: %v", err, err)
	}
}

func TestValidate_MP4_ValidFull(t *testing.T) {
	// Build a well-formed MP4 using mp4ff (moov before mdat).
	ftyp := mp4.NewFtyp("isom", 0x200, []string{"isom", "avc1"})
	moov := mp4.NewMoovBox()
	moov.AddChild(mp4.CreateMvhd())

	var buf bytes.Buffer
	if err := ftyp.Encode(&buf); err != nil {
		t.Fatalf("ftyp encode: %v", err)
	}
	if err := moov.Encode(&buf); err != nil {
		t.Fatalf("moov encode: %v", err)
	}
	payload := []byte{0xDE, 0xAD}
	mdatSize := uint32(8 + len(payload))
	mdatRaw := make([]byte, mdatSize)
	binary.BigEndian.PutUint32(mdatRaw[0:4], mdatSize)
	copy(mdatRaw[4:8], "mdat")
	copy(mdatRaw[8:], payload)
	buf.Write(mdatRaw)
	input := buf.Bytes()

	result, err := Validate(input)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.OriginalSize != int64(len(input)) {
		t.Errorf("OriginalSize = %d, want %d", result.OriginalSize, len(input))
	}
	if len(result.Validated) == 0 {
		t.Error("Validated data must be non-empty")
	}
}

// TestMediaTypeString_AllVariants checks the JPEG/PNG/GIF/Unknown String()
// and MIMEType() arms that the main test misses.
func TestMediaTypeString_AllVariants(t *testing.T) {
	tests := []struct {
		mt   MediaType
		str  string
		mime string
	}{
		{MediaTypeJPEG, "JPEG", "image/jpeg"},
		{MediaTypePNG, "PNG", "image/png"},
		{MediaTypeGIF, "GIF", "image/gif"},
		{MediaTypeUnknown, "Unknown", "application/octet-stream"},
	}
	for _, tc := range tests {
		t.Run(tc.str, func(t *testing.T) {
			if got := tc.mt.String(); got != tc.str {
				t.Errorf("String() = %q, want %q", got, tc.str)
			}
			if got := tc.mt.MIMEType(); got != tc.mime {
				t.Errorf("MIMEType() = %q, want %q", got, tc.mime)
			}
		})
	}
}

// TestGoextToMediaType_Unknown checks the default branch of goextToMediaType.
func TestGoextToMediaType_Unknown(t *testing.T) {
	// Pass a MediaType value not listed in the switch (e.g. 99).
	result := goextToMediaType(99)
	if result != MediaTypeUnknown {
		t.Errorf("goextToMediaType(unknown) = %v, want MediaTypeUnknown", result)
	}
}

// TestSanitizeReader_IOError verifies that a read error from the underlying
// reader causes SanitizeReader to return ErrMediaTooLarge.
func TestSanitizeReader_IOError(t *testing.T) {
	_, err := SanitizeReader(&errorReader{})
	if err == nil {
		t.Fatal("expected error from SanitizeReader with failing reader")
	}
	var tooLarge *ErrMediaTooLarge
	if !errors.As(err, &tooLarge) {
		t.Errorf("expected *ErrMediaTooLarge, got %T: %v", err, err)
	}
}

// TestValidateMP4_NoMdat verifies that an MP4 file with no mdat box is
// rejected by the fail-closed core.
//
// Java oracle: Mp4Sanitizer.java — mdat is required; missing mdat returns
// ErrMissingMdat. The old passthrough (encodeMP4Faststart) permitted no-mdat
// inputs; the new fail-closed core does not.
func TestValidateMP4_NoMdat(t *testing.T) {
	// Build ftyp + moov only, no mdat.
	ftyp := mp4.NewFtyp("isom", 0x200, []string{"isom"})
	moov := mp4.NewMoovBox()
	moov.AddChild(mp4.CreateMvhd())

	var buf bytes.Buffer
	if err := ftyp.Encode(&buf); err != nil {
		t.Fatalf("ftyp encode: %v", err)
	}
	if err := moov.Encode(&buf); err != nil {
		t.Fatalf("moov encode: %v", err)
	}

	// The fail-closed core requires mdat; absence returns ErrMissingMdat.
	err := ValidateMP4(buf.Bytes())
	if err == nil {
		t.Fatal("ValidateMP4 (no mdat) should return an error")
	}
	var target *ErrMissingMdat
	if !errors.As(err, &target) {
		t.Errorf("expected *ErrMissingMdat, got %T: %v", err, err)
	}
}

// TestValidate_MP4_FreeBoxNotPassedThrough verifies that a free/skip box
// between ftyp and moov is NOT present in the validated output.
//
// The fail-closed core reconstructs output from ftyp+moov+mdat only — it does
// not pass through arbitrary top-level boxes. This is the mp4san semantics:
// only the validated metadata (ftyp+moov) and the original mdat span are
// emitted.
//
// Java oracle: Mp4Sanitizer.java — output is strictly Metadata||mdat; no
// unknown or padding boxes are forwarded.
func TestValidate_MP4_FreeBoxNotPassedThrough(t *testing.T) {
	ftyp := mp4.NewFtyp("isom", 0x200, []string{"isom"})
	free := mp4.NewFreeBox([]byte{0x00, 0x00}) // 2-byte padding
	moov := mp4.NewMoovBox()
	moov.AddChild(mp4.CreateMvhd())

	var buf bytes.Buffer
	if err := ftyp.Encode(&buf); err != nil {
		t.Fatalf("ftyp: %v", err)
	}
	if err := free.Encode(&buf); err != nil {
		t.Fatalf("free: %v", err)
	}
	if err := moov.Encode(&buf); err != nil {
		t.Fatalf("moov: %v", err)
	}

	// Append a small mdat.
	payload := []byte{0x01, 0x02}
	mdatRaw := make([]byte, 10)
	binary.BigEndian.PutUint32(mdatRaw[0:4], uint32(len(mdatRaw)))
	copy(mdatRaw[4:8], "mdat")
	copy(mdatRaw[8:], payload)
	buf.Write(mdatRaw)

	result, err := Validate(buf.Bytes())
	if err != nil {
		t.Fatalf("Validate returned error: %v", err)
	}
	// The fail-closed core does NOT pass through the free box; only
	// ftyp+moov (as metadata) and the original mdat span appear in the output.
	if bytes.Contains(result.Validated, []byte("free")) {
		t.Error("free box must NOT be present in validated output (fail-closed: no passthrough of arbitrary boxes)")
	}
}

// TestSanitize_GIF checks the Sanitize GIF routing path through goextensions.
// This also exercises the goextToMediaType → MediaTypeGIF path.
func TestSanitize_GIF(t *testing.T) {
	// Minimal GIF87a header — real GIF, not a full image. goextensions returns
	// a sanitize result for it (or may fail). We only need the routing to occur.
	gifData := []byte("GIF87a\x01\x00\x01\x00\x80\x00\x00\xff\xff\xff\x00\x00\x00\x2c\x00\x00\x00\x00\x01\x00\x01\x00\x00\x02\x02\x44\x01\x00\x3b")
	result, err := Sanitize(gifData)
	if err != nil {
		// goextensions may reject the minimal GIF; what matters is routing occurs.
		// If routed, the error is NOT ErrUnsupportedMediaType.
		if err == ErrUnsupportedMediaType {
			t.Errorf("GIF routing: expected goextensions error (not ErrUnsupportedMediaType), got: %v", err)
		}
		return
	}
	if result.MediaType != MediaTypeGIF {
		t.Errorf("Sanitize(GIF): MediaType = %v, want MediaTypeGIF", result.MediaType)
	}
}

// TestValidate_MP4_NilMetadata checks the sanitizeMP4 path where
// SanitizedMetadata.Metadata is nil (moov already before mdat).
// In this path sanitizeMP4 re-parses with mp4ff to produce clean output.
func TestValidate_MP4_NilMetadata(t *testing.T) {
	// Build moov-before-mdat (faststart): SanitizeMP4 returns Metadata=nil.
	mp4Data := append(javaFtyp(), append(javaMoov(), javaMdat()...)...)
	result, err := Validate(mp4Data)
	if err != nil {
		t.Fatalf("Validate(faststart MP4) returned error: %v", err)
	}
	if result.MetadataStripped {
		t.Error("MetadataStripped must be false for already-faststart input")
	}
	if len(result.Validated) == 0 {
		t.Error("Validated must be non-empty")
	}
}

// TestFindMoovOffset_NoMoov checks the findMoovOffset path when no moov box
// is present in the metadata bytes.
func TestFindMoovOffset_NoMoov(t *testing.T) {
	// Build ftyp-only bytes (no moov): findMoovOffset should return 0.
	ftypBytes := javaFtyp()
	got := findMoovOffset(ftypBytes)
	if got != 0 {
		t.Errorf("findMoovOffset without moov: got %d, want 0", got)
	}
}

// TestFindMoovOffset_CorruptedInput checks the scanBoxHeaders error path
// inside findMoovOffset when given garbage input (returns 0 on error).
func TestFindMoovOffset_CorruptedInput(t *testing.T) {
	// 5 bytes: too short for a box header (needs 8).
	corrupt := []byte{0x00, 0x01, 0x02, 0x03, 0x04}
	got := findMoovOffset(corrupt)
	if got != 0 {
		t.Errorf("findMoovOffset with corrupt input: got %d, want 0", got)
	}
}

// ---------------------------------------------------------------------------
// SanitizeMP4 paths
// ---------------------------------------------------------------------------

// TestSanitizeMP4_MissingMdat verifies that an MP4 with ftyp+moov but no mdat
// returns ErrMissingMdat.
func TestSanitizeMP4_MissingMdat(t *testing.T) {
	// ftyp + moov with no mdat.
	input := append(javaFtyp(), javaMoov()...)
	_, err := SanitizeMP4(input)
	if err == nil {
		t.Fatal("expected error for MP4 without mdat")
	}
	var target *ErrMissingMdat
	if !errors.As(err, &target) {
		t.Errorf("expected *ErrMissingMdat, got %T: %v", err, err)
	}
}

// TestSanitizeMP4_DiscontiguousMdat verifies that multiple mdat boxes are
// rejected.  The rejection may surface as either ErrDiscontiguousMdat (our
// guard) or as a MediaValidationError (from mp4ff, which also rejects multiple
// non-empty mdat boxes).
func TestSanitizeMP4_DiscontiguousMdat(t *testing.T) {
	input := buildMP4WithMultipleMdat()
	_, err := SanitizeMP4(input)
	if err == nil {
		t.Fatal("expected error for MP4 with multiple mdat boxes")
	}
	// Either our typed error or a parse error from mp4ff is acceptable.
	var discontig *ErrDiscontiguousMdat
	var mve *MediaValidationError
	if !errors.As(err, &discontig) && !errors.As(err, &mve) {
		t.Errorf("expected *ErrDiscontiguousMdat or *MediaValidationError, got %T: %v", err, err)
	}
}

// TestSanitizeMP4_NoopReturnsNilMetadata verifies the noop path: when moov
// already precedes mdat, Metadata is nil.
func TestSanitizeMP4_NoopReturnsNilMetadata(t *testing.T) {
	// ftyp + moov + mdat (faststart).
	input := append(javaFtyp(), append(javaMoov(), javaMdat()...)...)
	got, err := SanitizeMP4(input)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got.Metadata != nil {
		t.Errorf("Metadata should be nil for already-faststart MP4, got %d bytes", len(got.Metadata))
	}
}

// TestSanitizeMP4_RewriteReturnsMetadata verifies that when moov follows mdat,
// Metadata is non-nil and equals ftyp+moov.
func TestSanitizeMP4_RewriteReturnsMetadata(t *testing.T) {
	expectedMetadata := append(javaFtyp(), javaMoov()...)
	// ftyp + mdat + moov (mdat before moov).
	input := append(javaFtyp(), append(javaMdat(), javaMoov()...)...)

	got, err := SanitizeMP4(input)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got.Metadata == nil {
		t.Fatal("Metadata should be non-nil when moov follows mdat")
	}
	if !bytes.Equal(got.Metadata, expectedMetadata) {
		t.Errorf("Metadata = %d bytes, want %d bytes", len(got.Metadata), len(expectedMetadata))
	}
}

// TestSanitizeMP4_DataOffsetAndLength verifies exact DataOffset and DataLength
// values for the noop case.
func TestSanitizeMP4_DataOffsetAndLength(t *testing.T) {
	ftyp := javaFtyp()
	moov := javaMoov()
	mdat := javaMdat()
	input := append(ftyp, append(moov, mdat...)...)

	got, err := SanitizeMP4(input)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	wantOffset := int64(len(ftyp) + len(moov))
	wantLength := int64(len(mdat))
	if got.DataOffset != wantOffset {
		t.Errorf("DataOffset = %d, want %d", got.DataOffset, wantOffset)
	}
	if got.DataLength != wantLength {
		t.Errorf("DataLength = %d, want %d", got.DataLength, wantLength)
	}
}

// TestSanitizeWebP_Valid verifies that a valid WebP is accepted without error.
func TestSanitizeWebP_Valid(t *testing.T) {
	if err := SanitizeWebP(javaWebp()); err != nil {
		t.Errorf("SanitizeWebP(valid) returned error: %v", err)
	}
}

// TestSanitizeWebP_Empty verifies that an empty slice is rejected.
func TestSanitizeWebP_Empty(t *testing.T) {
	if err := SanitizeWebP([]byte{}); err == nil {
		t.Error("SanitizeWebP(empty) should return an error")
	}
}

// TestSanitizeWebP_Invalid verifies that corrupt WebP is rejected.
func TestSanitizeWebP_Invalid(t *testing.T) {
	data := make([]byte, 12)
	copy(data[0:4], "XXXX") // not RIFF
	if err := SanitizeWebP(data); err == nil {
		t.Error("SanitizeWebP(invalid) should return an error")
	}
}

// TestSanitizeMP4_TruncatedInput verifies that input with <8 bytes returns
// a parse error before any box header is read.
func TestSanitizeMP4_TruncatedInput(t *testing.T) {
	_, err := SanitizeMP4([]byte{0, 0, 0})
	if err == nil {
		t.Fatal("expected error for 3-byte input")
	}
}

// TestSanitizeMP4_FindMdatInChildren_NotMdatType exercises the type-assertion
// branch where a box has type "mdat" but is not *mp4.MdatBox, by calling the
// function directly with an empty children slice.
func TestSanitizeMP4_FindMdatInChildren_NotMdatType(t *testing.T) {
	if mdat := findMdatInChildren(nil); mdat != nil {
		t.Errorf("findMdatInChildren(nil): expected nil, got %v", mdat)
	}
}

// TestSanitizeMP4_DiscontiguousMdat_EmptyPlusReal verifies that an empty mdat
// followed by a real mdat is rejected as discontiguous by our guard (mp4ff
// allows empty+real mdat but we treat it as discontiguous).
func TestSanitizeMP4_DiscontiguousMdat_EmptyPlusReal(t *testing.T) {
	input := buildMP4WithEmptyAndRealMdat()
	_, err := SanitizeMP4(input)
	if err == nil {
		t.Fatal("expected error for MP4 with empty+real mdat (discontiguous)")
	}
	var target *ErrDiscontiguousMdat
	if !errors.As(err, &target) {
		t.Errorf("expected *ErrDiscontiguousMdat, got %T: %v", err, err)
	}
}

// TestSanitizeMP4_ExternalDref verifies that an MP4 with a dref pointing to an
// external file is rejected with ErrExternalDataReference.
//
// Java oracle: Mp4Sanitizer.java:L40
func TestSanitizeMP4_ExternalDref(t *testing.T) {
	input := buildMP4WithExternalDref()
	_, err := SanitizeMP4(input)
	if err == nil {
		t.Fatal("expected error for MP4 with external dref")
	}
	var target *ErrExternalDataReference
	if !errors.As(err, &target) {
		t.Errorf("expected *ErrExternalDataReference, got %T: %v", err, err)
	}
}

// ---------------------------------------------------------------------------
// Helper builders
// ---------------------------------------------------------------------------

// buildMP4WithMultipleMdat returns a raw byte slice with ftyp + mdat + mdat + moov.
func buildMP4WithMultipleMdat() []byte {
	var buf bytes.Buffer
	buf.Write(javaFtyp())
	buf.Write(javaMdat())
	buf.Write(javaMdat())
	buf.Write(javaMoov())
	return buf.Bytes()
}

// buildMP4WithEmptyAndRealMdat returns ftyp + moov + empty_mdat(8 bytes) + real_mdat.
// mp4ff allows this (the empty mdat has no payload), but our countMdatBoxes
// guard rejects it as discontiguous.
func buildMP4WithEmptyAndRealMdat() []byte {
	var buf bytes.Buffer

	// ftyp
	buf.Write(javaFtyp())

	// moov (use mp4ff to build a valid moov so mp4ff parse succeeds)
	moovHdr := make([]byte, 8)
	binary.BigEndian.PutUint32(moovHdr, 8)
	copy(moovHdr[4:], "moov")
	buf.Write(moovHdr)

	// empty mdat (8 bytes: just header, no payload)
	emptyMdat := make([]byte, 8)
	binary.BigEndian.PutUint32(emptyMdat, 8)
	copy(emptyMdat[4:], "mdat")
	buf.Write(emptyMdat)

	// real mdat
	buf.Write(javaMdat())

	return buf.Bytes()
}

// buildMP4WithExternalDref builds a minimal MP4 whose moov contains a trak
// with a dref URL box pointing to an external file, triggering the
// ErrExternalDataReference rejection.
func buildMP4WithExternalDref() []byte {
	// We build raw bytes for an ftyp + synthetic moov containing a URL box
	// with Flags=0 (no self-contained flag) and a non-empty Location string.
	// Rather than using mp4ff's builder (which auto-adds a self-contained URL),
	// we craft the bytes directly.
	//
	// Box tree:
	//   ftyp (20)
	//   moov
	//     trak
	//       mdia
	//         minf
	//           dinf
	//             dref
	//               url  (version=0, flags=0, location="http://x.com\0")
	//   mdat (8)

	urlLocation := "http://x.com"
	// url  box: 4-size + 4-type + 4-version/flags + location + \0
	urlPayload := urlLocation + "\x00"
	urlSize := uint32(8 + 4 + len(urlPayload))

	// dref: 4-size + 4-type + 4-version/flags + 4-entry_count + url  box
	drefSize := uint32(8 + 4 + 4 + urlSize)

	// dinf: 4-size + 4-type + dref
	dinfSize := uint32(8 + drefSize)

	// minf: 4-size + 4-type + dinf
	minfSize := uint32(8 + dinfSize)

	// mdia: 4-size + 4-type + minf
	mdiaSize := uint32(8 + minfSize)

	// trak: 4-size + 4-type + mdia
	trakSize := uint32(8 + mdiaSize)

	// moov: 4-size + 4-type + trak
	moovSize := uint32(8 + trakSize)

	var buf bytes.Buffer
	writeBoxHeader := func(size uint32, boxType string) {
		h := make([]byte, 4)
		binary.BigEndian.PutUint32(h, size)
		buf.Write(h)
		buf.WriteString(boxType)
	}

	// ftyp
	buf.Write(javaFtyp())

	// moov
	writeBoxHeader(moovSize, "moov")
	// trak
	writeBoxHeader(trakSize, "trak")
	// mdia
	writeBoxHeader(mdiaSize, "mdia")
	// minf
	writeBoxHeader(minfSize, "minf")
	// dinf
	writeBoxHeader(dinfSize, "dinf")
	// dref
	writeBoxHeader(drefSize, "dref")
	writeBE(&buf, uint32(0)) // version=0, flags=0
	writeBE(&buf, uint32(1)) // entry_count=1
	// url  box
	writeBoxHeader(urlSize, "url ")
	writeBE(&buf, uint32(0)) // version=0, flags=0 (NOT self-contained)
	buf.WriteString(urlPayload)

	// mdat
	buf.Write(javaMdat())

	return buf.Bytes()
}

// TestDetectMediaType_JPEG verifies that DetectMediaType returns the deprecated
// MediaTypeJPEG constant for data beginning with the JPEG magic bytes.
func TestDetectMediaType_JPEG(t *testing.T) {
	data := buildMinimalJPEG()
	got := DetectMediaType(data)
	if got != MediaTypeJPEG {
		t.Errorf("DetectMediaType(JPEG) = %v (%d), want MediaTypeJPEG (%d)", got, got, MediaTypeJPEG)
	}
}

// TestDetectMediaType_PNG verifies that DetectMediaType returns the deprecated
// MediaTypePNG constant for data beginning with the PNG signature.
func TestDetectMediaType_PNG(t *testing.T) {
	data := buildMinimalPNG()
	got := DetectMediaType(data)
	if got != MediaTypePNG {
		t.Errorf("DetectMediaType(PNG) = %v (%d), want MediaTypePNG (%d)", got, got, MediaTypePNG)
	}
}

// TestDetectMediaType_GIF verifies that DetectMediaType returns the deprecated
// MediaTypeGIF constant for data beginning with a GIF signature.
func TestDetectMediaType_GIF(t *testing.T) {
	data := buildMinimalGIF()
	got := DetectMediaType(data)
	if got != MediaTypeGIF {
		t.Errorf("DetectMediaType(GIF) = %v (%d), want MediaTypeGIF (%d)", got, got, MediaTypeGIF)
	}
}

// TestDetectMediaType_GIF87a verifies that DetectMediaType recognises GIF87a
// in addition to GIF89a.
func TestDetectMediaType_GIF87a(t *testing.T) {
	data := make([]byte, 13)
	copy(data, "GIF87a")
	got := DetectMediaType(data)
	if got != MediaTypeGIF {
		t.Errorf("DetectMediaType(GIF87a) = %v, want MediaTypeGIF", got)
	}
}

// TestDetectMediaType_MP4 verifies that DetectMediaType still returns
// MediaTypeMP4 for MP4 data.
func TestDetectMediaType_MP4(t *testing.T) {
	data := buildMinimalMP4()
	got := DetectMediaType(data)
	if got != MediaTypeMP4 {
		t.Errorf("DetectMediaType(MP4) = %v, want MediaTypeMP4", got)
	}
}

// TestDetectMediaType_WebP verifies that DetectMediaType still returns
// MediaTypeWebP for WebP data.
func TestDetectMediaType_WebP(t *testing.T) {
	data := buildMinimalWebP()
	got := DetectMediaType(data)
	if got != MediaTypeWebP {
		t.Errorf("DetectMediaType(WebP) = %v, want MediaTypeWebP", got)
	}
}

// TestSanitizeResult_Sanitized_FieldPresent verifies via reflection that
// SanitizeResult has a public field named "Sanitized" of type []byte.
func TestSanitizeResult_Sanitized_FieldPresent(t *testing.T) {
	rt := reflect.TypeOf(SanitizeResult{})
	field, ok := rt.FieldByName("Sanitized")
	if !ok {
		t.Fatal("SanitizeResult is missing the 'Sanitized' field; callers using result.Sanitized will fail to compile")
	}
	if field.Type != reflect.TypeOf([]byte{}) {
		t.Errorf("SanitizeResult.Sanitized has type %v, want []byte", field.Type)
	}
}

// TestSanitize_ReturnsSanitizeResultNotValidateResult verifies that Sanitize
// returns *SanitizeResult and that the .Sanitized field is accessible without
// a type assertion.
func TestSanitize_ReturnsSanitizeResultNotValidateResult(t *testing.T) {
	data := buildMinimalWebP()
	result, err := Sanitize(data)
	if err != nil {
		t.Fatalf("Sanitize(WebP) returned unexpected error: %v", err)
	}
	// Direct field access — fails to compile if SanitizeResult is an alias for
	// ValidateResult (which has Validated, not Sanitized).
	_ = result.Sanitized
	if len(result.Sanitized) == 0 {
		t.Error("SanitizeResult.Sanitized must be non-empty for valid WebP input")
	}
}

// TestSanitize_JPEG_SanitizedField verifies that Sanitize populates the
// Sanitized field (not Validated) for JPEG input.
func TestSanitize_JPEG_SanitizedField(t *testing.T) {
	data := buildMinimalJPEG()
	result, err := Sanitize(data)
	if err != nil {
		t.Fatalf("Sanitize(JPEG) returned unexpected error: %v", err)
	}
	if len(result.Sanitized) == 0 {
		t.Error("SanitizeResult.Sanitized must be non-empty for JPEG")
	}
	// Verify EXIF was stripped — APP1 (0xFF 0xE1) should not be present.
	if bytes.Contains(result.Sanitized, []byte{0xFF, 0xE1}) {
		t.Error("Sanitized JPEG should not contain APP1 (EXIF) marker")
	}
}

// TestVP8XDimAbove16383Accepted verifies that a WebP with
// VP8X canvas dimensions between 16384 and 65536 (actual) is accepted when the
// pixel count does not overflow uint32.
//
// webpsan 0.5.3 oracle: only pixel-count overflow is rejected; there is no
// per-dimension cap.
func TestVP8XDimAbove16383Accepted(t *testing.T) {
	// storedW = storedH = 16384 → actual = 16385.
	// 16385 * 16385 = 268,370,225 << 0xFFFFFFFF → must be accepted.
	const stored = uint32(16384)
	vp8xPayload := make([]byte, 10)
	vp8xPayload[4] = byte(stored & 0xFF)
	vp8xPayload[5] = byte((stored >> 8) & 0xFF)
	// storedH = 0 (actual = 1) to keep pixel count very small.
	vp8xPayload[7] = 0x00
	vp8xPayload[8] = 0x00

	var chunks bytes.Buffer
	writeChunk(&chunks, "VP8X", vp8xPayload)
	writeVP8Chunk(&chunks)

	data := buildWebPPayload(&chunks)
	err := SanitizeWebP(data)
	if err != nil {
		t.Errorf("expected WebP with storedW=16384 to be accepted, got: %v", err)
	}
}

// TestVP8XPixelOverflowStillRejected verifies that the
// pixel-count overflow check still fires even without the dimension cap.
// storedW = storedH = 0xFFFF → actual = 65536 → 65536² = 4294967296 > 0xFFFFFFFF.
func TestVP8XPixelOverflowStillRejected(t *testing.T) {
	const stored = uint32(0xFFFF) // actual = 65536
	vp8xPayload := make([]byte, 10)
	vp8xPayload[4] = byte(stored & 0xFF)
	vp8xPayload[5] = byte((stored >> 8) & 0xFF)
	vp8xPayload[7] = byte(stored & 0xFF)
	vp8xPayload[8] = byte((stored >> 8) & 0xFF)

	var chunks bytes.Buffer
	writeChunk(&chunks, "VP8X", vp8xPayload)
	writeVP8Chunk(&chunks)

	assertWebPRejected(t, buildWebPPayload(&chunks))
}
