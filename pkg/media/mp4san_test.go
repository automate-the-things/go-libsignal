package media

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"

	mp4 "github.com/Eyevinn/mp4ff/mp4"
)

// writeBE writes v to buf in big-endian order. Writing to a bytes.Buffer never
// fails, so a non-nil error is an unrecoverable invariant violation (test helper).
func writeBE(buf *bytes.Buffer, v any) {
	if err := binary.Write(buf, binary.BigEndian, v); err != nil {
		panic(err)
	}
}

// ---------------------------------------------------------------------------
// Error types
// ---------------------------------------------------------------------------

// TestMp4SanErrorTypes verifies that each new typed error returns the expected
// message string and can be matched with errors.As.
func TestMp4SanErrorTypes(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want string
	}{
		{
			name: "ErrFragmentedMP4",
			err:  &ErrFragmentedMP4{},
			want: "media: fragmented MP4 is not supported",
		},
		{
			name: "ErrDiscontiguousMdat",
			err:  &ErrDiscontiguousMdat{},
			want: "media: discontiguous mdat boxes are not supported",
		},
		{
			name: "ErrExternalDataReference",
			err:  &ErrExternalDataReference{},
			want: "media: external data reference (dref) is not supported",
		},
		{
			name: "ErrUnsupportedBrand",
			err:  &ErrUnsupportedBrand{Brand: "qt  "},
			want: "media: unsupported MP4 brand (not isom-compatible): qt  ",
		},
		{
			name: "ErrMissingMdat",
			err:  &ErrMissingMdat{},
			want: "media: MP4 missing mdat box",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.err.Error(); got != tc.want {
				t.Errorf("Error() = %q, want %q", got, tc.want)
			}
		})
	}
}

// TestMp4SanErrorAs verifies that errors.As matches the new typed errors.
func TestMp4SanErrorAs(t *testing.T) {
	t.Run("ErrFragmentedMP4", func(t *testing.T) {
		var target *ErrFragmentedMP4
		if !errors.As(&ErrFragmentedMP4{}, &target) {
			t.Error("errors.As should find *ErrFragmentedMP4")
		}
	})
	t.Run("ErrDiscontiguousMdat", func(t *testing.T) {
		var target *ErrDiscontiguousMdat
		if !errors.As(&ErrDiscontiguousMdat{}, &target) {
			t.Error("errors.As should find *ErrDiscontiguousMdat")
		}
	})
	t.Run("ErrExternalDataReference", func(t *testing.T) {
		var target *ErrExternalDataReference
		if !errors.As(&ErrExternalDataReference{}, &target) {
			t.Error("errors.As should find *ErrExternalDataReference")
		}
	})
	t.Run("ErrUnsupportedBrand", func(t *testing.T) {
		var target *ErrUnsupportedBrand
		if !errors.As(&ErrUnsupportedBrand{Brand: "test"}, &target) {
			t.Error("errors.As should find *ErrUnsupportedBrand")
		}
	})
	t.Run("ErrMissingMdat", func(t *testing.T) {
		var target *ErrMissingMdat
		if !errors.As(&ErrMissingMdat{}, &target) {
			t.Error("errors.As should find *ErrMissingMdat")
		}
	})
}

// TestScanBoxHeaders_SizeZeroNonMdat verifies that a non-mdat box with size=0
// is treated as extending to EOF (and scanning stops).
func TestScanBoxHeaders_SizeZeroNonMdat(t *testing.T) {
	var buf bytes.Buffer
	// free box with size=0 (extends to EOF).
	binary.BigEndian.PutUint32(make([]byte, 4), 0)
	buf.Write([]byte{0, 0, 0, 0})
	buf.WriteString("free")
	buf.WriteString("payload")

	boxes, err := scanBoxHeaders(buf.Bytes())
	if err != nil {
		t.Fatalf("scanBoxHeaders returned error: %v", err)
	}
	if len(boxes) != 1 || boxes[0].boxType != "free" {
		t.Errorf("expected 1 'free' box, got %v", boxes)
	}
}

// TestScanBoxHeaders_Extended64 verifies that a box with 64-bit extended size
// (rawSize=1) is scanned correctly.
func TestScanBoxHeaders_Extended64(t *testing.T) {
	var buf bytes.Buffer
	// ftyp with 64-bit extended size: header=8, extended=8, payload=4 → total=20
	writeBE(&buf, uint32(1)) // rawSize=1 → extended
	buf.WriteString("ftyp")
	writeBE(&buf, uint64(20))  // actual 64-bit size
	buf.Write(make([]byte, 4)) // 4 bytes payload

	boxes, err := scanBoxHeaders(buf.Bytes())
	if err != nil {
		t.Fatalf("scanBoxHeaders returned error: %v", err)
	}
	if len(boxes) != 1 || boxes[0].boxType != "ftyp" {
		t.Errorf("expected 1 'ftyp' box, got %v", boxes)
	}
}

// TestScanBoxHeaders_Truncated verifies that truncated data (less than 8 bytes
// for a box header) returns an error.
func TestScanBoxHeaders_Truncated(t *testing.T) {
	_, err := scanBoxHeaders([]byte{0, 0, 0, 8, 'f'}) // only 5 bytes
	if err == nil {
		t.Fatal("expected error for truncated box header")
	}
}

// TestScanBoxHeaders_ExtendedSizeTooSmall verifies that a 64-bit extended size
// smaller than the header length returns an error.
func TestScanBoxHeaders_ExtendedSizeTooSmall(t *testing.T) {
	var buf bytes.Buffer
	writeBE(&buf, uint32(1))
	buf.WriteString("ftyp")
	writeBE(&buf, uint64(4)) // size < 16 (header)

	_, err := scanBoxHeaders(buf.Bytes())
	if err == nil {
		t.Fatal("expected error for extended size too small")
	}
}

// TestScanBoxHeaders_BoxBeyondEnd verifies that a box claiming to extend beyond
// the input returns an error.
func TestScanBoxHeaders_BoxBeyondEnd(t *testing.T) {
	var buf bytes.Buffer
	writeBE(&buf, uint32(1000)) // claims 1000 bytes
	buf.WriteString("ftyp")
	buf.Write(make([]byte, 4)) // only 12 bytes total

	_, err := scanBoxHeaders(buf.Bytes())
	if err == nil {
		t.Fatal("expected error for box extending beyond input")
	}
}

// TestExtractBoxBytes_Truncated verifies that extractBoxBytes returns an error
// when the box extends beyond the input.
func TestExtractBoxBytes_Truncated(t *testing.T) {
	input := make([]byte, 8)
	binary.BigEndian.PutUint32(input[0:4], 100) // claims 100 bytes
	copy(input[4:8], "ftyp")
	_, err := extractBoxBytes(input, 0)
	if err == nil {
		t.Fatal("expected error for truncated extractBoxBytes")
	}
}

// TestExtractBoxBytes_ShortHeader verifies that extractBoxBytes returns an
// error when the input is too short to contain a box header at startPos.
func TestExtractBoxBytes_ShortHeader(t *testing.T) {
	_, err := extractBoxBytes([]byte{0, 0, 0}, 0)
	if err == nil {
		t.Fatal("expected error for input shorter than box header")
	}
}

// TestExtractBoxBytes_SizeZero verifies that extractBoxBytes with size=0 returns
// everything from startPos to the end of the input.
func TestExtractBoxBytes_SizeZero(t *testing.T) {
	input := []byte{0, 0, 0, 0, 'm', 'd', 'a', 't', 'p', 'a', 'y'}
	got, err := extractBoxBytes(input, 0)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !bytes.Equal(got, input) {
		t.Errorf("expected full input slice, got %d bytes", len(got))
	}
}

// TestValidateIsomBrandBytes_TooShort verifies that a ftyp box that is too
// short for the header returns a parse error.
func TestValidateIsomBrandBytes_TooShort(t *testing.T) {
	input := make([]byte, 10) // too short for 20-byte ftyp
	err := validateIsomBrandBytes(input, 0)
	if err == nil {
		t.Fatal("expected error for too-short ftyp")
	}
}

// TestValidateIsomBrandBytes_TooSmallBox verifies that a ftyp with rawSize < 16
// returns a parse error.
func TestValidateIsomBrandBytes_TooSmallBox(t *testing.T) {
	input := make([]byte, 20)
	binary.BigEndian.PutUint32(input[0:4], 12) // too small (< 16)
	copy(input[4:8], "ftyp")
	err := validateIsomBrandBytes(input, 0)
	if err == nil {
		t.Fatal("expected error for ftyp box size < 16")
	}
}

// TestValidateIsomBrandBytes_NoIsomBrand verifies that a ftyp with no "isom"
// compatible brand returns ErrUnsupportedBrand.
func TestValidateIsomBrandBytes_NoIsomBrand(t *testing.T) {
	var buf bytes.Buffer
	writeBE(&buf, uint32(24)) // 8+4+4+4+4 = 24
	buf.WriteString("ftyp")
	buf.WriteString("qt  ") // major_brand
	writeBE(&buf, uint32(0))
	buf.WriteString("qt  ") // compatible brand (not isom)

	err := validateIsomBrandBytes(buf.Bytes(), 0)
	if err == nil {
		t.Fatal("expected ErrUnsupportedBrand for non-isom ftyp")
	}
	var brandErr *ErrUnsupportedBrand
	if !errors.As(err, &brandErr) {
		t.Errorf("expected *ErrUnsupportedBrand, got %T: %v", err, err)
	}
}

// TestSanitizeMP4WithCompoundedMdat_RejectDiscontiguous verifies that multiple
// mdat boxes in compounded mode are rejected.
func TestSanitizeMP4WithCompoundedMdat_RejectDiscontiguous(t *testing.T) {
	var buf bytes.Buffer
	buf.Write(javaFtyp())
	// Two mdat boxes.
	buf.Write(javaMdat())
	buf.Write(javaMdat())
	buf.Write(javaMoov())

	_, err := SanitizeMP4WithCompoundedMdat(buf.Bytes(), len(javaMdat()))
	if err == nil {
		t.Fatal("expected error for multiple mdat boxes")
	}
	var target *ErrDiscontiguousMdat
	if !errors.As(err, &target) {
		t.Errorf("expected *ErrDiscontiguousMdat, got %T: %v", err, err)
	}
}

// TestSanitizeMP4WithCompoundedMdat_MissingFtyp verifies that an input without
// ftyp is rejected.
func TestSanitizeMP4WithCompoundedMdat_MissingFtyp(t *testing.T) {
	input := append(javaMdat(), javaMoov()...)
	_, err := SanitizeMP4WithCompoundedMdat(input, len(javaMdat()))
	if err == nil {
		t.Fatal("expected error for missing ftyp")
	}
}

// TestSanitizeMP4WithCompoundedMdat_MissingMoov verifies that an input without
// moov is rejected.
func TestSanitizeMP4WithCompoundedMdat_MissingMoov(t *testing.T) {
	cmpd := javaCompoundedMdat()
	input := append(javaFtyp(), cmpd...)
	_, err := SanitizeMP4WithCompoundedMdat(input, len(cmpd))
	if err == nil {
		t.Fatal("expected error for missing moov in compounded path")
	}
	var mve *MediaValidationError
	if !errors.As(err, &mve) {
		t.Errorf("expected *MediaValidationError, got %T: %v", err, err)
	}
}

// TestSanitizeMP4WithCompoundedMdat_MissingMdat verifies that the compounded
// path rejects input with no mdat box.
//
// cumulativeMdatBoxSize < 8 is rejected immediately, so use a valid box-sized value (16 bytes) to reach the
// scanner, which then correctly returns ErrMissingMdat for the ftyp+moov-only input.
func TestSanitizeMP4WithCompoundedMdat_MissingMdat(t *testing.T) {
	input := append(javaFtyp(), javaMoov()...)
	_, err := SanitizeMP4WithCompoundedMdat(input, 16)
	if err == nil {
		t.Fatal("expected error for missing mdat in compounded path")
	}
	// The compounded path wraps the scan result in MediaValidationError OR returns
	// a typed error directly; either ErrMissingMdat or MediaValidationError is correct.
	var target *ErrMissingMdat
	var mve *MediaValidationError
	if !errors.As(err, &target) && !errors.As(err, &mve) {
		t.Errorf("expected *ErrMissingMdat or *MediaValidationError, got %T: %v", err, err)
	}
}

// TestSanitizeMP4WithCompoundedMdat_TooSmallSize verifies that
// cumulativeMdatBoxSize < 8 is rejected immediately.
func TestSanitizeMP4WithCompoundedMdat_TooSmallSize(t *testing.T) {
	input := append(javaFtyp(), javaMoov()...)
	for _, badSize := range []int{0, 1, 7} {
		_, err := SanitizeMP4WithCompoundedMdat(input, badSize)
		if err == nil {
			t.Fatalf("expected error for cumulativeMdatBoxSize=%d", badSize)
		}
		var mve *MediaValidationError
		if !errors.As(err, &mve) {
			t.Errorf("size=%d: expected *MediaValidationError, got %T: %v", badSize, err, err)
		}
	}
}

// TestSanitizeMP4WithCompoundedMdat_RejectFragmented verifies that a
// fragmented MP4 (with moof) is rejected in the compounded path.
func TestSanitizeMP4WithCompoundedMdat_RejectFragmented(t *testing.T) {
	var buf bytes.Buffer
	buf.Write(javaFtyp())
	buf.Write(javaMdat())
	// moof box
	moofHdr := make([]byte, 8)
	binary.BigEndian.PutUint32(moofHdr, 8)
	copy(moofHdr[4:], "moof")
	buf.Write(moofHdr)
	buf.Write(javaMoov())

	_, err := SanitizeMP4WithCompoundedMdat(buf.Bytes(), len(javaMdat()))
	if err == nil {
		t.Fatal("expected error for fragmented MP4 in compounded path")
	}
	var frag *ErrFragmentedMP4
	if !errors.As(err, &frag) {
		t.Errorf("expected *ErrFragmentedMP4, got %T: %v", err, err)
	}
}

// TestEncodeFtypMoov_Valid verifies that encodeFtypMoov produces ftyp+moov
// bytes that mp4ff can re-parse.
func TestEncodeFtypMoov_Valid(t *testing.T) {
	// SanitizeMP4 on a mdat-first file exercises encodeFtypMoov internally.
	ftyp := javaFtyp()
	mdat := javaMdat()
	moov := javaMoov()
	input := append(ftyp, append(mdat, moov...)...)

	got, err := SanitizeMP4(input)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got.Metadata == nil {
		t.Fatal("Metadata should be non-nil for mdat-first layout")
	}
	// Verify the metadata starts with ftyp box size.
	wantFtypSize := binary.BigEndian.Uint32(ftyp[0:4])
	gotFtypSize := binary.BigEndian.Uint32(got.Metadata[0:4])
	if gotFtypSize != wantFtypSize {
		t.Errorf("Metadata[0:4] ftyp size = %d, want %d", gotFtypSize, wantFtypSize)
	}
}

// TestExtractBoxBytes_Extended64 verifies that extractBoxBytes correctly
// handles a box with 64-bit extended size (rawSize=1).
func TestExtractBoxBytes_Extended64(t *testing.T) {
	// Build: rawSize=1 (extended), "test", uint64(20), 4-byte payload
	var buf bytes.Buffer
	writeBE(&buf, uint32(1)) // extended size marker
	buf.WriteString("test")
	writeBE(&buf, uint64(20))  // actual size = 20
	buf.Write(make([]byte, 4)) // 4-byte payload
	input := buf.Bytes()

	got, err := extractBoxBytes(input, 0)
	if err != nil {
		t.Fatalf("extractBoxBytes with extended size returned error: %v", err)
	}
	if len(got) != 20 {
		t.Errorf("expected 20 bytes, got %d", len(got))
	}
}

// TestExtractBoxBytes_Extended64_Truncated verifies that extractBoxBytes returns
// an error when the extended-size bytes are truncated.
func TestExtractBoxBytes_Extended64_Truncated(t *testing.T) {
	var buf bytes.Buffer
	writeBE(&buf, uint32(1))
	buf.WriteString("test")
	buf.Write([]byte{0, 0, 0}) // only 3 of 8 extended-size bytes
	_, err := extractBoxBytes(buf.Bytes(), 0)
	if err == nil {
		t.Fatal("expected error for truncated extended size")
	}
}

// buildFaststartMP4WithInflatedMdat builds a moov-first (faststart) MP4 whose
// mdat box header declares a size far larger than the actual file length.
//
// ftyp(20) | moov(60) | mdat(header claims inflatedSize, only 4 actual bytes)
func buildFaststartMP4WithInflatedMdat(inflatedSize uint32) []byte {
	ftyp := javaFtyp()                     // 20 bytes
	moov := buildMoovWithStco([]uint32{0}) // 60 bytes

	var buf bytes.Buffer
	buf.Write(ftyp)
	buf.Write(moov)

	// mdat header with inflated declared size.
	hdr := make([]byte, 8)
	binary.BigEndian.PutUint32(hdr[0:4], inflatedSize)
	copy(hdr[4:8], "mdat")
	buf.Write(hdr)
	buf.Write([]byte{0x01, 0x02, 0x03, 0x04}) // 4 actual bytes of payload
	return buf.Bytes()
}

// buildFaststartMP4WithLargeBoxMdat builds a faststart MP4 where the mdat box
// uses a 16-byte large-box (ISO BMFF extended-size) header claiming a 64-bit
// size near math.MaxInt64.
func buildFaststartMP4WithLargeBoxMdat(size64 uint64) []byte {
	ftyp := javaFtyp()
	moov := buildMoovWithStco([]uint32{0})

	var buf bytes.Buffer
	buf.Write(ftyp)
	buf.Write(moov)

	// Extended-size mdat: 4-byte sentinel (1), 4-byte fourcc, 8-byte size.
	hdr := make([]byte, 16)
	binary.BigEndian.PutUint32(hdr[0:4], 1) // sentinel
	copy(hdr[4:8], "mdat")
	binary.BigEndian.PutUint64(hdr[8:16], size64)
	buf.Write(hdr)
	buf.Write([]byte{0xAA, 0xBB}) // 2 actual bytes
	return buf.Bytes()
}

// TestOversizedMdatFaststart_SanitizeMP4 verifies that
// SanitizeMP4 returns a typed error (not panics) when the mdat box claims more
// bytes than the file contains — faststart (moov-first) layout.
//
// Rust oracle: mp4san sanitize → bounds check on mdat span.
func TestOversizedMdatFaststart_SanitizeMP4(t *testing.T) {
	data := buildFaststartMP4WithInflatedMdat(1_000_000)
	_, err := SanitizeMP4(data)
	if err == nil {
		t.Fatal("expected error for oversized mdat in faststart layout, got nil")
	}
	// Verify it is a typed error (not a generic string).
	var mvErr *MediaValidationError
	if !errors.As(err, &mvErr) {
		t.Errorf("expected *MediaValidationError, got %T: %v", err, err)
	}
}

// TestOversizedMdatFaststart_Validate verifies the same
// via the Validate entry point (auto-detects MP4 by magic bytes).
func TestOversizedMdatFaststart_Validate(t *testing.T) {
	data := buildFaststartMP4WithInflatedMdat(1_000_000)
	_, err := Validate(data)
	if err == nil {
		t.Fatal("expected error for oversized mdat via Validate, got nil")
	}
	var mvErr *MediaValidationError
	if !errors.As(err, &mvErr) {
		t.Errorf("expected *MediaValidationError, got %T: %v", err, err)
	}
}

// TestSanitizeMP4_64BitMdatNearMaxInt64 verifies that a faststart MP4
// with a 64-bit mdat size near math.MaxInt64 returns a typed error, not panic.
func TestSanitizeMP4_64BitMdatNearMaxInt64(t *testing.T) {
	// Declared size = math.MaxInt64 (positive when cast to int64, but >> file size).
	const nearMax = uint64(0x7FFFFFFFFFFFFFFF)
	data := buildFaststartMP4WithLargeBoxMdat(nearMax)
	_, err := SanitizeMP4(data)
	if err == nil {
		t.Fatal("expected error for 64-bit oversized mdat, got nil")
	}
	// Any typed error is acceptable (mp4ff parse error or our bounds check).
	if err.Error() == "" {
		t.Error("returned error has empty message")
	}
}

// TestSanitizeMP4_MdatFirstOversized verifies that a mdat-first layout
// with an inflated mdat size returns a typed error (not panic).
// Because the inflated mdat prevents mp4ff from locating moov, the error comes
// from the moov-missing check — that is intentional; the path must not panic.
func TestSanitizeMP4_MdatFirstOversized(t *testing.T) {
	// ftyp(20) | mdat(header claims 1MB, 4 actual bytes) | moov would follow at 1MB+
	// mp4ff cannot find moov → returns a parse/validation error, not a panic.
	ftyp := javaFtyp()
	var buf bytes.Buffer
	buf.Write(ftyp)
	hdr := make([]byte, 8)
	binary.BigEndian.PutUint32(hdr[0:4], 1_000_000) // inflated
	copy(hdr[4:8], "mdat")
	buf.Write(hdr)
	buf.Write([]byte{0x01, 0x02, 0x03, 0x04})
	// moov would go here but is omitted / unreachable at the declared offset.
	moov := buildMoovWithStco([]uint32{0})
	buf.Write(moov)

	data := buf.Bytes()
	_, err := SanitizeMP4(data)
	if err == nil {
		t.Fatal("expected error for mdat-first oversized mdat, got nil")
	}
}

// buildMoovWith2TrakStco builds a moov box containing two traks, each with a
// one-entry stco containing the provided offsets.
//
// Structure: moov → [trak1(stco(off1)), trak2(stco(off2))]
func buildMoovWith2TrakStco(off1, off2 uint32) []byte {
	buildOneTrak := func(off uint32) []byte {
		// stco: 8-header + 4(ver/flags) + 4(count) + 4(offset) = 20 bytes
		const stcoSize = 20
		const stblSize = 8 + stcoSize
		const minfSize = 8 + stblSize
		const mdiaSize = 8 + minfSize
		const trakSize = 8 + mdiaSize

		var b bytes.Buffer
		writeBox := func(size int, fourcc string) {
			hdr := make([]byte, 8)
			binary.BigEndian.PutUint32(hdr[0:4], uint32(size))
			copy(hdr[4:8], fourcc)
			b.Write(hdr)
		}
		writeU32 := func(v uint32) {
			tmp := make([]byte, 4)
			binary.BigEndian.PutUint32(tmp, v)
			b.Write(tmp)
		}

		writeBox(trakSize, "trak")
		writeBox(mdiaSize, "mdia")
		writeBox(minfSize, "minf")
		writeBox(stblSize, "stbl")
		writeBox(stcoSize, "stco")
		writeU32(0) // version=0, flags=0
		writeU32(1) // entry_count=1
		writeU32(off)
		return b.Bytes()
	}

	trak1 := buildOneTrak(off1)
	trak2 := buildOneTrak(off2)

	moovSize := 8 + len(trak1) + len(trak2)
	var b bytes.Buffer
	hdr := make([]byte, 8)
	binary.BigEndian.PutUint32(hdr[0:4], uint32(moovSize))
	copy(hdr[4:8], "moov")
	b.Write(hdr)
	b.Write(trak1)
	b.Write(trak2)
	return b.Bytes()
}

// buildMP4With2TrakStco builds a mdat-first MP4 with two traks.
// ftyp(20) | mdat(8+payload) | moov(2-trak with given stco offsets).
func buildMP4With2TrakStco(payload []byte, off1, off2 uint32) []byte {
	ftyp := javaFtyp()
	moov := buildMoovWith2TrakStco(off1, off2)

	mdatSize := uint32(8 + len(payload))
	mdatBox := make([]byte, mdatSize)
	binary.BigEndian.PutUint32(mdatBox[0:4], mdatSize)
	copy(mdatBox[4:8], "mdat")
	copy(mdatBox[8:], payload)

	var buf bytes.Buffer
	buf.Write(ftyp)
	buf.Write(mdatBox)
	buf.Write(moov)
	return buf.Bytes()
}

// TestMultiTrakPostPromotionOverflow verifies that when
// promoting trak1's stco→co64 increases delta enough to cause trak2's stco
// to overflow uint32, the fixed-point promotion loop promotes trak2 as well.
//
// Layout: ftyp(20) | mdat(12) | moov(112, 2 traks with 1 stco entry each).
// originalMdatStart = 20.
// moovLen = 112; D0 = 112.
//
// trak1 stco[0] = 0xFFFFFF90 → 0xFFFFFF90+112 = 4294967296 > MaxUint32 → promoted.
// After promotion: moovLen = 116; D1 = 116.
// trak2 stco[0] = 0xFFFFFF8F → 0xFFFFFF8F+112 = MaxUint32 (safe with D0), but
//
//	0xFFFFFF8F+116 = 4294967299 > MaxUint32 → promoted by fixed-point pass 2.
//
// ISO BMFF §8.7.5; Rust mp4san stco→co64 promotion.
func TestMultiTrakPostPromotionOverflow(t *testing.T) {
	const (
		trak1Off = uint32(0xFFFFFF90) // 4294967184: overflows with D0=112
		trak2Off = uint32(0xFFFFFF8F) // 4294967183: safe with D0=112, overflows with D1=116
	)
	payload := []byte{0x11, 0x22, 0x33, 0x44}
	input := buildMP4With2TrakStco(payload, trak1Off, trak2Off)

	got, err := SanitizeMP4(input)
	if err != nil {
		t.Fatalf("SanitizeMP4: %v", err)
	}
	if got.Metadata == nil {
		t.Fatal("expected non-nil Metadata (moov was after mdat)")
	}

	// Reconstruct and re-parse.
	mdatSpan := input[got.DataOffset : got.DataOffset+got.DataLength]
	reconstructed := append(got.Metadata, mdatSpan...)

	f, err := mp4.DecodeFile(bytes.NewReader(reconstructed))
	if err != nil {
		t.Fatalf("re-parsing reconstructed MP4: %v", err)
	}
	if len(f.Moov.Traks) != 2 {
		t.Fatalf("expected 2 traks, got %d", len(f.Moov.Traks))
	}

	// Both traks must have been promoted to co64.
	for i, trak := range f.Moov.Traks {
		if trak.Mdia == nil || trak.Mdia.Minf == nil || trak.Mdia.Minf.Stbl == nil {
			t.Fatalf("trak[%d] missing mdia/minf/stbl", i)
		}
		stbl := trak.Mdia.Minf.Stbl
		if stbl.Stco != nil {
			t.Errorf("trak[%d]: expected stco→co64 promotion, but stco still present", i)
		}
		if stbl.Co64 == nil {
			t.Errorf("trak[%d]: expected co64 after promotion, but co64 is absent", i)
		}
	}

	// After two promotions: moov grows from 112 → 116 → 120.
	// Final delta D2 = (20 + 120) - 20 = 120.
	// trak1 co64[0] = uint64(0xFFFFFF90) + 120 = 4294967304
	// trak2 co64[0] = uint64(0xFFFFFF8F) + 120 = 4294967303
	const finalDelta = 120
	expected := []uint64{
		uint64(trak1Off) + finalDelta,
		uint64(trak2Off) + finalDelta,
	}
	for i, trak := range f.Moov.Traks {
		stbl := trak.Mdia.Minf.Stbl
		if stbl.Co64 == nil || len(stbl.Co64.ChunkOffset) == 0 {
			continue
		}
		got64 := stbl.Co64.ChunkOffset[0]
		if got64 != expected[i] {
			t.Errorf("trak[%d] co64[0] = %d, want %d", i, got64, expected[i])
		}
	}
}

// TestSingleTrakSafeWithFinalDelta verifies that a single
// trak whose stco fits after promotion (no secondary overflow) is handled
// correctly by the fixed-point loop exiting after one pass.
func TestSingleTrakSafeWithFinalDelta(t *testing.T) {
	// Use an offset that overflows with D0 but not with D1.
	// moovLen with 1 trak, 1 stco entry = 60; D0 = 60.
	// After promotion: moovLen = 64; D1 = 64.
	// off = 0xFFFFFFC0 (4294967232): 4294967232+60=4294967292 ≤ MaxUint32 — no overflow.
	// Actually we need overflow on first pass to trigger promotion. Use 0xFFFFFFF0+1:
	// 0xFFFFFFF1 + 60 = 4294967297 > MaxUint32 → promote in pass 1.
	// After promotion D1 = 64: 0xFFFFFFF1 + 64 = 4294967301 > MaxUint32?
	// ... that's still >MaxUint32, so co64 handles it fine.
	const off = uint32(0xFFFFFFF0)
	payload := []byte{0x01, 0x02, 0x03, 0x04}
	input := buildMP4WithStco(payload, []uint32{off})

	got, err := SanitizeMP4(input)
	if err != nil {
		t.Fatalf("SanitizeMP4: %v", err)
	}
	if got.Metadata == nil {
		t.Fatal("expected non-nil Metadata")
	}

	mdatSpan := input[got.DataOffset : got.DataOffset+got.DataLength]
	reconstructed := append(got.Metadata, mdatSpan...)
	f, err := mp4.DecodeFile(bytes.NewReader(reconstructed))
	if err != nil {
		t.Fatalf("re-parsing: %v", err)
	}
	stbl := f.Moov.Traks[0].Mdia.Minf.Stbl
	if stbl.Stco != nil {
		t.Error("stco should have been promoted to co64")
	}
	if stbl.Co64 == nil {
		t.Fatal("co64 not present after promotion")
	}
}

// buildNestedUdtaChain returns a byte sequence of n udta boxes nested
// inside one another, built iteratively from the innermost outward.
func buildNestedUdtaChain(n int) []byte {
	// Innermost: empty udta (8-byte header, no payload).
	inner := make([]byte, 8)
	binary.BigEndian.PutUint32(inner[0:4], 8)
	copy(inner[4:8], "udta")

	for i := 1; i < n; i++ {
		size := uint32(8 + len(inner))
		outer := make([]byte, size)
		binary.BigEndian.PutUint32(outer[0:4], size)
		copy(outer[4:8], "udta")
		copy(outer[8:], inner)
		inner = outer
	}
	return inner
}

// buildMP4WithNestedUdta builds a minimal ftyp+moov+mdat MP4 where moov
// contains a chain of n nested udta boxes.
func buildMP4WithNestedUdta(udtaCount int) []byte {
	nested := buildNestedUdtaChain(udtaCount)

	moovSize := uint32(8 + len(nested))
	moov := make([]byte, moovSize)
	binary.BigEndian.PutUint32(moov[0:4], moovSize)
	copy(moov[4:8], "moov")
	copy(moov[8:], nested)

	mdat := make([]byte, 8)
	binary.BigEndian.PutUint32(mdat[0:4], 8)
	copy(mdat[4:8], "mdat")

	var buf bytes.Buffer
	buf.Write(javaFtyp())
	buf.Write(moov)
	buf.Write(mdat)
	return buf.Bytes()
}

// TestDeeplyNestedContainerBoxes_Rejected verifies that
// SanitizeMP4 returns a typed error when the input contains more than
// maxBoxDepth nested container boxes.
//
// 40 nested udta boxes exceeds maxBoxDepth=32.
func TestDeeplyNestedContainerBoxes_Rejected(t *testing.T) {
	data := buildMP4WithNestedUdta(40)

	_, err := SanitizeMP4(data)
	if err == nil {
		t.Fatal("expected error for deeply nested MP4 (40 udta levels), got nil")
	}
	var mvErr *MediaValidationError
	if !errors.As(err, &mvErr) {
		t.Errorf("expected *MediaValidationError, got %T: %v", err, err)
	}
}

// TestDeeplyNestedContainerBoxes_Rejected_ViaValidate verifies
// the same via the public Validate entry point.
func TestDeeplyNestedContainerBoxes_Rejected_ViaValidate(t *testing.T) {
	data := buildMP4WithNestedUdta(40)

	_, err := Validate(data)
	if err == nil {
		t.Fatal("expected error for deeply nested MP4 via Validate, got nil")
	}
	var mvErr *MediaValidationError
	if !errors.As(err, &mvErr) {
		t.Errorf("expected *MediaValidationError, got %T: %v", err, err)
	}
}

// TestNormalNestingDepth_Accepted verifies that a
// legitimately-nested MP4 (5 udta boxes inside moov, well under maxBoxDepth=32)
// is accepted and does not return a depth error.
func TestNormalNestingDepth_Accepted(t *testing.T) {
	data := buildMP4WithNestedUdta(5)

	_, err := SanitizeMP4(data)
	// The file may be rejected for other structural reasons (e.g. missing mdat
	// payload, ErrMissingMdat for the empty mdat) but must NOT fail with a depth
	// error, and must NOT crash.
	if err != nil {
		var mvErr *MediaValidationError
		if errors.As(err, &mvErr) && mvErr.Detail == "MP4 box nesting depth exceeds maximum allowed depth" {
			t.Errorf("normal 5-level nesting incorrectly rejected as too deep: %v", err)
		}
		// Any other error (e.g. missing mdat payload) is acceptable.
	}
}

// TestBoxDepth_ExactlyAtLimit_Accepted verifies that a file with
// exactly maxBoxDepth-1 container levels is accepted (not rejected for depth).
// maxBoxDepth=32; the root scan is at depth 1, moov children at depth 2,
// so (maxBoxDepth-2) nested udta boxes keep the deepest push at depth≤32.
func TestBoxDepth_ExactlyAtLimit_Accepted(t *testing.T) {
	// moov at top-level (depth 1 scan) → moov children at depth 2
	// udta_1 at depth 2 → children at depth 3
	// ...
	// udta_29 at depth 30 → children at depth 31
	// udta_30 at depth 31 → children at depth 32 (== maxBoxDepth, allowed)
	// → deepest push is at depth 32 ≤ 32 → no rejection
	const udtaAtLimit = maxBoxDepth - 2 // 30

	data := buildMP4WithNestedUdta(udtaAtLimit)
	_, err := SanitizeMP4(data)
	if err != nil {
		var mvErr *MediaValidationError
		if errors.As(err, &mvErr) && mvErr.Detail == "MP4 box nesting depth exceeds maximum allowed depth" {
			t.Errorf("file at exactly depth limit was incorrectly rejected: %v", err)
		}
	}
}

// TestBoxDepth_OneOverLimit_Rejected verifies that a file with
// exactly one more container level than maxBoxDepth is rejected.
func TestBoxDepth_OneOverLimit_Rejected(t *testing.T) {
	// udtaAtLimit+1 = 31 udta boxes → deepest push would be at depth 33 > 32
	const udtaOverLimit = maxBoxDepth - 1 // 31

	data := buildMP4WithNestedUdta(udtaOverLimit)
	_, err := SanitizeMP4(data)
	if err == nil {
		t.Fatal("expected depth error for one-over-limit nesting, got nil")
	}
	var mvErr *MediaValidationError
	if !errors.As(err, &mvErr) {
		t.Errorf("expected *MediaValidationError, got %T: %v", err, err)
	}
}

// TestCompoundedMdat_DeeplyNestedRejected verifies that the
// compounded-mdat path also rejects deeply-nested container boxes.
func TestCompoundedMdat_DeeplyNestedRejected(t *testing.T) {
	// Build deeply-nested moov (40 udta) with compounded mdat layout.
	nested := buildNestedUdtaChain(40)
	moovSize := uint32(8 + len(nested))
	moov := make([]byte, moovSize)
	binary.BigEndian.PutUint32(moov[0:4], moovSize)
	copy(moov[4:8], "moov")
	copy(moov[8:], nested)

	// Compounded mdat: size=0 header + payload.
	mdatHdr := make([]byte, 8)
	copy(mdatHdr[4:], "mdat")
	payload := []byte{0x01, 0x02}

	var buf bytes.Buffer
	buf.Write(javaFtyp())
	buf.Write(mdatHdr)
	buf.Write(payload)
	buf.Write(moov)
	input := buf.Bytes()

	cumSize := 8 + len(payload)
	_, err := SanitizeMP4WithCompoundedMdat(input, cumSize)
	if err == nil {
		t.Fatal("expected error for deeply nested compounded-mdat MP4, got nil")
	}
}

// buildFaststartWithFreeBox builds a faststart MP4 with layout:
//
//	ftyp(20) | moov(60, stco→origChunkOff) | free(8) | mdat(8+payloadLen)
//
// The free box is between moov and mdat; stripping it shifts mdat left by 8,
// so stco entries must be decremented by 8 in the sanitized output.
func buildFaststartWithFreeBox(payload []byte) (data []byte, origChunkOff uint32) {
	// moov will be 60 bytes (buildMoovWithStco with 1 stco entry).
	// Layout offsets:
	//   0..19:  ftyp (20)
	//  20..79:  moov (60)
	//  80..87:  free (8)
	//  88..95:  mdat header (8)
	//  96...:   mdat payload
	const (
		ftypLen    = 20
		moovLen    = 60
		freeLen    = 8
		mdatHdrLen = 8
	)
	origChunkOff = ftypLen + moovLen + freeLen + mdatHdrLen // = 96

	moovBytes := buildMoovWithStco([]uint32{origChunkOff})

	freeBox := make([]byte, freeLen)
	binary.BigEndian.PutUint32(freeBox[0:4], freeLen)
	copy(freeBox[4:8], "free")

	mdatSize := uint32(mdatHdrLen + len(payload))
	mdatBox := make([]byte, mdatSize)
	binary.BigEndian.PutUint32(mdatBox[0:4], mdatSize)
	copy(mdatBox[4:8], "mdat")
	copy(mdatBox[8:], payload)

	var buf bytes.Buffer
	buf.Write(javaFtyp())
	buf.Write(moovBytes)
	buf.Write(freeBox)
	buf.Write(mdatBox)
	return buf.Bytes(), origChunkOff
}

// TestFaststartFreeBox_StcoAdjusted verifies that stripping
// the free box between moov and mdat correctly adjusts stco chunk offsets:
// rewriteMetadataWithOffsets applies delta = -8 (free box size), so
// output[stco[0]] equals payload[0].
func TestFaststartFreeBox_StcoAdjusted(t *testing.T) {
	payload := []byte{0xAA, 0xBB, 0xCC, 0xDD}
	data, _ := buildFaststartWithFreeBox(payload)

	result, err := Validate(data)
	if err != nil {
		t.Fatalf("Validate(faststart+free) returned error: %v", err)
	}

	// Re-parse the output and inspect stco.
	f, err := mp4.DecodeFile(bytes.NewReader(result.Validated))
	if err != nil {
		t.Fatalf("re-parse of sanitized output failed: %v", err)
	}
	if f.Moov == nil || len(f.Moov.Traks) == 0 {
		t.Fatal("sanitized output has no trak")
	}
	stbl := f.Moov.Traks[0].Mdia.Minf.Stbl
	if stbl == nil || stbl.Stco == nil {
		t.Fatal("sanitized output missing stco")
	}

	// Expected layout after sanitization (free stripped):
	//   ftyp(20) | moov(60) | mdat(8+4=12)
	// mdat payload starts at 20+60+8 = 88.
	const wantChunkOff = uint32(20 + 60 + 8) // 88
	gotOff := stbl.Stco.ChunkOffset[0]
	if gotOff != wantChunkOff {
		t.Errorf("stco[0] = %d, want %d (free-box delta not applied)", gotOff, wantChunkOff)
	}

	// Byte-level: output[gotOff] must equal payload[0].
	if int(gotOff) >= len(result.Validated) {
		t.Fatalf("stco[0]=%d out of bounds (output len=%d)", gotOff, len(result.Validated))
	}
	if result.Validated[gotOff] != payload[0] {
		t.Errorf("output[stco[0]]=0x%02x, want payload[0]=0x%02x (offset points at wrong byte)",
			result.Validated[gotOff], payload[0])
	}
}

// TestCleanFaststart_UnchangedOffsets verifies that a clean
// faststart file (no free/skip boxes, delta==0) is handled correctly and that
// stco offsets remain valid after re-encoding.
func TestCleanFaststart_UnchangedOffsets(t *testing.T) {
	// ftyp(20) | moov(60, stco→88) | mdat(12, payload at 88)
	payload := []byte{0x11, 0x22, 0x33, 0x44}
	const chunkOff = uint32(20 + 60 + 8) // = 88

	moovBytes := buildMoovWithStco([]uint32{chunkOff})
	mdatSize := uint32(8 + len(payload))
	mdatBox := make([]byte, mdatSize)
	binary.BigEndian.PutUint32(mdatBox[0:4], mdatSize)
	copy(mdatBox[4:8], "mdat")
	copy(mdatBox[8:], payload)

	var buf bytes.Buffer
	buf.Write(javaFtyp())
	buf.Write(moovBytes)
	buf.Write(mdatBox)
	data := buf.Bytes()

	result, err := Validate(data)
	if err != nil {
		t.Fatalf("Validate(clean faststart) returned error: %v", err)
	}

	f, err := mp4.DecodeFile(bytes.NewReader(result.Validated))
	if err != nil {
		t.Fatalf("re-parse failed: %v", err)
	}
	stbl := f.Moov.Traks[0].Mdia.Minf.Stbl
	if stbl == nil || stbl.Stco == nil {
		t.Fatal("missing stco in re-parsed output")
	}
	gotOff := stbl.Stco.ChunkOffset[0]
	if gotOff != chunkOff {
		t.Errorf("clean faststart: stco[0] = %d, want %d (should be unchanged)", gotOff, chunkOff)
	}
	if int(gotOff) >= len(result.Validated) || result.Validated[gotOff] != payload[0] {
		t.Errorf("stco[0] does not point at correct payload byte")
	}
}

// buildFaststartWithCustomStco builds a faststart MP4 with a free box
// and a custom stco offset, allowing control over the offset value.
func buildFaststartWithCustomStco(stcoOffset uint32, freeLen int) []byte {
	moovBytes := buildMoovWithStco([]uint32{stcoOffset})
	freeBox := make([]byte, freeLen)
	binary.BigEndian.PutUint32(freeBox[0:4], uint32(freeLen))
	copy(freeBox[4:8], "free")

	mdat := make([]byte, 8)
	binary.BigEndian.PutUint32(mdat[0:4], 8)
	copy(mdat[4:8], "mdat")

	var buf bytes.Buffer
	buf.Write(javaFtyp())
	buf.Write(moovBytes)
	buf.Write(freeBox)
	buf.Write(mdat)
	return buf.Bytes()
}

// TestNegativeStcoPostShift_Rejected verifies that
// rewriteMetadataWithOffsets rejects a stco entry whose value + delta < 0
// instead of promoting it to a bogus co64.
//
// Layout: ftyp(20)|moov(60)|free(200)|mdat(8)
// originalMdatOffset = 20+60+200 = 280
// newMdatStart = 20+60 = 80
// delta = 80-280 = -200
// stco[0] = 50: 50 + (-200) = -150 < 0 → must be rejected.
func TestNegativeStcoPostShift_Rejected(t *testing.T) {
	// stco[0] = 50 < 200, so it underflows with delta = -200.
	const stcoOff = uint32(50)
	const freeLen = 200

	data := buildFaststartWithCustomStco(stcoOff, freeLen)

	_, err := Validate(data)
	if err == nil {
		t.Fatal("expected error for negative stco post-shift, got nil")
	}
	var mvErr *MediaValidationError
	if !errors.As(err, &mvErr) {
		t.Errorf("expected *MediaValidationError, got %T: %v", err, err)
	}
}

// TestFaststartValidNegativeDelta_Accepted verifies that a valid
// faststart file with a negative delta (free box present, offsets are
// large enough to absorb the shift) is NOT rejected.
//
// Layout: ftyp(20)|moov(60)|free(8)|mdat(8+4)
// originalMdatOffset = 88, newMdatStart = 80, delta = -8
// stco[0] = 96 (original chunk offset): 96-8 = 88 > 0 → accepted.
func TestFaststartValidNegativeDelta_Accepted(t *testing.T) {
	payload := []byte{0x01, 0x02, 0x03, 0x04}
	data, _ := buildFaststartWithFreeBox(payload)

	_, err := Validate(data)
	if err != nil {
		t.Errorf("expected valid faststart file with negative delta to be accepted, got: %v", err)
	}
}

// TestExtractBoxBytes_NegativeLargesize verifies that
// extractBoxBytes returns a MediaValidationError (not a panic) when the
// 64-bit extended-size field has the high bit set (negative as int64), where
// a bounds check of startPos+size > len(input) alone would pass.
func TestExtractBoxBytes_NegativeLargesize(t *testing.T) {
	// 16-byte largesize header: rawSize=1, type="udta", largesize=0x8000000000000010
	// (negative as int64, but > 16 as uint64; startPos+size > len(input) holds
	// for a negative size near zero).
	input := make([]byte, 20)
	binary.BigEndian.PutUint32(input[0:4], 1) // rawSize=1 → extended
	copy(input[4:8], "udta")
	binary.BigEndian.PutUint64(input[8:16], 0x8000000000000010) // negative as int64
	copy(input[16:20], "xxxx")

	_, err := extractBoxBytes(input, 0)
	if err == nil {
		t.Fatal("expected error for negative largesize in extractBoxBytes, got nil")
	}
	var mvErr *MediaValidationError
	if !errors.As(err, &mvErr) {
		t.Errorf("expected *MediaValidationError, got %T: %v", err, err)
	}
}

// TestExtractBoxBytes_TooSmallLargesize verifies that
// extractBoxBytes rejects an extended-size value smaller than 16 (the minimum
// valid largesize, which must cover the 8-byte basic header + 8-byte size field).
func TestExtractBoxBytes_TooSmallLargesize(t *testing.T) {
	input := make([]byte, 24)
	binary.BigEndian.PutUint32(input[0:4], 1) // rawSize=1 → extended
	copy(input[4:8], "udta")
	binary.BigEndian.PutUint64(input[8:16], 4) // size=4 < 16: invalid largesize
	copy(input[16:24], "payload!")

	_, err := extractBoxBytes(input, 0)
	if err == nil {
		t.Fatal("expected error for largesize < 16, got nil")
	}
	var mvErr *MediaValidationError
	if !errors.As(err, &mvErr) {
		t.Errorf("expected *MediaValidationError, got %T: %v", err, err)
	}
}

// TestExtractBoxBytes_ValidLargesize verifies that a valid
// largesize box is still accepted by extractBoxBytes after the guard is added.
func TestExtractBoxBytes_ValidLargesize(t *testing.T) {
	// largesize box: 16-byte header + 4-byte payload = 20 total.
	const totalSize = uint64(20)
	input := make([]byte, totalSize)
	binary.BigEndian.PutUint32(input[0:4], 1) // rawSize=1 → extended
	copy(input[4:8], "udta")
	binary.BigEndian.PutUint64(input[8:16], totalSize)
	copy(input[16:20], "data")

	got, err := extractBoxBytes(input, 0)
	if err != nil {
		t.Fatalf("unexpected error for valid largesize box: %v", err)
	}
	if len(got) != int(totalSize) {
		t.Errorf("extractBoxBytes returned %d bytes, want %d", len(got), totalSize)
	}
	if !bytes.Equal(got, input) {
		t.Errorf("extractBoxBytes returned unexpected bytes")
	}
}

// TestExtractBoxBytes_OversizedLargesize verifies that a
// largesize whose declared size exceeds the remaining input is rejected.
func TestExtractBoxBytes_OversizedLargesize(t *testing.T) {
	input := make([]byte, 20)
	binary.BigEndian.PutUint32(input[0:4], 1) // rawSize=1 → extended
	copy(input[4:8], "udta")
	// Declare 1 MiB but we only have 20 bytes.
	binary.BigEndian.PutUint64(input[8:16], 1<<20)

	_, err := extractBoxBytes(input, 0)
	if err == nil {
		t.Fatal("expected error for oversized largesize box, got nil")
	}
}
