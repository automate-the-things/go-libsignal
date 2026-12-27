package zkcredential

import (
	"errors"
	"testing"

	"github.com/gtank/ristretto255"
)

func TestShoExt_GetPoint_Valid(t *testing.T) {
	sho := NewShoHmacSha256Ext("test_get_point")
	sho.AbsorbAndRatchet([]byte("test data"))

	p, err := sho.GetPoint()
	if err != nil {
		t.Fatalf("GetPoint failed: %v", err)
	}
	if p == nil {
		t.Fatal("expected non-nil point")
	}

	// Verify it's a valid ristretto point by encoding and re-decoding.
	encoded := p.Bytes()
	check := ristretto255.NewIdentityElement()
	if _, err := check.SetCanonicalBytes(encoded); err != nil {
		t.Fatalf("point is not valid ristretto: %v", err)
	}
}

func TestShoExt_GetScalar_Valid(t *testing.T) {
	sho := NewShoHmacSha256Ext("test_get_scalar")
	sho.AbsorbAndRatchet([]byte("test data"))

	sc, err := sho.GetScalar()
	if err != nil {
		t.Fatalf("GetScalar failed: %v", err)
	}
	if sc == nil {
		t.Fatal("expected non-nil scalar")
	}

	// Verify it's a valid scalar by encoding.
	encoded := sc.Bytes()
	if len(encoded) != 32 {
		t.Fatalf("expected 32-byte scalar encoding, got %d", len(encoded))
	}
}

func TestShoExt_MustGetPoint_NoPanic(t *testing.T) {
	sho := NewShoHmacSha256Ext("test_must_get_point")
	sho.AbsorbAndRatchet([]byte("data"))
	// Should not panic.
	p := sho.MustGetPoint()
	if p == nil {
		t.Fatal("expected non-nil point")
	}
}

func TestShoExt_MustGetScalar_NoPanic(t *testing.T) {
	sho := NewShoHmacSha256Ext("test_must_get_scalar")
	sho.AbsorbAndRatchet([]byte("data"))
	// Should not panic.
	sc := sho.MustGetScalar()
	if sc == nil {
		t.Fatal("expected non-nil scalar")
	}
}

func TestShoExt_MultiplePointsAreDistinct(t *testing.T) {
	sho := NewShoHmacSha256Ext("test_distinct_points")
	sho.AbsorbAndRatchet([]byte("seed"))

	p1 := sho.MustGetPoint()
	p2 := sho.MustGetPoint()

	if p1.Equal(p2) == 1 {
		t.Fatal("successive GetPoint calls should produce different points")
	}
}

func TestShoExt_MultipleScalarsAreDistinct(t *testing.T) {
	sho := NewShoHmacSha256Ext("test_distinct_scalars")
	sho.AbsorbAndRatchet([]byte("seed"))

	s1 := sho.MustGetScalar()
	s2 := sho.MustGetScalar()

	if s1.Equal(s2) == 1 {
		t.Fatal("successive GetScalar calls should produce different scalars")
	}
}

func TestShoExt_Clone(t *testing.T) {
	sho := NewShoHmacSha256Ext("test_clone")
	sho.AbsorbAndRatchet([]byte("data"))

	cloned := sho.Clone()
	// Both should produce the same point.
	p1 := sho.MustGetPoint()
	p2 := cloned.MustGetPoint()

	if p1.Equal(p2) != 1 {
		t.Fatal("cloned SHO should produce the same output")
	}
}

func TestShoExt_SqueezeAndRatchet(t *testing.T) {
	sho1 := NewShoHmacSha256Ext("test_squeeze_ratchet")
	sho1.AbsorbAndRatchet([]byte("seed"))
	out1 := sho1.SqueezeAndRatchet(32)

	sho2 := NewShoHmacSha256Ext("test_squeeze_ratchet")
	sho2.AbsorbAndRatchet([]byte("seed"))
	out2 := sho2.SqueezeAndRatchet(32)

	if len(out1) != 32 || len(out2) != 32 {
		t.Fatal("expected 32-byte output")
	}
	for i := range out1 {
		if out1[i] != out2[i] {
			t.Fatal("SqueezeAndRatchet should be deterministic")
		}
	}
}

func TestShoExt_AbsorbAndRatchet(t *testing.T) {
	sho1 := NewShoHmacSha256Ext("test_absorb_ratchet")
	sho1.AbsorbAndRatchet([]byte("data1"))
	p1 := sho1.MustGetPoint()

	sho2 := NewShoHmacSha256Ext("test_absorb_ratchet")
	sho2.AbsorbAndRatchet([]byte("data2"))
	p2 := sho2.MustGetPoint()

	if p1.Equal(p2) == 1 {
		t.Fatal("different absorbed data should produce different points")
	}
}

func TestNewShoSha256Ext(t *testing.T) {
	sho := NewShoSha256Ext("test_sha256_ext")
	if sho == nil {
		t.Fatal("expected non-nil ShoExt")
	}
	sho.AbsorbAndRatchet([]byte("data"))
	p := sho.MustGetPoint()
	if p == nil {
		t.Fatal("expected non-nil point from SHA-256 ShoExt")
	}
}

func TestNewShoExt_Wrapping(t *testing.T) {
	inner := NewShoHmacSha256Ext("inner")
	wrapped := NewShoExt(inner.SHO)
	if wrapped == nil {
		t.Fatal("expected non-nil wrapped ShoExt")
	}
	wrapped.AbsorbAndRatchet([]byte("data"))
	p := wrapped.MustGetPoint()
	if p == nil {
		t.Fatal("expected non-nil point from wrapped ShoExt")
	}
}

func TestPointFromSingleElligator_Valid(t *testing.T) {
	input := make([]byte, 32)
	for i := range input {
		input[i] = byte(i + 1)
	}

	p, err := PointFromSingleElligator(input)
	if err != nil {
		t.Fatalf("PointFromSingleElligator failed: %v", err)
	}
	if p == nil {
		t.Fatal("expected non-nil point")
	}
}

func TestPointFromSingleElligator_WrongSize(t *testing.T) {
	_, err := PointFromSingleElligator(make([]byte, 16))
	if err == nil {
		t.Fatal("expected error for wrong input size")
	}
	var sizeErr *ErrSingleElligatorInputSize
	if !errors.As(err, &sizeErr) {
		t.Errorf("expected ErrSingleElligatorInputSize, got: %T", err)
	}
	if sizeErr.Got != 16 {
		t.Errorf("Got = %d, want 16", sizeErr.Got)
	}
}

func TestPointFromSingleElligator_Deterministic(t *testing.T) {
	input := make([]byte, 32)
	for i := range input {
		input[i] = byte(i + 5)
	}

	p1, err := PointFromSingleElligator(input)
	if err != nil {
		t.Fatalf("first call failed: %v", err)
	}
	p2, err := PointFromSingleElligator(input)
	if err != nil {
		t.Fatalf("second call failed: %v", err)
	}

	if p1.Equal(p2) != 1 {
		t.Fatal("PointFromSingleElligator should be deterministic")
	}
}

func TestPointFromSingleElligator_DifferentInputs(t *testing.T) {
	input1 := make([]byte, 32)
	input2 := make([]byte, 32)
	input2[0] = 1

	p1, _ := PointFromSingleElligator(input1)
	p2, _ := PointFromSingleElligator(input2)

	if p1.Equal(p2) == 1 {
		t.Fatal("different inputs should produce different points")
	}
}

func TestGetPointSingleElligator_Valid(t *testing.T) {
	sho := NewShoHmacSha256Ext("test_single_elligator")
	sho.AbsorbAndRatchet([]byte("test"))

	p, err := sho.GetPointSingleElligator()
	if err != nil {
		t.Fatalf("GetPointSingleElligator failed: %v", err)
	}
	if p == nil {
		t.Fatal("expected non-nil point")
	}
}

func TestMustGetPointSingleElligator_NoPanic(t *testing.T) {
	sho := NewShoHmacSha256Ext("test_must_single_elligator")
	sho.AbsorbAndRatchet([]byte("data"))

	p := sho.MustGetPointSingleElligator()
	if p == nil {
		t.Fatal("expected non-nil point")
	}
}

func TestGetPointSingleElligator_Deterministic(t *testing.T) {
	sho1 := NewShoHmacSha256Ext("test_single_elligator_det")
	sho1.AbsorbAndRatchet([]byte("seed"))
	p1, err := sho1.GetPointSingleElligator()
	if err != nil {
		t.Fatalf("first call failed: %v", err)
	}

	sho2 := NewShoHmacSha256Ext("test_single_elligator_det")
	sho2.AbsorbAndRatchet([]byte("seed"))
	p2, err := sho2.GetPointSingleElligator()
	if err != nil {
		t.Fatalf("second call failed: %v", err)
	}

	if p1.Equal(p2) != 1 {
		t.Fatal("GetPointSingleElligator should be deterministic")
	}
}

func TestNewShoExt(t *testing.T) {
	sho := NewShoHmacSha256Ext("wrap_test")
	wrapped := NewShoExt(sho.SHO)
	p := wrapped.MustGetPoint()
	if p == nil {
		t.Fatal("MustGetPoint returned nil")
	}
}

func TestShoExtClone(t *testing.T) {
	sho1 := NewShoHmacSha256Ext("clone_test")
	sho1.AbsorbAndRatchet([]byte("data"))

	sho2 := sho1.Clone()

	p1 := sho1.MustGetPoint()
	p2 := sho2.MustGetPoint()
	if p1.Equal(p2) != 1 {
		t.Error("cloned SHO should produce same point")
	}
}
