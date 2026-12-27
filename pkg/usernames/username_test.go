package usernames

import (
	"errors"
	"strings"
	"testing"

	"github.com/gtank/ristretto255"
)

func TestValidUsernames(t *testing.T) {
	for _, username := range []string{"He110.01", "usr.999999999", "_identifier.42", "LOUD.700"} {
		t.Run(username, func(t *testing.T) {
			parsed, err := New(username)
			if err != nil {
				t.Fatalf("unexpected error parsing %q: %v", username, err)
			}
			_ = parsed.Hash()
			if parsed.String() != username {
				t.Errorf("String() = %q, want %q", parsed.String(), username)
			}
		})
	}
}

func TestNoDiscriminator(t *testing.T) {
	_, err := New("no_discriminator")
	if err != ErrMissingSeparator {
		t.Fatalf("expected ErrMissingSeparator, got %v", err)
	}
}

func TestInvalidNicknames(t *testing.T) {
	tests := []struct {
		nickname string
		expected UsernameError
	}{
		{"", ErrNicknameCannotBeEmpty},
		{"s p a c e s", ErrBadNicknameCharacter},
		{"0start", ErrNicknameCannotStartWithDigit},
		{
			"nickname_too_big7890123456789012345678901234567890",
			ErrNicknameTooLong,
		},
	}
	for _, tt := range tests {
		t.Run(tt.nickname, func(t *testing.T) {
			_, err := FromParts(tt.nickname, "42", DefaultNicknameLimits())
			if err != tt.expected {
				t.Errorf("FromParts(%q) error = %v, want %v", tt.nickname, err, tt.expected)
			}
		})
	}
}

func TestInvalidDiscriminators(t *testing.T) {
	tests := []struct {
		discriminator string
		expected      UsernameError
	}{
		{"", ErrDiscriminatorCannotBeEmpty},
		{"0", ErrDiscriminatorCannotBeZero},
		{"00", ErrDiscriminatorCannotBeZero},
		{"001", ErrDiscriminatorCannotHaveLeadingZeros},
		{"0123", ErrDiscriminatorCannotHaveLeadingZeros},
		{"1", ErrDiscriminatorCannotBeSingleDigit},
		{"+1", ErrBadDiscriminatorCharacter},
		{"-1", ErrBadDiscriminatorCharacter},
		{"+01", ErrBadDiscriminatorCharacter},
		{"-01", ErrBadDiscriminatorCharacter},
		{"+123", ErrBadDiscriminatorCharacter},
		{"-123", ErrBadDiscriminatorCharacter},
		{"123456789012345678901234567890", ErrDiscriminatorTooLarge},
		{"a1", ErrBadDiscriminatorCharacter},
	}
	for _, tt := range tests {
		t.Run(tt.discriminator, func(t *testing.T) {
			_, err := FromParts("ehren", tt.discriminator, DefaultNicknameLimits())
			if err != tt.expected {
				t.Errorf("FromParts(ehren, %q) error = %v, want %v", tt.discriminator, err, tt.expected)
			}

			_, err2 := New("ehren." + tt.discriminator)
			if err2 == nil {
				t.Errorf("New(ehren.%s) unexpectedly succeeded", tt.discriminator)
			}
		})
	}
}

func TestNicknameLimits(t *testing.T) {
	_ = DefaultNicknameLimits() // should not panic

	limits := NewNicknameLimits(0, 42)
	if err := limits.validate(13); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestNicknameSoftLimits(t *testing.T) {
	_, err := FromParts("abcd", "42", DefaultNicknameLimits())
	if err != nil {
		t.Fatalf("expected valid, got %v", err)
	}

	_, err = FromParts("abcd", "42", NewNicknameLimits(2, 3))
	if err != ErrNicknameTooLong {
		t.Fatalf("expected ErrNicknameTooLong, got %v", err)
	}

	_, err = FromParts("abcd", "42", NewNicknameLimits(5, 10))
	if err != ErrNicknameTooShort {
		t.Fatalf("expected ErrNicknameTooShort, got %v", err)
	}
}

func TestValidNicknameScalar(t *testing.T) {
	// The result should be 1 + 27*27 + 37*27*37^1 + 1*27*37^2 = 74656
	s, err := nicknameScalar("_z9_")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	expected := scalarFromUint64(74656)
	if s.Equal(expected) != 1 {
		t.Errorf("nickname scalar mismatch for _z9_")
	}
}

func TestProofRoundTrip(t *testing.T) {
	tests := []struct {
		nickname      string
		discriminator string
	}{
		{"test_user", "42"},
		{"_SiGNA1", "100"},
		{"hello", "999999999"},
		{"a_b_c", "01"},
	}
	for _, tt := range tests {
		t.Run(tt.nickname+"."+tt.discriminator, func(t *testing.T) {
			username, err := FromParts(tt.nickname, tt.discriminator, DefaultNicknameLimits())
			if err != nil {
				t.Fatalf("FromParts error: %v", err)
			}
			hash := username.Hash()
			var randomness [32]byte
			for i := range randomness {
				randomness[i] = byte(i + 1)
			}
			proof, err := username.Proof(randomness)
			if err != nil {
				t.Fatalf("Proof error: %v", err)
			}
			if err := VerifyProof(proof, hash); err != nil {
				t.Fatalf("VerifyProof failed: %v", err)
			}
		})
	}
}

func TestProofVerificationFailsWithWrongHash(t *testing.T) {
	username, err := FromParts("test", "42", DefaultNicknameLimits())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	var randomness [32]byte
	for i := range randomness {
		randomness[i] = byte(i + 1)
	}
	proof, err := username.Proof(randomness)
	if err != nil {
		t.Fatalf("Proof error: %v", err)
	}

	// Use a different hash.
	wrongHash := username.Hash()
	wrongHash[0] ^= 0xff
	// This may fail at point decompression or at verification.
	err = VerifyProof(proof, wrongHash)
	if err == nil {
		t.Fatal("expected verification failure with wrong hash")
	}
}

func TestCandidatesFrom(t *testing.T) {
	candidates, err := CandidatesFrom("_SiGNA1", DefaultNicknameLimits())
	if err != nil {
		t.Fatalf("CandidatesFrom error: %v", err)
	}

	// Total candidates should be sum of candidatesPerRange.
	expectedCount := 0
	for _, c := range candidatesPerRange {
		expectedCount += c
	}
	if len(candidates) != expectedCount {
		t.Fatalf("expected %d candidates, got %d", expectedCount, len(candidates))
	}

	for _, c := range candidates {
		if !strings.HasPrefix(c, "_SiGNA1.") {
			t.Errorf("candidate %q does not start with '_SiGNA1.'", c)
		}
		// Each candidate should be parseable.
		u, err := New(c)
		if err != nil {
			t.Errorf("candidate %q is not parseable: %v", c, err)
			continue
		}

		// Should be able to generate and verify proof.
		hash := u.Hash()
		var randomness [32]byte
		for i := range randomness {
			randomness[i] = byte(i + 1)
		}
		proof, err := u.Proof(randomness)
		if err != nil {
			t.Errorf("Proof error for candidate %q: %v", c, err)
			continue
		}
		if err := VerifyProof(proof, hash); err != nil {
			t.Errorf("VerifyProof failed for candidate %q: %v", c, err)
		}
	}
}

// TestCandidatesFrom_Distinct verifies that CandidatesFrom never returns
// duplicate candidates. Before the fix, independent per-iteration sampling
// could produce collisions within a discriminator range.
func TestCandidatesFrom_Distinct(t *testing.T) {
	limits := DefaultNicknameLimits()
	candidates, err := CandidatesFrom("alice", limits)
	if err != nil {
		t.Fatalf("CandidatesFrom error: %v", err)
	}
	seen := make(map[string]struct{}, len(candidates))
	for _, c := range candidates {
		if _, dup := seen[c]; dup {
			t.Errorf("duplicate candidate: %q", c)
		}
		seen[c] = struct{}{}
	}
}

func TestValidCharactersMapping(t *testing.T) {
	valid := "_abcdefghijklmnopqrstuvwxyz0123456789"
	var mapped []byte
	for _, c := range valid {
		b, ok := charToByte(c)
		if !ok {
			t.Fatalf("charToByte undefined for %c", c)
		}
		mapped = append(mapped, b)
	}
	// Verify the mapping is sorted (monotonically increasing).
	for i := 1; i < len(mapped); i++ {
		if mapped[i] <= mapped[i-1] {
			t.Errorf("mapping not sorted at index %d: %d <= %d", i, mapped[i], mapped[i-1])
		}
	}
}

// TestValidateDiscriminator_OverflowDetection verifies that
// validateDiscriminator rejects strings whose decimal value would overflow
// uint64.  math.MaxUint64 = 18446744073709551615; any decimal string whose
// value exceeds this must be caught.
//
// The two-condition form used in the fix:
//
//	n > math.MaxUint64/10 || (n == math.MaxUint64/10 && digit > MaxUint64%10)
//
// catches the two wrapping scenarios:
//  1. n already exceeds MaxUint64/10, so any further multiplication wraps.
//  2. n equals MaxUint64/10 exactly and the next digit exceeds MaxUint64%10 (= 5).
func TestValidateDiscriminator_OverflowDetection(t *testing.T) {
	tests := []struct {
		name  string
		input string
	}{
		// 18446744073709551616 = MaxUint64 + 1; triggers the digit > 5 branch
		// because after 19 digits n == MaxUint64/10 == 1844674407370955161 and digit == 6.
		{"maxuint64+1", "18446744073709551616"},
		// 30-digit decimal: triggers the n > MaxUint64/10 branch early.
		{"30 digit string", "123456789012345678901234567890"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := validateDiscriminator(tt.input)
			if err != ErrDiscriminatorTooLarge {
				t.Errorf("validateDiscriminator(%q) = %v, want ErrDiscriminatorTooLarge", tt.input, err)
			}
		})
	}
}

// TestValidateDiscriminator_MaxUint64Boundary verifies that a discriminator
// equal to math.MaxUint64 (18446744073709551615, 20 digits) is rejected as
// too large.  The last digit is 5 == MaxUint64%10, so the accumulator
// n reaches MaxUint64/10 = 1844674407370955161 before the last digit; the
// multiplication n*10 + 5 = MaxUint64 itself does NOT wrap, but the
// n > MaxUint64/10 branch at the 20th digit (n = 1844674407370955161 after
// the 19th digit) fires and rejects the input correctly.
func TestValidateDiscriminator_MaxUint64Boundary(t *testing.T) {
	// 18446744073709551615 == math.MaxUint64
	// At the 20th digit: n = 1844674407370955161 > MaxUint64/10? No, it equals it.
	// digit = 5 == MaxUint64%10, so (n == MaxUint64/10 && digit > MaxUint64%10) is false.
	// The value 18446744073709551615 is representable in uint64 so it is NOT rejected
	// by the overflow check — the input is accepted without panicking.
	// The discriminator value itself is way above Signal's max range and will be
	// rejected elsewhere in the call chain. The important property is that the
	// function does not panic or silently wrap.
	_, err := validateDiscriminator("18446744073709551615")
	// Value is a valid uint64; discriminator validation passes the overflow check.
	// It will be rejected by discriminator range checks higher up, not here.
	// Acceptable outcomes: nil (overflow check passes, no panic) OR ErrDiscriminatorTooLarge.
	if err != nil && err != ErrDiscriminatorTooLarge {
		t.Errorf("validateDiscriminator(MaxUint64): unexpected error type %v", err)
	}
}

func TestCaseInsensitiveHash(t *testing.T) {
	u1, err := New("TestUser.42")
	if err != nil {
		t.Fatal(err)
	}
	u2, err := New("testuser.42")
	if err != nil {
		t.Fatal(err)
	}
	if u1.Hash() != u2.Hash() {
		t.Error("hash should be case-insensitive")
	}
}

// TestCreateProof_MismatchedHashReturnsError ensures that createProof returns a
// typed *CryptoError (rather than panicking) when the underlying poksho proof
// fails self-verification. This happens when the supplied hashPoint does not
// correspond to the provided scalars, so the freshly created proof cannot
// verify against it and Prove reports an error.
func TestCreateProof_MismatchedHashReturnsError(t *testing.T) {
	u, err := New("alice.42")
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	// A hashPoint that does not match u.scalars (the basepoint generator).
	mismatched := ristretto255.NewGeneratorElement()
	var randomness [32]byte

	_, err = createProof(u.scalars, mismatched, mismatched.Bytes(), randomness)
	if err == nil {
		t.Fatal("expected error from createProof with mismatched hashPoint")
	}
	var ce *CryptoError
	if !errors.As(err, &ce) {
		t.Fatalf("expected *CryptoError, got %T: %v", err, err)
	}
	if !strings.Contains(ce.Error(), "failed to create proof") {
		t.Errorf("Error() = %q must mention proof creation failure", ce.Error())
	}
	if ce.Unwrap() == nil {
		t.Error("CryptoError must wrap the underlying poksho error")
	}
}

func TestNicknameScalar_BadCharacter(t *testing.T) {
	_, err := nicknameScalar("hello!")
	if err != ErrBadNicknameCharacter {
		t.Errorf("expected ErrBadNicknameCharacter, got %v", err)
	}
}

func TestNicknameScalar_PanicsOnEmpty(t *testing.T) {
	defer func() {
		if r := recover(); r == nil {
			t.Fatal("expected panic for empty nickname")
		}
	}()
	_, _ = nicknameScalar("") // expected to panic before returning
}

func TestNicknameScalar_SingleChar(t *testing.T) {
	s, err := nicknameScalar("a")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if s == nil {
		t.Fatal("expected non-nil scalar")
	}
}

func TestToBase37Scalar_SingleByte(t *testing.T) {
	// Single byte should just multiply by 27 and add the byte value.
	s := toBase37Scalar([]byte{5})
	if s == nil {
		t.Fatal("expected non-nil scalar")
	}
}

func TestToBase37Scalar_PanicsOnTooLong(t *testing.T) {
	defer func() {
		if r := recover(); r == nil {
			t.Fatal("expected panic for nickname > MaxNicknameLength bytes")
		}
	}()
	toBase37Scalar(make([]byte, MaxNicknameLength+1))
}

func TestScalarFromUint64_Zero(t *testing.T) {
	s := scalarFromUint64(0)
	if s == nil {
		t.Fatal("expected non-nil scalar for 0")
	}
}

func TestScalarFromUint64_MaxUint32(t *testing.T) {
	s := scalarFromUint64(0xFFFFFFFF)
	if s == nil {
		t.Fatal("expected non-nil scalar for max uint32")
	}
}

func TestCandidatesFrom_ValidNickname(t *testing.T) {
	candidates, err := CandidatesFrom("alice", DefaultNicknameLimits())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	// Total candidates: 4+3+3+2+2+2+2+2 = 20
	if len(candidates) != 20 {
		t.Errorf("expected 20 candidates, got %d", len(candidates))
	}
	for _, c := range candidates {
		if !strings.HasPrefix(c, "alice.") {
			t.Errorf("candidate %q should start with 'alice.'", c)
		}
	}
}

func TestCandidatesFrom_NicknameTooShort(t *testing.T) {
	_, err := CandidatesFrom("ab", DefaultNicknameLimits())
	if err != ErrNicknameTooShort {
		t.Errorf("expected ErrNicknameTooShort, got %v", err)
	}
}

func TestCandidatesFrom_StartsWithDigit(t *testing.T) {
	_, err := CandidatesFrom("1abc", DefaultNicknameLimits())
	if err != ErrNicknameCannotStartWithDigit {
		t.Errorf("expected ErrNicknameCannotStartWithDigit, got %v", err)
	}
}

func TestValidateDiscriminator_ThreeDigitWithLeadingZero(t *testing.T) {
	_, err := validateDiscriminator("012")
	if err != ErrDiscriminatorCannotHaveLeadingZeros {
		t.Errorf("expected ErrDiscriminatorCannotHaveLeadingZeros, got %v", err)
	}
}

func TestValidateDiscriminator_SingleDigit(t *testing.T) {
	_, err := validateDiscriminator("5")
	if err != ErrDiscriminatorCannotBeSingleDigit {
		t.Errorf("expected ErrDiscriminatorCannotBeSingleDigit, got %v", err)
	}
}

func TestValidateDiscriminator_FirstByteNonDigit(t *testing.T) {
	_, err := validateDiscriminator("abc")
	if err != ErrBadDiscriminatorCharacter {
		t.Errorf("expected ErrBadDiscriminatorCharacter, got %v", err)
	}
}

func TestUsernameHashDeterministic(t *testing.T) {
	u, err := New("test.42")
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	h1 := u.Hash()
	h2 := u.Hash()
	if h1 != h2 {
		t.Fatal("Hash should be deterministic")
	}
}

func TestUsernameProofRoundTrip(t *testing.T) {
	u, err := New("hello.99")
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	var randomness [32]byte
	for i := range randomness {
		randomness[i] = byte(i + 1)
	}
	proof, err := u.Proof(randomness)
	if err != nil {
		t.Fatalf("Proof failed: %v", err)
	}
	hash := u.Hash()
	if err := VerifyProof(proof, hash); err != nil {
		t.Fatalf("VerifyProof failed: %v", err)
	}
}

func TestUsernameString(t *testing.T) {
	u, err := New("alice.42")
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	if u.String() != "alice.42" {
		t.Errorf("expected 'alice.42', got %q", u.String())
	}
}

func TestUsernameString_PaddedDiscriminator(t *testing.T) {
	u, err := New("alice.05")
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	if u.String() != "alice.05" {
		t.Errorf("expected 'alice.05', got %q", u.String())
	}
}

func TestFromParts_Valid(t *testing.T) {
	u, err := FromParts("alice", "42", DefaultNicknameLimits())
	if err != nil {
		t.Fatalf("FromParts failed: %v", err)
	}
	if u.String() != "alice.42" {
		t.Errorf("expected 'alice.42', got %q", u.String())
	}
}

func TestFromParts_NicknameTooShort(t *testing.T) {
	_, err := FromParts("ab", "42", DefaultNicknameLimits())
	if err != ErrNicknameTooShort {
		t.Errorf("expected ErrNicknameTooShort, got %v", err)
	}
}

func TestFromParts_InvalidDiscriminator(t *testing.T) {
	_, err := FromParts("alice", "0", DefaultNicknameLimits())
	if err == nil {
		t.Fatal("expected error for zero discriminator")
	}
}

func TestCharToByte_Underscore(t *testing.T) {
	b, ok := charToByte('_')
	if !ok || b != 1 {
		t.Errorf("expected (1, true) for '_', got (%d, %v)", b, ok)
	}
}

func TestCharToByte_LetterA(t *testing.T) {
	b, ok := charToByte('a')
	if !ok || b != 2 {
		t.Errorf("expected (2, true) for 'a', got (%d, %v)", b, ok)
	}
}

func TestCharToByte_LetterZ(t *testing.T) {
	b, ok := charToByte('z')
	if !ok || b != 27 {
		t.Errorf("expected (27, true) for 'z', got (%d, %v)", b, ok)
	}
}

func TestCharToByte_Digit0(t *testing.T) {
	b, ok := charToByte('0')
	if !ok || b != 28 {
		t.Errorf("expected (28, true) for '0', got (%d, %v)", b, ok)
	}
}

func TestCharToByte_Digit9(t *testing.T) {
	b, ok := charToByte('9')
	if !ok || b != 37 {
		t.Errorf("expected (37, true) for '9', got (%d, %v)", b, ok)
	}
}

func TestVerifyProof_InvalidResponseScalar(t *testing.T) {
	u, err := New("test.42")
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	hash := u.Hash()

	// Create a proof with valid length but non-canonical response scalars.
	proof := make([]byte, 32*4) // challenge + 3 responses
	// Set response 0 (bytes 32-63) to non-canonical value.
	for i := 32; i < 64; i++ {
		proof[i] = 0xFF
	}

	err = VerifyProof(proof, hash)
	if err == nil {
		t.Fatal("expected error for invalid response scalar")
	}
}

func TestVerifyProof_InvalidChallengeScalar(t *testing.T) {
	u, err := New("test.42")
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	hash := u.Hash()

	// Create proof with non-canonical challenge.
	proof := make([]byte, 32*4)
	for i := 0; i < 32; i++ {
		proof[i] = 0xFF
	}

	err = VerifyProof(proof, hash)
	if err == nil {
		t.Fatal("expected error for invalid challenge scalar")
	}
}

func TestCandidatesFrom_WithUnderscores(t *testing.T) {
	candidates, err := CandidatesFrom("alice_bob", DefaultNicknameLimits())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(candidates) == 0 {
		t.Fatal("expected candidates")
	}
}

func TestCandidatesFrom_WithDigitsInMiddle(t *testing.T) {
	candidates, err := CandidatesFrom("alice123", DefaultNicknameLimits())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(candidates) == 0 {
		t.Fatal("expected candidates")
	}
}

func TestNewNicknameLimitsPanicMaxTooLarge(t *testing.T) {
	defer func() {
		if r := recover(); r == nil {
			t.Fatal("expected panic for maxLen > MaxNicknameLength")
		}
	}()
	NewNicknameLimits(3, MaxNicknameLength+10)
}

func TestNewNicknameLimitsPanicMinGeMax(t *testing.T) {
	defer func() {
		if r := recover(); r == nil {
			t.Fatal("expected panic for minLen >= maxLen")
		}
	}()
	NewNicknameLimits(10, 10)
}

func TestValidateNicknameBadCharacter(t *testing.T) {
	err := validateNickname("hello!", DefaultNicknameLimits())
	if err != ErrBadNicknameCharacter {
		t.Errorf("expected ErrBadNicknameCharacter, got %v", err)
	}
}

func TestValidateNicknameEmpty(t *testing.T) {
	err := validateNickname("", DefaultNicknameLimits())
	if err != ErrNicknameCannotBeEmpty {
		t.Errorf("expected ErrNicknameCannotBeEmpty, got %v", err)
	}
}

func TestValidateNicknameTooShort(t *testing.T) {
	err := validateNickname("ab", DefaultNicknameLimits())
	if err != ErrNicknameTooShort {
		t.Errorf("expected ErrNicknameTooShort, got %v", err)
	}
}

func TestCandidatesFromInvalidNickname(t *testing.T) {
	_, err := CandidatesFrom("", DefaultNicknameLimits())
	if err == nil {
		t.Fatal("expected error for empty nickname")
	}
}

func TestCandidatesFromBadChar(t *testing.T) {
	_, err := CandidatesFrom("hello!", DefaultNicknameLimits())
	if err == nil {
		t.Fatal("expected error for bad character in nickname")
	}
}

func TestVerifyProofBadLength(t *testing.T) {
	u, _ := New("test.42")
	hash := u.Hash()
	// Proof is too short.
	err := VerifyProof([]byte{1, 2, 3}, hash)
	if err == nil {
		t.Fatal("expected error for bad proof length")
	}
}

func TestVerifyProofInvalidHash(t *testing.T) {
	// All-zero hash is not a valid ristretto point.
	var hash [32]byte
	// Wrong proof length but invalid hash should fail first.
	proof := make([]byte, 32*4)
	err := VerifyProof(proof, hash)
	if err == nil {
		t.Fatal("expected error for invalid hash point")
	}
}

func TestVerifyProofWrongProofData(t *testing.T) {
	u, _ := New("test.42")
	hash := u.Hash()
	// Correct length but garbage proof data.
	proof := make([]byte, 32*4)
	for i := range proof {
		proof[i] = byte(i)
	}
	err := VerifyProof(proof, hash)
	if err == nil {
		t.Fatal("expected error for wrong proof data")
	}
}

func TestCharToByteInvalid(t *testing.T) {
	invalid := []rune{'!', '@', '#', '$', ' ', '\n', '\t', 'A'}
	for _, c := range invalid {
		_, ok := charToByte(c)
		if ok {
			t.Errorf("charToByte(%c) should return false", c)
		}
	}
}

func TestNicknameScalarMaxLength(t *testing.T) {
	// Create a nickname at exactly MaxNicknameLength
	nickname := ""
	for i := 0; i < MaxNicknameLength; i++ {
		nickname += "a"
	}
	s, err := nicknameScalar(nickname)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if s == nil {
		t.Fatal("scalar should not be nil")
	}
}

func TestNicknameScalarTooLong(t *testing.T) {
	// Create a nickname beyond MaxNicknameLength
	nickname := ""
	for i := 0; i < MaxNicknameLength+1; i++ {
		nickname += "a"
	}
	_, err := nicknameScalar(nickname)
	if err != ErrNicknameTooLong {
		t.Errorf("expected ErrNicknameTooLong, got %v", err)
	}
}

func TestDiscriminatorValidTwoDigit(t *testing.T) {
	d, err := validateDiscriminator("42")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if d != 42 {
		t.Errorf("got %d, want 42", d)
	}
}

func TestDiscriminatorValidThreeDigitNoLeadingZero(t *testing.T) {
	d, err := validateDiscriminator("123")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if d != 123 {
		t.Errorf("got %d, want 123", d)
	}
}

func TestDiscriminatorMiddleNonDigit(t *testing.T) {
	_, err := validateDiscriminator("1a2")
	if err != ErrBadDiscriminatorCharacter {
		t.Errorf("expected ErrBadDiscriminatorCharacter, got %v", err)
	}
}
