package kem

import (
	"errors"
	"testing"
)

// TestTypedErrorsMatchSentinels checks that the typed errors the package
// returns match the sentinels its documentation names.
func TestTypedErrorsMatchSentinels(t *testing.T) {
	_, _, err := NewGuardedKyber1024().Encapsulate(&PublicKey{keyType: KeyTypeMLKEM768})
	if !errors.Is(err, ErrKeyTypeMismatch) {
		t.Errorf("Encapsulate with the wrong key type: %v does not match ErrKeyTypeMismatch", err)
	}
	if !errors.Is(&GuardedKeyDestroyedError{}, ErrGuardedKeyDestroyed) {
		t.Error("GuardedKeyDestroyedError does not match ErrGuardedKeyDestroyed")
	}
}
