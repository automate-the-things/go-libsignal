package secret

import (
	"bytes"
	"errors"
	"testing"

	"github.com/jeremyhahn/go-enclave"
)

// The tests in this file change package-level state and must not run in
// parallel.

// requireReadOnlyRefused builds a secret from the read-only view of a frozen
// one through construct and asserts the typed refusal, with the source intact.
func requireReadOnlyRefused(t *testing.T, construct func([]byte) error) {
	t.Helper()
	want := bytes.Repeat([]byte{0xA5}, secret32Size)
	src, err := New(bytes.Clone(want))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer src.Destroy()

	err = src.WithBytes(construct)
	if !errors.Is(err, enclave.ErrSourceReadOnly) {
		t.Errorf("error = %v, want it to wrap enclave.ErrSourceReadOnly", err)
	}
	if !errors.Is(err, &Error{kind: errSecretAlloc}) {
		t.Errorf("error = %v, want an allocation error", err)
	}
	if !src.EqualTo(want) {
		t.Error("the refused construction changed the source secret")
	}
}

func readOnlySourceConstructors() map[string]func([]byte) error {
	return map[string]func([]byte) error{
		"New": func(b []byte) error {
			s, err := New(b)
			if s != nil {
				s.Destroy()
				return errors.New("New returned a secret for a read-only source")
			}
			return err
		},
		"NewSecret32FromSlice": func(b []byte) error {
			s, err := NewSecret32FromSlice(b)
			if s != nil {
				s.Destroy()
				return errors.New("NewSecret32FromSlice returned a secret for a read-only source")
			}
			return err
		},
	}
}

func TestReadOnlySource_WithoutBudget(t *testing.T) {
	resetAllocator()
	t.Cleanup(resetAllocator)

	for name, construct := range readOnlySourceConstructors() {
		t.Run(name, func(t *testing.T) {
			requireReadOnlyRefused(t, construct)
		})
	}
}

func TestReadOnlySource_WithBudget(t *testing.T) {
	for name, construct := range readOnlySourceConstructors() {
		t.Run(name, func(t *testing.T) {
			a := installBudget(t, 4*page)
			requireReadOnlyRefused(t, construct)
			// Neither the source nor the refused allocation keeps a reservation.
			requireInUse(t, a, 0)
		})
	}
}
