//go:build !fips140only

package groups

import (
	"errors"
	"testing"

	"github.com/jeremyhahn/go-libsignal/pkg/ecc"
	"github.com/jeremyhahn/go-libsignal/pkg/protocol"
)

var errSenderKeyGeneration = errors.New("sender key generation failed")

// keepSigningKey makes generateSenderSigningKey hand its key pair to *kp as
// well as to Create, until the test ends.
func keepSigningKey(t *testing.T, kp **ecc.ECKeyPair) {
	t.Helper()
	orig := generateSenderSigningKey
	generateSenderSigningKey = func() (*ecc.ECKeyPair, error) {
		k, err := orig()
		*kp = k
		return k, err
	}
	t.Cleanup(func() { generateSenderSigningKey = orig })
}

func signingKeyReleased(t *testing.T, kp *ecc.ECKeyPair) bool {
	t.Helper()
	if kp == nil {
		t.Fatal("Create did not generate a signing key")
	}
	priv, ok := kp.PrivateKey().(*ecc.GuardedECPrivateKey)
	if !ok {
		t.Fatalf("signing private key is %T, want *ecc.GuardedECPrivateKey", kp.PrivateKey())
	}
	return priv.IsDestroyed()
}

// TestSessionBuilderCreateReleasesSigningKeyWhenSenderKeyFails checks that
// Create releases the signing key it generated when generating the sender
// key then fails, and stores nothing.
func TestSessionBuilderCreateReleasesSigningKeyWhenSenderKeyFails(t *testing.T) {
	var kp *ecc.ECKeyPair
	keepSigningKey(t, &kp)
	origKey := generateSenderKey
	generateSenderKey = func() ([]byte, error) { return nil, errSenderKeyGeneration }
	defer func() { generateSenderKey = origKey }()

	st := &refusingSenderKeyStore{}
	name := protocol.NewSenderKeyName("keygen-group", protocol.NewSignalAddress("alice", 1))
	skdm, err := NewGroupSessionBuilder(st, newTestSerializer()).Create([16]byte{}, name)
	if skdm != nil {
		skdm.Release()
		t.Fatal("Create returned a message after the sender key failed")
	}
	if !errors.Is(err, errSenderKeyGeneration) {
		t.Fatalf("error = %v, want the generation error", err)
	}
	if len(st.received) != 0 {
		t.Fatalf("StoreSenderKey received %d records, want 0", len(st.received))
	}
	if !signingKeyReleased(t, kp) {
		t.Fatal("Create did not release the signing key it generated")
	}
}

// TestSessionBuilderCreateWipesSenderKeyCopy checks that Create wipes the
// heap copy of the generated sender key once the record holds it, and that
// the record it stored keeps its signing key.
func TestSessionBuilderCreateWipesSenderKeyCopy(t *testing.T) {
	var kp *ecc.ECKeyPair
	keepSigningKey(t, &kp)
	var handed []byte
	origKey := generateSenderKey
	generateSenderKey = func() ([]byte, error) {
		k, err := origKey()
		handed = k
		return k, err
	}
	defer func() { generateSenderKey = origKey }()

	st := newInMemorySenderKeyStore()
	name := protocol.NewSenderKeyName("keygen-group", protocol.NewSignalAddress("alice", 1))
	skdm, err := NewGroupSessionBuilder(st, newTestSerializer()).Create([16]byte{}, name)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	defer skdm.Release()

	if len(handed) != 32 {
		t.Fatalf("Create took a %d-byte sender key, want 32", len(handed))
	}
	for i, v := range handed {
		if v != 0 {
			t.Fatalf("Create left the sender key copy unwiped at byte %d", i)
		}
	}
	if signingKeyReleased(t, kp) {
		t.Fatal("Create released the signing key of the record it stored")
	}
	if storedSeedDigest(t, st, name) == ([32]byte{}) {
		t.Fatal("the stored record lost its sender chain seed")
	}
}
