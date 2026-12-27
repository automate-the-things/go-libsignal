//go:build !fips140only

package session_test

import (
	"errors"
	"testing"

	"github.com/jeremyhahn/go-libsignal/pkg/ecc"
	"github.com/jeremyhahn/go-libsignal/pkg/keys/identity"
	"github.com/jeremyhahn/go-libsignal/pkg/protocol"
	"github.com/jeremyhahn/go-libsignal/pkg/serialize"
	"github.com/jeremyhahn/go-libsignal/pkg/session"
	"github.com/jeremyhahn/go-libsignal/pkg/state/record"
	"github.com/jeremyhahn/go-libsignal/pkg/state/store"
)

// These tests make one step after StoreSession fail in DecryptPreKeyMessage,
// with a store that keeps the record it receives and with one that keeps its
// own copy. Every session record must be released exactly once, and the
// stored entry must still work.

var errLateStep = errors.New("late step failed")

// releaseCounter counts every Destroy that a store or a caller does.
type releaseCounter map[*record.Session]int

func (c releaseCounter) release(r *record.Session) {
	if r != nil {
		c[r]++
		r.Destroy()
	}
}

// countingSessionStore hands out copies from LoadSession and releases each
// one at the next LoadSession for that address. With keepsReceived it keeps
// the record StoreSession receives as its entry; otherwise it keeps its own
// copy. It releases the entry it replaces, and everything it holds in close.
type countingSessionStore struct {
	serializer    *serialize.Serializer
	keepsReceived bool
	released      releaseCounter
	entries       map[string]*record.Session
	lent          map[string]*record.Session
	seen          map[*record.Session]bool
	received      []*record.Session
}

var _ store.Session = (*countingSessionStore)(nil)

func newCountingSessionStore(serializer *serialize.Serializer, keepsReceived bool, released releaseCounter) *countingSessionStore {
	return &countingSessionStore{
		serializer:    serializer,
		keepsReceived: keepsReceived,
		released:      released,
		entries:       make(map[string]*record.Session),
		lent:          make(map[string]*record.Session),
		seen:          make(map[*record.Session]bool),
	}
}

func (s *countingSessionStore) LoadSession(address *protocol.SignalAddress) (*record.Session, error) {
	key := address.String()
	s.released.release(s.lent[key])
	delete(s.lent, key)

	loaded := record.NewSession(s.serializer.Session, s.serializer.State)
	if kept, ok := s.entries[key]; ok {
		copied, err := kept.Copy()
		if err != nil {
			return nil, err
		}
		loaded = copied
	}
	s.lent[key] = loaded
	s.seen[loaded] = true
	return loaded, nil
}

func (s *countingSessionStore) StoreSession(address *protocol.SignalAddress, r *record.Session) error {
	key := address.String()
	s.seen[r] = true
	s.received = append(s.received, r)
	entry := r
	if s.keepsReceived {
		if s.lent[key] == r {
			delete(s.lent, key)
		}
	} else {
		copied, err := r.Copy()
		if err != nil {
			return err
		}
		s.seen[copied] = true
		entry = copied
	}
	if old := s.entries[key]; old != entry {
		s.released.release(old)
	}
	s.entries[key] = entry
	return nil
}

func (s *countingSessionStore) GetSubDeviceSessions(string) ([]uint32, error) { return nil, nil }

func (s *countingSessionStore) ContainsSession(address *protocol.SignalAddress) (bool, error) {
	_, ok := s.entries[address.String()]
	return ok, nil
}

func (s *countingSessionStore) DeleteSession(address *protocol.SignalAddress) error {
	key := address.String()
	s.released.release(s.entries[key])
	delete(s.entries, key)
	return nil
}

func (s *countingSessionStore) DeleteAllSessions() error {
	for key := range s.entries {
		s.released.release(s.entries[key])
		delete(s.entries, key)
	}
	return nil
}

func (s *countingSessionStore) close() {
	_ = s.DeleteAllSessions()
	for key, lent := range s.lent {
		s.released.release(lent)
		delete(s.lent, key)
	}
}

// failOnce reports whether the step fails now, and fails it only once.
type failOnce struct{ armed bool }

func (f *failOnce) fail() bool {
	if f.armed {
		f.armed = false
		return true
	}
	return false
}

type failingSaveIdentity struct {
	*inMemoryIdentityKey
	step *failOnce
}

func (s failingSaveIdentity) SaveIdentity(address *protocol.SignalAddress, key *identity.Key) (store.IdentityChange, error) {
	if s.step.fail() {
		return store.IdentityChangeNewOrUnchanged, errLateStep
	}
	return s.inMemoryIdentityKey.SaveIdentity(address, key)
}

type failingMarkKyberPreKeyUsed struct {
	*inMemoryKyberPreKey
	step *failOnce
}

func (s failingMarkKyberPreKeyUsed) MarkKyberPreKeyUsed(id, signedID uint32, baseKey ecc.ECPublicKeyable) error {
	if s.step.fail() {
		return errLateStep
	}
	return s.inMemoryKyberPreKey.MarkKyberPreKeyUsed(id, signedID, baseKey)
}

type failingRemovePreKey struct {
	*inMemoryPreKey
	step *failOnce
}

func (s failingRemovePreKey) RemovePreKey(id uint32) error {
	if s.step.fail() {
		return errLateStep
	}
	return s.inMemoryPreKey.RemovePreKey(id)
}

func lateSignal(t *testing.T, from, to *session.Cipher, serializer *serialize.Serializer, plaintext string) {
	t.Helper()
	message, err := from.Encrypt([]byte(plaintext))
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	serialized, err := message.Serialize()
	if err != nil {
		t.Fatalf("Serialize: %v", err)
	}
	signalMessage, err := protocol.NewSignalMessageFromBytes(serialized, serializer.SignalMessage)
	if err != nil {
		t.Fatalf("NewSignalMessageFromBytes: %v", err)
	}
	got, err := to.Decrypt(signalMessage)
	if err != nil {
		t.Fatalf("Decrypt: %v", err)
	}
	if string(got) != plaintext {
		t.Fatalf("Decrypt = %q, want %q", got, plaintext)
	}
}

func TestDecryptPreKeyMessageLateFailureReleasesEachRecordOnce(t *testing.T) {
	stores := []struct {
		name          string
		keepsReceived bool
	}{
		{"store keeps the received record", true},
		{"store keeps its own copy", false},
	}
	steps := []string{"SaveIdentity", "MarkKyberPreKeyUsed", "RemovePreKey"}

	for _, kind := range stores {
		for _, step := range steps {
			t.Run(kind.name+"/"+step, func(t *testing.T) {
				testLateFailure(t, kind.keepsReceived, step)
			})
		}
	}
}

func testLateFailure(t *testing.T, keepsReceived bool, step string) {
	serializer := serialize.NewJSONSerializer()
	released := make(releaseCounter)
	aliceUser := newTestUser(t, "Alice", 1, serializer)
	bobUser := newTestUser(t, "Bob", 2, serializer)

	aliceSessions := newCountingSessionStore(serializer, false, released)
	aliceBuilder := session.NewBuilderWithKyber(aliceSessions, aliceUser.preKeyStore, aliceUser.signedPreKeyStore,
		aliceUser.identityStore, aliceUser.kyberPreKeyStore, bobUser.address, serializer)
	aliceCipher := session.NewCipher(aliceBuilder, bobUser.address)

	failing := &failOnce{armed: true}
	var (
		identityStore store.IdentityKey = bobUser.identityStore
		kyberStore    store.KyberPreKey = bobUser.kyberPreKeyStore
		preKeyStore   store.PreKey      = bobUser.preKeyStore
	)
	switch step {
	case "SaveIdentity":
		identityStore = failingSaveIdentity{bobUser.identityStore, failing}
	case "MarkKyberPreKeyUsed":
		kyberStore = failingMarkKyberPreKeyUsed{bobUser.kyberPreKeyStore, failing}
	case "RemovePreKey":
		preKeyStore = failingRemovePreKey{bobUser.preKeyStore, failing}
	}
	bobSessions := newCountingSessionStore(serializer, keepsReceived, released)
	bobBuilder := session.NewBuilderWithKyber(bobSessions, preKeyStore, bobUser.signedPreKeyStore,
		identityStore, kyberStore, aliceUser.address, serializer)
	bobCipher := session.NewCipher(bobBuilder, aliceUser.address)

	if err := aliceBuilder.ProcessBundle(bobUser.kyberBundle()); err != nil {
		t.Fatalf("ProcessBundle: %v", err)
	}
	message, err := aliceCipher.Encrypt([]byte("hello"))
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	serialized, err := message.Serialize()
	if err != nil {
		t.Fatalf("Serialize: %v", err)
	}
	preKeyMessage, err := protocol.NewPreKeySignalMessageFromBytes(serialized, serializer.PreKeySignalMessage, serializer.SignalMessage)
	if err != nil {
		t.Fatalf("NewPreKeySignalMessageFromBytes: %v", err)
	}

	plaintext, deferred, err := bobCipher.DecryptPreKeyMessage(bobBuilder, preKeyMessage)
	// The caller's part: with a store that keeps its own copy it releases
	// the record of the actions; with the other kind that record is the
	// store's.
	if deferred != nil && !keepsReceived {
		released.release(deferred.SessionRecord)
	}
	if !errors.Is(err, errLateStep) {
		t.Fatalf("DecryptPreKeyMessage error = %v, want the %s error", err, step)
	}
	if plaintext != nil {
		t.Errorf("DecryptPreKeyMessage returned plaintext %q with the error", plaintext)
	}
	if len(bobSessions.received) != 1 {
		t.Fatalf("StoreSession received %d records, want 1", len(bobSessions.received))
	}
	stored := bobSessions.received[0]
	if deferred == nil {
		t.Fatal("DecryptPreKeyMessage returned no DeferredActions after StoreSession succeeded")
	}
	if deferred.SessionRecord != stored {
		t.Fatal("the DeferredActions do not hold the record passed to StoreSession")
	}
	if keepsReceived && stored.SessionState() == nil {
		t.Fatal("the record the store keeps was released")
	}

	// The stored entry still works, in both directions.
	lateSignal(t, bobCipher, aliceCipher, serializer, "reply")
	lateSignal(t, aliceCipher, bobCipher, serializer, "answer")

	for _, st := range []*countingSessionStore{aliceSessions, bobSessions} {
		st.close()
		for r := range st.seen {
			if released[r] != 1 {
				t.Errorf("a record was released %d times, want 1", released[r])
			}
		}
	}
	if released[stored] != 1 {
		t.Errorf("the record passed to StoreSession was released %d times, want 1", released[stored])
	}
	for _, n := range released {
		if n != 1 {
			t.Errorf("a record was released %d times, want 1", n)
		}
	}
}
