//go:build linux && !fips140only

package session_test

import (
	"errors"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/jeremyhahn/go-libsignal/pkg/keys/identity"
	"github.com/jeremyhahn/go-libsignal/pkg/protocol"
	"github.com/jeremyhahn/go-libsignal/pkg/serialize"
	"github.com/jeremyhahn/go-libsignal/pkg/session"
	"github.com/jeremyhahn/go-libsignal/pkg/state/record"
	"github.com/jeremyhahn/go-libsignal/pkg/state/store"
)

// These tests send many messages through a store that hands out detached
// copies and check that the process does not hold more locked memory
// afterwards. Nothing in go-enclave reports how many guarded buffers are live,
// so they read VmLck from /proc/self/status, as the record packages do.

const releaseAttempts = 32

// releaseToleranceKB absorbs page-granularity noise. One session record that
// is not released costs several pages, so 32 of them are far above it.
const releaseToleranceKB = 128

func lockedKB(t *testing.T) int {
	t.Helper()
	status, err := os.ReadFile("/proc/self/status")
	if err != nil {
		t.Fatalf("read /proc/self/status: %v", err)
	}
	for _, line := range strings.Split(string(status), "\n") {
		if fields := strings.Fields(line); len(fields) >= 2 && fields[0] == "VmLck:" {
			locked, err := strconv.Atoi(fields[1])
			if err != nil {
				t.Fatalf("parse VmLck from %q: %v", line, err)
			}
			return locked
		}
	}
	t.Fatal("/proc/self/status has no VmLck line")
	return 0
}

func assertLockedMemoryStaysFlat(t *testing.T, what string, attempt func()) {
	t.Helper()
	attempt()
	before := lockedKB(t)
	for i := 0; i < releaseAttempts; i++ {
		attempt()
	}
	if growth := lockedKB(t) - before; growth > releaseToleranceKB {
		t.Errorf("locked memory grew by %d kB over %d %s (tolerance %d kB)",
			growth, releaseAttempts, what, releaseToleranceKB)
	}
}

// detachingSessionStore keeps its own copy of each session and hands out
// copies. It releases the entry StoreSession replaces, and the copy it handed
// out for an address at the next LoadSession for that address.
type detachingSessionStore struct {
	serializer *serialize.Serializer
	sessions   map[string]*record.Session
	lent       map[string]*record.Session
	handedOut  []*record.Session
	storeErr   error
}

var _ store.Session = (*detachingSessionStore)(nil)

func newDetachingSessionStore(serializer *serialize.Serializer) *detachingSessionStore {
	return &detachingSessionStore{
		serializer: serializer,
		sessions:   make(map[string]*record.Session),
		lent:       make(map[string]*record.Session),
	}
}

func (s *detachingSessionStore) LoadSession(address *protocol.SignalAddress) (*record.Session, error) {
	key := address.String()
	s.lent[key].Destroy()
	delete(s.lent, key)

	loaded := record.NewSession(s.serializer.Session, s.serializer.State)
	if kept, ok := s.sessions[key]; ok {
		copied, err := kept.Copy()
		if err != nil {
			return nil, err
		}
		loaded = copied
	}
	s.lent[key] = loaded
	s.handedOut = append(s.handedOut, loaded)
	return loaded, nil
}

func (s *detachingSessionStore) StoreSession(address *protocol.SignalAddress, r *record.Session) error {
	if s.storeErr != nil {
		return s.storeErr
	}
	copied, err := r.Copy()
	if err != nil {
		return err
	}
	key := address.String()
	s.sessions[key].Destroy()
	s.sessions[key] = copied
	return nil
}

func (s *detachingSessionStore) GetSubDeviceSessions(string) ([]uint32, error) { return nil, nil }

func (s *detachingSessionStore) ContainsSession(address *protocol.SignalAddress) (bool, error) {
	_, ok := s.sessions[address.String()]
	return ok, nil
}

func (s *detachingSessionStore) DeleteSession(address *protocol.SignalAddress) error {
	key := address.String()
	s.sessions[key].Destroy()
	delete(s.sessions, key)
	return nil
}

func (s *detachingSessionStore) DeleteAllSessions() error {
	for key := range s.sessions {
		s.sessions[key].Destroy()
		delete(s.sessions, key)
	}
	return nil
}

func (s *detachingSessionStore) close() {
	_ = s.DeleteAllSessions()
	for key, lent := range s.lent {
		lent.Destroy()
		delete(s.lent, key)
	}
}

// refusingIdentityStore trusts no identity.
type refusingIdentityStore struct{ *inMemoryIdentityKey }

func (refusingIdentityStore) IsTrustedIdentity(*protocol.SignalAddress, *identity.Key, store.Direction) (bool, error) {
	return false, nil
}

type releaseParty struct {
	user    *testUser
	store   *detachingSessionStore
	builder *session.Builder
	cipher  *session.Cipher
}

func newReleaseParty(t *testing.T, user *testUser, remote *protocol.SignalAddress, identityStore store.IdentityKey, serializer *serialize.Serializer) *releaseParty {
	t.Helper()
	sessions := newDetachingSessionStore(serializer)
	t.Cleanup(sessions.close)
	builder := session.NewBuilderWithKyber(sessions, user.preKeyStore, user.signedPreKeyStore,
		identityStore, user.kyberPreKeyStore, remote, serializer)
	return &releaseParty{user: user, store: sessions, builder: builder, cipher: session.NewCipher(builder, remote)}
}

func encryptPreKey(t *testing.T, sender *releaseParty, serializer *serialize.Serializer, plaintext string) *protocol.PreKeySignalMessage {
	t.Helper()
	message, err := sender.cipher.Encrypt([]byte(plaintext))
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
	return preKeyMessage
}

func sendSignal(t *testing.T, sender, receiver *releaseParty, serializer *serialize.Serializer, plaintext string) {
	t.Helper()
	message, err := sender.cipher.Encrypt([]byte(plaintext))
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
	got, err := receiver.cipher.Decrypt(signalMessage)
	if err != nil {
		t.Fatalf("Decrypt: %v", err)
	}
	if string(got) != plaintext {
		t.Fatalf("Decrypt = %q, want %q", got, plaintext)
	}
}

// decryptPreKey decrypts a pre-key message and releases the session record the
// caller gets back, as a caller with a detaching store does.
func decryptPreKey(receiver *releaseParty, message *protocol.PreKeySignalMessage) ([]byte, error) {
	plaintext, deferred, err := receiver.cipher.DecryptPreKeyMessage(receiver.builder, message)
	if deferred != nil {
		deferred.SessionRecord.Destroy()
	}
	return plaintext, err
}

func newReleasePair(t *testing.T) (alice, bob *releaseParty, serializer *serialize.Serializer) {
	t.Helper()
	serializer = serialize.NewJSONSerializer()
	aliceUser := newTestUser(t, "Alice", 1, serializer)
	bobUser := newTestUser(t, "Bob", 2, serializer)
	alice = newReleaseParty(t, aliceUser, bobUser.address, aliceUser.identityStore, serializer)
	bob = newReleaseParty(t, bobUser, aliceUser.address, bobUser.identityStore, serializer)
	if err := alice.builder.ProcessBundle(bobUser.kyberBundle()); err != nil {
		t.Fatalf("ProcessBundle: %v", err)
	}
	return alice, bob, serializer
}

// assertHandedOutRecordsReleased checks that every copy the store handed out,
// except the one still lent for each address, has been released.
func assertHandedOutRecordsReleased(t *testing.T, s *detachingSessionStore) {
	t.Helper()
	stillLent := make(map[*record.Session]bool)
	for _, lent := range s.lent {
		stillLent[lent] = true
	}
	for i, handedOut := range s.handedOut {
		if !stillLent[handedOut] && handedOut.SessionState() != nil {
			t.Errorf("record %d handed out by the store was not released", i)
		}
	}
}

func TestSessionCipherRepeatedMessagesKeepLockedMemoryFlat(t *testing.T) {
	alice, bob, serializer := newReleasePair(t)

	if _, err := decryptPreKey(bob, encryptPreKey(t, alice, serializer, "hello")); err != nil {
		t.Fatalf("DecryptPreKeyMessage: %v", err)
	}
	sendSignal(t, bob, alice, serializer, "reply")

	assertLockedMemoryStaysFlat(t, "round trips", func() {
		sendSignal(t, alice, bob, serializer, "ping")
		sendSignal(t, bob, alice, serializer, "pong")
	})
	assertHandedOutRecordsReleased(t, alice.store)
	assertHandedOutRecordsReleased(t, bob.store)
}

func TestSessionBuilderRepeatedPreKeyMessagesKeepLockedMemoryFlat(t *testing.T) {
	alice, bob, serializer := newReleasePair(t)

	assertLockedMemoryStaysFlat(t, "pre-key messages", func() {
		if _, err := decryptPreKey(bob, encryptPreKey(t, alice, serializer, "unanswered")); err != nil {
			t.Fatalf("DecryptPreKeyMessage: %v", err)
		}
	})
	assertHandedOutRecordsReleased(t, bob.store)
}

func TestSessionBuilderRefusedIdentityReleasesItsCopy(t *testing.T) {
	alice, bob, serializer := newReleasePair(t)
	if _, err := decryptPreKey(bob, encryptPreKey(t, alice, serializer, "stored")); err != nil {
		t.Fatalf("DecryptPreKeyMessage: %v", err)
	}
	// The same store, so that Process copies an established session.
	refusingBuilder := session.NewBuilderWithKyber(bob.store, bob.user.preKeyStore, bob.user.signedPreKeyStore,
		refusingIdentityStore{bob.user.identityStore}, bob.user.kyberPreKeyStore, alice.user.address, serializer)
	refusing := &releaseParty{user: bob.user, store: bob.store, builder: refusingBuilder,
		cipher: session.NewCipher(refusingBuilder, alice.user.address)}
	message := encryptPreKey(t, alice, serializer, "refused")

	assertLockedMemoryStaysFlat(t, "refused identities", func() {
		if _, err := decryptPreKey(refusing, message); err == nil {
			t.Fatal("expected an untrusted identity error")
		}
	})
}

func TestSessionCipherFailedPreKeyDecryptReleasesItsCopy(t *testing.T) {
	alice, bob, serializer := newReleasePair(t)
	message := encryptPreKey(t, alice, serializer, "once")
	if _, err := decryptPreKey(bob, message); err != nil {
		t.Fatalf("DecryptPreKeyMessage: %v", err)
	}

	// The message key is used up, so each repeat fails after Process.
	assertLockedMemoryStaysFlat(t, "failed pre-key decryptions", func() {
		if _, err := decryptPreKey(bob, message); err == nil {
			t.Fatal("expected a duplicate message error")
		}
	})
}

func TestSessionCipherFailedStoreReleasesItsCopy(t *testing.T) {
	alice, bob, serializer := newReleasePair(t)
	if _, err := decryptPreKey(bob, encryptPreKey(t, alice, serializer, "stored")); err != nil {
		t.Fatalf("DecryptPreKeyMessage: %v", err)
	}
	bob.store.storeErr = errors.New("store failed")
	// One message for every attempt: the stored session does not change, so
	// each attempt decrypts it again and fails only at StoreSession.
	message := encryptPreKey(t, alice, serializer, "not stored")

	assertLockedMemoryStaysFlat(t, "failed stores", func() {
		if _, err := decryptPreKey(bob, message); err == nil {
			t.Fatal("expected the store error")
		}
	})
}
