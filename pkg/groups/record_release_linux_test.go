//go:build linux && !fips140only

package groups

import (
	"os"
	"strconv"
	"strings"
	"testing"

	groupRecord "github.com/jeremyhahn/go-libsignal/pkg/groups/state/record"
	"github.com/jeremyhahn/go-libsignal/pkg/protocol"
	"github.com/jeremyhahn/go-libsignal/pkg/serialize"
)

// These tests create many groups and send many group messages through a store
// that keeps serialized records and decodes a new record for every load, and
// check that the process does not hold more locked memory afterwards. They
// read VmLck from /proc/self/status, as the record packages do.

const groupReleaseAttempts = 32

const groupReleaseToleranceKB = 128

func groupLockedKB(t *testing.T) int {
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

// decodingSenderKeyStore keeps serialized records. Each load decodes a new
// record that the store does not keep. The store releases that record, and a
// record StoreSenderKey received that it did not hand out (the first record
// GroupSessionBuilder makes for a name), at the next load for the same name,
// once the call that loaded or stored it has returned, or in close.
type decodingSenderKeyStore struct {
	serializer *serialize.Serializer
	records    map[string][]byte
	lent       map[string]*groupRecord.SenderKey
	received   map[string]map[*groupRecord.SenderKey]bool
	handedOut  []*groupRecord.SenderKey
	stored     []*groupRecord.SenderKey
}

func newDecodingSenderKeyStore(serializer *serialize.Serializer) *decodingSenderKeyStore {
	return &decodingSenderKeyStore{
		serializer: serializer,
		records:    make(map[string][]byte),
		lent:       make(map[string]*groupRecord.SenderKey),
		received:   make(map[string]map[*groupRecord.SenderKey]bool),
	}
}

func (s *decodingSenderKeyStore) StoreSenderKey(name *protocol.SenderKeyName, keyRecord *groupRecord.SenderKey) error {
	serialized, err := keyRecord.Serialize()
	if err != nil {
		return err
	}
	key := name.GroupID() + name.Sender().String()
	s.records[key] = serialized
	s.stored = append(s.stored, keyRecord)
	if keyRecord != s.lent[key] {
		if s.received[key] == nil {
			s.received[key] = make(map[*groupRecord.SenderKey]bool)
		}
		s.received[key][keyRecord] = true
	}
	return nil
}

func (s *decodingSenderKeyStore) LoadSenderKey(name *protocol.SenderKeyName) (*groupRecord.SenderKey, error) {
	key := name.GroupID() + name.Sender().String()
	s.releaseFor(key)
	serialized, ok := s.records[key]
	if !ok {
		return nil, nil
	}
	loaded, err := groupRecord.NewSenderKeyFromBytes(serialized, s.serializer.SenderKeyRecord, s.serializer.SenderKeyState)
	if err != nil {
		return nil, err
	}
	s.lent[key] = loaded
	s.handedOut = append(s.handedOut, loaded)
	return loaded, nil
}

func (s *decodingSenderKeyStore) releaseFor(key string) {
	s.lent[key].Destroy()
	delete(s.lent, key)
	for received := range s.received[key] {
		received.Destroy()
	}
	delete(s.received, key)
}

func (s *decodingSenderKeyStore) close() {
	for key := range s.lent {
		s.releaseFor(key)
	}
	for key := range s.received {
		s.releaseFor(key)
	}
}

// assertStoreReleasedAll checks, after close, that every record the store
// handed out or received has been released.
func assertStoreReleasedAll(t *testing.T, s *decodingSenderKeyStore) {
	t.Helper()
	for i, handedOut := range s.handedOut {
		if !handedOut.IsEmpty() {
			t.Errorf("record %d handed out by the store was not released", i)
		}
	}
	for i, stored := range s.stored {
		if !stored.IsEmpty() {
			t.Errorf("record %d passed to StoreSenderKey was not released", i)
		}
	}
}

func TestGroupSessionBuilderRepeatedCreationKeepsLockedMemoryFlat(t *testing.T) {
	serializer := newTestSerializer()

	// The baseline comes before the first creation: a record that nobody
	// releases is a cost of creation itself.
	before := groupLockedKB(t)
	for i := 0; i < groupReleaseAttempts; i++ {
		name := protocol.NewSenderKeyName("creation-group-"+strconv.Itoa(i), protocol.NewSignalAddress("alice", 1))
		aliceStore := newDecodingSenderKeyStore(serializer)
		skdm, err := NewGroupSessionBuilder(aliceStore, serializer).Create(testDistributionID, name)
		if err != nil {
			t.Fatalf("Create: %v", err)
		}
		bobStore := newDecodingSenderKeyStore(serializer)
		if err := NewGroupSessionBuilder(bobStore, serializer).Process(name, skdm); err != nil {
			t.Fatalf("Process: %v", err)
		}
		skdm.Release()
		for _, s := range []*decodingSenderKeyStore{aliceStore, bobStore} {
			s.close()
			assertStoreReleasedAll(t, s)
		}
	}
	if growth := groupLockedKB(t) - before; growth > groupReleaseToleranceKB {
		t.Errorf("locked memory grew by %d kB over %d group creations (tolerance %d kB)",
			growth, groupReleaseAttempts, groupReleaseToleranceKB)
	}
}

func TestGroupCipherRepeatedMessagesKeepLockedMemoryFlat(t *testing.T) {
	serializer := newTestSerializer()
	name := protocol.NewSenderKeyName(DistributionIDToGroupID(testDistributionID), protocol.NewSignalAddress("alice", 1))

	aliceStore := newDecodingSenderKeyStore(serializer)
	defer aliceStore.close()
	aliceBuilder := NewGroupSessionBuilder(aliceStore, serializer)
	skdm, err := aliceBuilder.Create(testDistributionID, name)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	defer skdm.Release()

	bobStore := newDecodingSenderKeyStore(serializer)
	defer bobStore.close()
	bobBuilder := NewGroupSessionBuilder(bobStore, serializer)
	if err := bobBuilder.Process(name, skdm); err != nil {
		t.Fatalf("Process: %v", err)
	}

	aliceCipher := NewGroupCipher(aliceBuilder, name, aliceStore)
	bobCipher := NewGroupCipher(bobBuilder, name, bobStore)
	send := func() {
		encrypted, err := aliceCipher.Encrypt(testDistributionID, []byte("group message"))
		if err != nil {
			t.Fatalf("Encrypt: %v", err)
		}
		plaintext, err := bobCipher.Decrypt(encrypted.(*protocol.SenderKeyMessage))
		if err != nil {
			t.Fatalf("Decrypt: %v", err)
		}
		if string(plaintext) != "group message" {
			t.Fatalf("Decrypt = %q", plaintext)
		}
	}

	send()
	before := groupLockedKB(t)
	for i := 0; i < groupReleaseAttempts; i++ {
		send()
	}
	growth := groupLockedKB(t) - before

	for _, s := range []*decodingSenderKeyStore{aliceStore, bobStore} {
		for i, handedOut := range s.handedOut {
			if handedOut != s.lent[name.GroupID()+name.Sender().String()] && !handedOut.IsEmpty() {
				t.Errorf("record %d handed out by the store was not released", i)
			}
		}
	}

	// Encrypt and Decrypt release every guarded object they make themselves.
	if growth > groupReleaseToleranceKB {
		t.Errorf("locked memory grew by %d kB over %d group messages (tolerance %d kB)",
			growth, groupReleaseAttempts, groupReleaseToleranceKB)
	}
}

// TestSenderKeyDestroyIsIdempotentAndNilSafe checks the public cleanup
// method: it empties the record, and can be called twice and on nil.
func TestSenderKeyDestroyIsIdempotentAndNilSafe(t *testing.T) {
	serializer := newTestSerializer()
	keyStore := newDecodingSenderKeyStore(serializer)
	name := protocol.NewSenderKeyName("destroy-group", protocol.NewSignalAddress("alice", 1))
	skdm, err := NewGroupSessionBuilder(keyStore, serializer).Create(testDistributionID, name)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	skdm.Release()
	defer keyStore.close()

	loaded, err := keyStore.LoadSenderKey(name)
	if err != nil || loaded == nil {
		t.Fatalf("LoadSenderKey: %v", err)
	}
	delete(keyStore.lent, name.GroupID()+name.Sender().String())
	loaded.Destroy()
	if !loaded.IsEmpty() {
		t.Error("a destroyed record still holds states")
	}
	loaded.Destroy()

	var nilRecord *groupRecord.SenderKey
	nilRecord.Destroy()
}
