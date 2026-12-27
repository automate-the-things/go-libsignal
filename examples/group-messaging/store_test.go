//go:build !fips140only

package main

import (
	"testing"

	"github.com/jeremyhahn/go-libsignal/pkg/groups"
	groupRecord "github.com/jeremyhahn/go-libsignal/pkg/groups/state/record"
	"github.com/jeremyhahn/go-libsignal/pkg/protocol"
	"github.com/jeremyhahn/go-libsignal/pkg/serialize"
)

// TestMemSenderKeyStoreReleasesItsDecodedRecord checks that the store
// releases the record it decoded at the next load for the same name, and
// not before: the record stays usable until then.
func TestMemSenderKeyStoreReleasesItsDecodedRecord(t *testing.T) {
	ser := serialize.NewJSONSerializer()
	st := newMemSenderKeyStore(ser)
	var distributionID [16]byte
	distributionID[0] = 1
	name := protocol.NewSenderKeyName(groups.DistributionIDToGroupID(distributionID),
		protocol.NewSignalAddress("alice", 1))

	if _, err := groups.NewGroupSessionBuilder(st, ser).Create(distributionID, name); err != nil {
		t.Fatalf("Create: %v", err)
	}

	first, err := st.LoadSenderKey(name)
	if err != nil || first == nil {
		t.Fatalf("LoadSenderKey: %v, %v", first, err)
	}
	if first.IsEmpty() {
		t.Fatal("the decoded record has no state")
	}
	if err := st.StoreSenderKey(name, first); err != nil {
		t.Fatalf("StoreSenderKey: %v", err)
	}
	if first.IsEmpty() {
		t.Fatal("StoreSenderKey released the record the caller passed in")
	}

	second, err := st.LoadSenderKey(name)
	if err != nil || second == nil {
		t.Fatalf("LoadSenderKey: %v, %v", second, err)
	}
	if !first.IsEmpty() {
		t.Fatal("the next LoadSenderKey did not release the record handed out before")
	}
	if second.IsEmpty() {
		t.Fatal("LoadSenderKey did not hand out a live record")
	}

	// The cipher still works with the record the store kept.
	cipher := groups.NewGroupCipher(groups.NewGroupSessionBuilder(st, ser), name, st)
	if _, err := cipher.Encrypt(distributionID, []byte("hello")); err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
}

// TestMemSenderKeyStoreReleasesTheRecordItReceives checks that the store
// releases, exactly once, the first record the builder makes for a name and
// passes to StoreSenderKey, at the next load for that name or in close, and
// that the stored entry still works afterwards.
func TestMemSenderKeyStoreReleasesTheRecordItReceives(t *testing.T) {
	ser := serialize.NewJSONSerializer()
	released := make(map[*groupRecord.SenderKey]int)
	newStore := func() *memSenderKeyStore {
		st := newMemSenderKeyStore(ser)
		st.released = func(r *groupRecord.SenderKey) { released[r]++ }
		return st
	}
	var distributionID [16]byte
	distributionID[0] = 2
	name := protocol.NewSenderKeyName(groups.DistributionIDToGroupID(distributionID),
		protocol.NewSignalAddress("alice", 1))

	// Create makes the first record and passes it to StoreSenderKey.
	alice := newStore()
	var created *groupRecord.SenderKey
	recording := &recordingSenderKeyStore{memSenderKeyStore: alice, stored: &created}
	skdm, err := groups.NewGroupSessionBuilder(recording, ser).Create(distributionID, name)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	defer skdm.Release()
	if created == nil || created.IsEmpty() {
		t.Fatal("Create did not pass a live record to StoreSenderKey")
	}
	// The same record received a second time is still released once.
	if err := alice.StoreSenderKey(name, created); err != nil {
		t.Fatalf("StoreSenderKey: %v", err)
	}
	if _, err := alice.LoadSenderKey(name); err != nil {
		t.Fatalf("LoadSenderKey: %v", err)
	}
	if !created.IsEmpty() || released[created] != 1 {
		t.Fatalf("the record Create made was released %d times by the next load, want 1", released[created])
	}

	// Process makes the first record for Bob; close releases it.
	bob := newStore()
	var processed *groupRecord.SenderKey
	bobRecording := &recordingSenderKeyStore{memSenderKeyStore: bob, stored: &processed}
	if err := groups.NewGroupSessionBuilder(bobRecording, ser).Process(name, skdm); err != nil {
		t.Fatalf("Process: %v", err)
	}

	// The stored entries still work.
	aliceCipher := groups.NewGroupCipher(groups.NewGroupSessionBuilder(alice, ser), name, alice)
	message, err := aliceCipher.Encrypt(distributionID, []byte("hello"))
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	signed, err := message.(*protocol.SenderKeyMessage).SignedSerialize()
	if err != nil {
		t.Fatalf("SignedSerialize: %v", err)
	}
	received, err := protocol.NewSenderKeyMessageFromBytes(signed, ser.SenderKeyMessage)
	if err != nil {
		t.Fatalf("NewSenderKeyMessageFromBytes: %v", err)
	}
	bobCipher := groups.NewGroupCipher(groups.NewGroupSessionBuilder(bob, ser), name, bob)
	if plaintext, err := bobCipher.Decrypt(received); err != nil || string(plaintext) != "hello" {
		t.Fatalf("Decrypt = %q, %v", plaintext, err)
	}

	alice.close()
	bob.close()
	if processed == nil || !processed.IsEmpty() {
		t.Fatal("close did not release the record Process made")
	}
	if len(released) == 0 {
		t.Fatal("the stores released nothing")
	}
	for _, n := range released {
		if n != 1 {
			t.Errorf("a record was released %d times, want 1", n)
		}
	}
}

// recordingSenderKeyStore passes every call to a memSenderKeyStore and notes
// the first record StoreSenderKey receives.
type recordingSenderKeyStore struct {
	*memSenderKeyStore
	stored **groupRecord.SenderKey
}

func (s *recordingSenderKeyStore) StoreSenderKey(name *protocol.SenderKeyName, r *groupRecord.SenderKey) error {
	if *s.stored == nil {
		*s.stored = r
	}
	return s.memSenderKeyStore.StoreSenderKey(name, r)
}
