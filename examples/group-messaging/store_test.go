//go:build !fips140only

package main

import (
	"testing"

	"github.com/jeremyhahn/go-libsignal/pkg/groups"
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
