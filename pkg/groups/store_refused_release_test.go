//go:build !fips140only

package groups

import (
	"errors"
	"testing"

	groupRecord "github.com/jeremyhahn/go-libsignal/pkg/groups/state/record"
	"github.com/jeremyhahn/go-libsignal/pkg/protocol"
)

var errStoreRefused = errors.New("store refused the record")

// refusingSenderKeyStore hands out the record it is given, or nil, and
// refuses every record StoreSenderKey receives. It keeps nothing.
type refusingSenderKeyStore struct {
	loaded   *groupRecord.SenderKey
	received []*groupRecord.SenderKey
}

func (s *refusingSenderKeyStore) StoreSenderKey(_ *protocol.SenderKeyName, r *groupRecord.SenderKey) error {
	s.received = append(s.received, r)
	return errStoreRefused
}

func (s *refusingSenderKeyStore) LoadSenderKey(*protocol.SenderKeyName) (*groupRecord.SenderKey, error) {
	return s.loaded, nil
}

func refusedRecord(t *testing.T, s *refusingSenderKeyStore, err error) *groupRecord.SenderKey {
	t.Helper()
	if !errors.Is(err, errStoreRefused) {
		t.Fatalf("error = %v, want the store's error", err)
	}
	if len(s.received) != 1 {
		t.Fatalf("StoreSenderKey received %d records, want 1", len(s.received))
	}
	return s.received[0]
}

// TestSessionBuilderCreateReleasesRefusedRecord checks that Create releases
// the record it made when StoreSenderKey refuses it.
func TestSessionBuilderCreateReleasesRefusedRecord(t *testing.T) {
	st := &refusingSenderKeyStore{}
	name := protocol.NewSenderKeyName("refused-group", protocol.NewSignalAddress("alice", 1))

	skdm, err := NewGroupSessionBuilder(st, newTestSerializer()).Create([16]byte{}, name)
	if skdm != nil {
		skdm.Release()
	}
	if r := refusedRecord(t, st, err); !r.IsEmpty() {
		t.Fatal("Create did not release the record the store refused")
	}
}

// TestSessionBuilderProcessReleasesOnlyItsOwnRefusedRecord checks that
// Process releases the record it made when StoreSenderKey refuses it, and
// leaves a record the store handed out to the store.
func TestSessionBuilderProcessReleasesOnlyItsOwnRefusedRecord(t *testing.T) {
	serializer := newTestSerializer()
	name := protocol.NewSenderKeyName("refused-group", protocol.NewSignalAddress("alice", 1))
	sender := newInMemorySenderKeyStore()
	skdm, err := NewGroupSessionBuilder(sender, serializer).Create([16]byte{}, name)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	defer skdm.Release()

	made := &refusingSenderKeyStore{}
	err = NewGroupSessionBuilder(made, serializer).Process(name, skdm)
	if r := refusedRecord(t, made, err); !r.IsEmpty() {
		t.Fatal("Process did not release the record it made and the store refused")
	}

	handedOut, err := sender.LoadSenderKey(name)
	if err != nil || handedOut == nil {
		t.Fatalf("LoadSenderKey: %v, %v", handedOut, err)
	}
	lent := &refusingSenderKeyStore{loaded: handedOut}
	err = NewGroupSessionBuilder(lent, serializer).Process(name, skdm)
	if r := refusedRecord(t, lent, err); r != handedOut || r.IsEmpty() {
		t.Fatal("Process released a record the store handed out")
	}
}
