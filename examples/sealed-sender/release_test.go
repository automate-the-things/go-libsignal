//go:build !fips140only

package main

import (
	"bytes"
	"testing"

	"github.com/jeremyhahn/go-libsignal/pkg/protocol"
	"github.com/jeremyhahn/go-libsignal/pkg/serialize"
	"github.com/jeremyhahn/go-libsignal/pkg/state/record"
)

// recordingSessionStore passes every call to a memSessionStore and notes each
// record that LoadSession hands out or StoreSession receives.
type recordingSessionStore struct {
	*memSessionStore
	seen map[*record.Session]bool
}

func newRecordingSessionStore(released map[*record.Session]int) *recordingSessionStore {
	st := newMemSessionStore(serialize.NewProtobufSerializer())
	st.released = func(r *record.Session) { released[r]++ }
	return &recordingSessionStore{memSessionStore: st, seen: make(map[*record.Session]bool)}
}

func (s *recordingSessionStore) LoadSession(addr *protocol.SignalAddress) (*record.Session, error) {
	r, err := s.memSessionStore.LoadSession(addr)
	if r != nil {
		s.seen[r] = true
	}
	return r, err
}

func (s *recordingSessionStore) StoreSession(addr *protocol.SignalAddress, r *record.Session) error {
	s.seen[r] = true
	return s.memSessionStore.StoreSession(addr, r)
}

// TestSealedSenderReleasesEachRecordOnce runs the example, in which Bob
// receives a pre-key message through SealedSenderDecryptWithKyber, and then a
// reply from Bob and an answer from Alice. Bob's stored entry must still work
// after the pre-key message. Once the stores are closed, every record the
// stores handed out or received, and every record they made, must have been
// released exactly once.
func TestSealedSenderReleasesEachRecordOnce(t *testing.T) {
	released := make(map[*record.Session]int)
	aliceSessions := newRecordingSessionStore(released)
	bobSessions := newRecordingSessionStore(released)

	d, err := newDemo(aliceSessions, bobSessions)
	if err != nil {
		t.Fatal(err)
	}
	exchange := func(from, to *party, text string) {
		t.Helper()
		ciphertext, err := d.seal(from, to, []byte(text))
		if err != nil {
			t.Fatal(err)
		}
		result, err := d.open(to, ciphertext)
		if err != nil {
			t.Fatal(err)
		}
		if result.SenderUUID != from.uuid || !bytes.Equal(result.Message, []byte(text)) {
			t.Fatalf("%s received %q from %s", to.uuid, result.Message, result.SenderUUID)
		}
	}

	exchange(d.alice, d.bob, "pre-key message")
	entry := bobSessions.sessions[d.alice.address.String()]
	if entry == nil || entry.SessionState() == nil {
		t.Fatal("Bob has no live entry after the pre-key message")
	}
	if released[entry] != 0 {
		t.Fatal("Bob's store released the entry it keeps")
	}
	exchange(d.bob, d.alice, "reply")
	exchange(d.alice, d.bob, "answer")

	for _, st := range []*recordingSessionStore{aliceSessions, bobSessions} {
		st.close()
		for r := range st.seen {
			if released[r] != 1 {
				t.Errorf("a record was released %d times, want 1", released[r])
			}
		}
	}
	for _, n := range released {
		if n != 1 {
			t.Errorf("a record was released %d times, want 1", n)
		}
	}
}
