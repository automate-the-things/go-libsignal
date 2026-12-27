package main

import (
	"testing"

	"github.com/jeremyhahn/go-libsignal/pkg/protocol"
	"github.com/jeremyhahn/go-libsignal/pkg/serialize"
)

// TestMemSessionStoreReleasesWhatItReplaces follows a load, change, store
// sequence twice and checks which records the store releases: the copy it
// handed out at the next load, the entry that StoreSession replaces and the
// entry that DeleteSession removes, but never the record the caller passed
// to StoreSession.
func TestMemSessionStoreReleasesWhatItReplaces(t *testing.T) {
	st := newMemSessionStore(serialize.NewProtobufSerializer())
	addr := protocol.NewSignalAddress("00000000-0000-4000-8000-00000000000b", 1)

	first, err := st.LoadSession(addr)
	if err != nil {
		t.Fatalf("LoadSession: %v", err)
	}
	if first.SessionState() == nil {
		t.Fatal("a new record has no state")
	}
	if err := st.StoreSession(addr, first); err != nil {
		t.Fatalf("StoreSession: %v", err)
	}
	if first.SessionState() == nil {
		t.Fatal("StoreSession released the record the caller passed in")
	}
	kept := st.sessions[addr.String()]

	second, err := st.LoadSession(addr)
	if err != nil {
		t.Fatalf("LoadSession: %v", err)
	}
	if first.SessionState() != nil {
		t.Fatal("the next LoadSession did not release the copy handed out before")
	}
	if second == kept || second.SessionState() == nil {
		t.Fatal("LoadSession did not hand out a live copy")
	}

	if err := st.StoreSession(addr, second); err != nil {
		t.Fatalf("StoreSession: %v", err)
	}
	if kept.SessionState() != nil {
		t.Fatal("StoreSession did not release the entry it replaced")
	}
	if second.SessionState() == nil {
		t.Fatal("StoreSession released the record the caller passed in")
	}

	replaced := st.sessions[addr.String()]
	if err := st.DeleteSession(addr); err != nil {
		t.Fatalf("DeleteSession: %v", err)
	}
	if replaced.SessionState() != nil {
		t.Fatal("DeleteSession did not release the entry it removed")
	}
}
