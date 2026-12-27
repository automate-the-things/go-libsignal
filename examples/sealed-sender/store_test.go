package main

import (
	"testing"

	"github.com/jeremyhahn/go-libsignal/pkg/protocol"
	"github.com/jeremyhahn/go-libsignal/pkg/serialize"
)

// TestMemSessionStoreKeepsWhatItReceives follows a load, change, store
// sequence twice and checks which records the store keeps and releases: it
// keeps the record StoreSession receives as its entry, and releases the entry
// StoreSession replaces and the entry DeleteSession removes.
func TestMemSessionStoreKeepsWhatItReceives(t *testing.T) {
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
	if st.sessions[addr.String()] != first {
		t.Fatal("StoreSession did not keep the record it received")
	}

	second, err := st.LoadSession(addr)
	if err != nil {
		t.Fatalf("LoadSession: %v", err)
	}
	if first.SessionState() == nil {
		t.Fatal("LoadSession released the stored entry as a handed-out copy")
	}
	if second == first || second.SessionState() == nil {
		t.Fatal("LoadSession did not hand out a live copy")
	}

	if err := st.StoreSession(addr, second); err != nil {
		t.Fatalf("StoreSession: %v", err)
	}
	if first.SessionState() != nil {
		t.Fatal("StoreSession did not release the entry it replaced")
	}
	if second.SessionState() == nil {
		t.Fatal("StoreSession released the record it received")
	}

	if err := st.DeleteSession(addr); err != nil {
		t.Fatalf("DeleteSession: %v", err)
	}
	if second.SessionState() != nil {
		t.Fatal("DeleteSession did not release the entry it removed")
	}
}
