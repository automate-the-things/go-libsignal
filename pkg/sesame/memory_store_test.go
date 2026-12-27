package sesame

import (
	"testing"
	"time"

	"github.com/jeremyhahn/go-libsignal/pkg/state/record"
)

func TestMemoryStore_LoadReturnsClone(t *testing.T) {
	store := NewMemoryStore()
	user := NewUserRecord("alice")
	_, _ = user.AddDevice(1, 0)
	mustStoreUserRecord(t, store, "alice", user)

	loaded1 := mustLoadUserRecord(t, store, "alice")
	loaded2 := mustLoadUserRecord(t, store, "alice")

	// Mutating loaded1 should not affect loaded2.
	_, _ = loaded1.AddDevice(99, 0)
	if loaded2.GetDevice(99) != nil {
		t.Error("mutating one loaded record should not affect another loaded record")
	}
}

func TestMemoryStore_StoreClones(t *testing.T) {
	store := NewMemoryStore()
	user := NewUserRecord("alice")
	mustStoreUserRecord(t, store, "alice", user)

	// Mutating the original after storing should not affect the stored record.
	_, _ = user.AddDevice(42, 0)
	loaded := mustLoadUserRecord(t, store, "alice")
	if loaded.GetDevice(42) != nil {
		t.Error("mutating original after store should not affect stored record")
	}
}

func TestMemoryStore_LoadNonexistent(t *testing.T) {
	store := NewMemoryStore()
	if mustLoadUserRecord(t, store, "nobody") != nil {
		t.Error("expected nil for nonexistent user")
	}
}

func TestMemoryStore_RollbackSemantics(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	store := NewMemoryStore()

	// Set up a user with a session.
	user := NewUserRecord("alice")
	device, _ := user.AddDevice(1, 0)
	sw := NewSessionWrapper(
		record.NewSession(&noopSessionSerializer{}, &noopStateSerializer{}), nil, now,
	)
	device.InsertSession(sw, nil, now)
	mustStoreUserRecord(t, store, "alice", user)

	// Load and mutate (simulating a failed decryption path).
	loaded := mustLoadUserRecord(t, store, "alice")
	loaded.GetDevice(1).ActiveSession().RecordSend(now.Add(time.Hour))

	// Original stored record should be unaffected.
	reloaded := mustLoadUserRecord(t, store, "alice")
	if !reloaded.GetDevice(1).ActiveSession().LastSend().IsZero() {
		t.Error("rollback semantics broken: mutation leaked to stored record")
	}
}

// TestMemoryStore_StoreLoad_Roundtrip verifies MemoryStore stores and loads records.
func TestMemoryStore_StoreLoad_Roundtrip(t *testing.T) {
	store := NewMemoryStore()
	user := NewUserRecord("alice")

	if err := store.StoreUserRecord("alice", user); err != nil {
		t.Fatalf("StoreUserRecord failed: %v", err)
	}

	loaded, err := store.LoadUserRecord("alice")
	if err != nil {
		t.Fatalf("LoadUserRecord failed: %v", err)
	}
	if loaded == nil {
		t.Fatal("expected non-nil user record")
	}
	if loaded.UserID() != "alice" {
		t.Errorf("UserID() = %q, want 'alice'", loaded.UserID())
	}
}

// TestMemoryStore_LoadNonExistent verifies LoadUserRecord returns nil for missing user.
func TestMemoryStore_LoadNonExistent(t *testing.T) {
	store := NewMemoryStore()
	rec, err := store.LoadUserRecord("nobody")
	if err != nil {
		t.Fatalf("LoadUserRecord error: %v", err)
	}
	if rec != nil {
		t.Error("expected nil for non-existent user record")
	}
}
