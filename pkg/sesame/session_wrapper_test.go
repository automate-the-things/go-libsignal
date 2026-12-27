package sesame

import (
	"testing"
	"time"

	"github.com/jeremyhahn/go-libsignal/pkg/state/record"
)

func TestIsSendExpired_Inclusive(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	cfg := DefaultConfig()

	sw := NewSessionWrapper(
		record.NewSession(&noopSessionSerializer{}, &noopStateSerializer{}), nil, now,
	)

	// At exactly MaxSend, should be expired (inclusive).
	atMaxSend := now.Add(cfg.MaxSend)
	if !sw.IsSendExpired(cfg, atMaxSend) {
		t.Error("expected session to be send-expired at exactly MaxSend (inclusive)")
	}

	// Just before MaxSend, should not be expired.
	beforeMaxSend := now.Add(cfg.MaxSend - time.Nanosecond)
	if sw.IsSendExpired(cfg, beforeMaxSend) {
		t.Error("expected session to NOT be send-expired just before MaxSend")
	}
}

func TestIsRecvExpired_Inclusive(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	cfg := DefaultConfig()

	sw := NewSessionWrapper(
		record.NewSession(&noopSessionSerializer{}, &noopStateSerializer{}), nil, now,
	)

	// At exactly MaxRecv, should be expired (inclusive).
	atMaxRecv := now.Add(cfg.MaxRecv)
	if !sw.IsRecvExpired(cfg, atMaxRecv) {
		t.Error("expected session to be recv-expired at exactly MaxRecv (inclusive)")
	}

	// Just before MaxRecv, should not be expired.
	beforeMaxRecv := now.Add(cfg.MaxRecv - time.Nanosecond)
	if sw.IsRecvExpired(cfg, beforeMaxRecv) {
		t.Error("expected session to NOT be recv-expired just before MaxRecv")
	}
}

func TestSessionWrapper_Clone(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	key := testIdentityKey(0x42)
	original := NewSessionWrapper(
		record.NewSession(&noopSessionSerializer{}, &noopStateSerializer{}), key, now,
	)
	original.RecordSend(now)
	original.RecordReceive(now.Add(time.Hour))

	clone, err := original.Clone()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// Verify values are equal.
	if clone.CreatedAt() != original.CreatedAt() {
		t.Error("createdAt mismatch")
	}
	if clone.LastSend() != original.LastSend() {
		t.Error("lastSend mismatch")
	}
	if clone.LastReceive() != original.LastReceive() {
		t.Error("lastReceive mismatch")
	}
	if clone.IdentityKey() != original.IdentityKey() {
		t.Error("identityKey mismatch")
	}

	// Mutating clone should not affect original.
	clone.RecordSend(now.Add(24 * time.Hour))
	if original.LastSend().Equal(clone.LastSend()) {
		t.Error("mutating clone lastSend should not affect original")
	}

	clone.RecordReceive(now.Add(48 * time.Hour))
	if original.LastReceive().Equal(clone.LastReceive()) {
		t.Error("mutating clone lastReceive should not affect original")
	}
}

func TestSessionWrapper_Clone_NilIdentityKey(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	original := NewSessionWrapper(
		record.NewSession(&noopSessionSerializer{}, &noopStateSerializer{}), nil, now,
	)

	clone, err := original.Clone()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if clone.IdentityKey() != nil {
		t.Error("expected nil identity key in clone")
	}
}

func TestSessionWrapper_Session(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	sessionRecord := record.NewSession(&noopSessionSerializer{}, &noopStateSerializer{})
	sw := NewSessionWrapper(sessionRecord, nil, now)

	if sw.Session() != sessionRecord {
		t.Error("Session() should return the underlying session record")
	}
}

// TestSessionWrapper_LastSend_ZeroValue ensures LastSend returns zero time
// when no send has been recorded (atomic.Value stores zero time{} on init).
func TestSessionWrapper_LastSend_ZeroValue(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	sw := NewSessionWrapper(
		record.NewSession(&noopSessionSerializer{}, &noopStateSerializer{}),
		nil,
		now,
	)

	lastSend := sw.LastSend()
	if !lastSend.IsZero() {
		t.Errorf("LastSend() = %v, want zero time before any send", lastSend)
	}
}

// TestSessionWrapper_LastReceive_ZeroValue ensures LastReceive returns zero time
// when no receive has been recorded.
func TestSessionWrapper_LastReceive_ZeroValue(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	sw := NewSessionWrapper(
		record.NewSession(&noopSessionSerializer{}, &noopStateSerializer{}),
		nil,
		now,
	)

	lastRecv := sw.LastReceive()
	if !lastRecv.IsZero() {
		t.Errorf("LastReceive() = %v, want zero time before any receive", lastRecv)
	}
}

// TestSessionWrapper_LastSend_AfterRecordSend verifies that LastSend returns the
// stored timestamp after RecordSend is called.
func TestSessionWrapper_LastSend_AfterRecordSend(t *testing.T) {
	now := time.Date(2026, 3, 15, 10, 0, 0, 0, time.UTC)
	sw := NewSessionWrapper(
		record.NewSession(&noopSessionSerializer{}, &noopStateSerializer{}),
		nil,
		now,
	)

	sendTime := now.Add(5 * time.Minute)
	sw.RecordSend(sendTime)

	if !sw.LastSend().Equal(sendTime) {
		t.Errorf("LastSend() = %v, want %v", sw.LastSend(), sendTime)
	}
}

// TestSessionWrapper_LastReceive_AfterRecordReceive verifies LastReceive
// returns the stored timestamp after RecordReceive is called.
func TestSessionWrapper_LastReceive_AfterRecordReceive(t *testing.T) {
	now := time.Date(2026, 3, 15, 10, 0, 0, 0, time.UTC)
	sw := NewSessionWrapper(
		record.NewSession(&noopSessionSerializer{}, &noopStateSerializer{}),
		nil,
		now,
	)

	recvTime := now.Add(3 * time.Minute)
	sw.RecordReceive(recvTime)

	if !sw.LastReceive().Equal(recvTime) {
		t.Errorf("LastReceive() = %v, want %v", sw.LastReceive(), recvTime)
	}
}

// TestSessionWrapper_Clone_CopiesTimestamps verifies Clone copies lastSend and lastReceive.
func TestSessionWrapper_Clone_CopiesTimestamps(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	sw := NewSessionWrapper(
		record.NewSession(&noopSessionSerializer{}, &noopStateSerializer{}),
		nil,
		now,
	)

	sendTime := now.Add(10 * time.Minute)
	recvTime := now.Add(15 * time.Minute)
	sw.RecordSend(sendTime)
	sw.RecordReceive(recvTime)

	cloned, err := sw.Clone()
	if err != nil {
		t.Fatalf("Clone() error: %v", err)
	}

	if !cloned.LastSend().Equal(sendTime) {
		t.Errorf("clone LastSend() = %v, want %v", cloned.LastSend(), sendTime)
	}
	if !cloned.LastReceive().Equal(recvTime) {
		t.Errorf("clone LastReceive() = %v, want %v", cloned.LastReceive(), recvTime)
	}
}

// TestSessionWrapper_LastSend_NilAtomicValue verifies LastSend returns zero
// time when the atomic.Value has never been stored (defensive nil guard).
func TestSessionWrapper_LastSend_NilAtomicValue(t *testing.T) {
	// Create a SessionWrapper without calling NewSessionWrapper to leave
	// the atomic.Value in its zero state (never stored).
	sw := &SessionWrapper{}

	lastSend := sw.LastSend()
	if !lastSend.IsZero() {
		t.Errorf("LastSend() = %v, want zero time for nil atomic.Value", lastSend)
	}
}

// TestSessionWrapper_LastReceive_NilAtomicValue verifies LastReceive returns
// zero time when the atomic.Value has never been stored.
func TestSessionWrapper_LastReceive_NilAtomicValue(t *testing.T) {
	sw := &SessionWrapper{}

	lastRecv := sw.LastReceive()
	if !lastRecv.IsZero() {
		t.Errorf("LastReceive() = %v, want zero time for nil atomic.Value", lastRecv)
	}
}
