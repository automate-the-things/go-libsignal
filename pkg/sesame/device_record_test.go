package sesame

import (
	"testing"
	"time"

	"github.com/jeremyhahn/go-libsignal/pkg/state/record"
)

func TestInsertSession_AlwaysBecomesActive(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	cfg := DefaultConfig()
	device := NewDeviceRecord(1)

	// Create a send-expired session.
	expiredSession := NewSessionWrapper(
		record.NewSession(&noopSessionSerializer{}, &noopStateSerializer{}), nil, now,
	)
	expiredTime := now.Add(cfg.MaxSend + time.Hour)

	// InsertSession should unconditionally set as active, even if expired.
	device.InsertSession(expiredSession, cfg, expiredTime)
	if device.ActiveSession() == nil {
		t.Error("InsertSession should unconditionally set session as active")
	}
}

func TestInsertSession_MovesOldActiveToInactive(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	device := NewDeviceRecord(1)

	s1 := NewSessionWrapper(
		record.NewSession(&noopSessionSerializer{}, &noopStateSerializer{}), nil, now,
	)
	s2 := NewSessionWrapper(
		record.NewSession(&noopSessionSerializer{}, &noopStateSerializer{}), nil, now.Add(time.Second),
	)

	device.InsertSession(s1, nil, now)
	device.InsertSession(s2, nil, now)

	if device.ActiveSession().CreatedAt() != s2.CreatedAt() {
		t.Error("expected s2 as active session")
	}
	if len(device.InactiveSessions()) != 1 {
		t.Fatalf("expected 1 inactive session, got %d", len(device.InactiveSessions()))
	}
	if device.InactiveSessions()[0].CreatedAt() != s1.CreatedAt() {
		t.Error("expected s1 as first inactive session")
	}
}

func TestInsertSession_TrimsInactiveList(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	cfg := &Config{
		MaxSend:             DefaultMaxSend,
		MaxRecv:             DefaultMaxRecv,
		MaxLatency:          DefaultMaxLatency,
		MaxInactiveSessions: 2,
		MaxSendRetries:      DefaultMaxSendRetries,
	}
	device := NewDeviceRecord(1)

	// Insert 4 sessions, inactive list should be capped at 2.
	for i := 0; i < 4; i++ {
		sw := NewSessionWrapper(
			record.NewSession(&noopSessionSerializer{}, &noopStateSerializer{}), nil,
			now.Add(time.Duration(i)*time.Second),
		)
		device.InsertSession(sw, cfg, now)
	}

	if len(device.InactiveSessions()) > 2 {
		t.Errorf("expected at most 2 inactive sessions, got %d", len(device.InactiveSessions()))
	}
}

func TestActivateSession_RejectsExpired(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	cfg := DefaultConfig()
	device := NewDeviceRecord(1)

	expiredSession := NewSessionWrapper(
		record.NewSession(&noopSessionSerializer{}, &noopStateSerializer{}), nil, now,
	)
	expiredTime := now.Add(cfg.MaxSend + time.Hour)

	activated := device.ActivateSession(expiredSession, cfg, expiredTime)
	if activated {
		t.Error("ActivateSession should reject send-expired session")
	}
	if device.ActiveSession() != nil {
		t.Error("expected no active session after rejected activation")
	}
}

func TestActivateSession_AcceptsNonExpired(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	cfg := DefaultConfig()
	device := NewDeviceRecord(1)

	freshSession := NewSessionWrapper(
		record.NewSession(&noopSessionSerializer{}, &noopStateSerializer{}), nil, now,
	)

	activated := device.ActivateSession(freshSession, cfg, now.Add(time.Hour))
	if !activated {
		t.Error("ActivateSession should accept non-expired session")
	}
	if device.ActiveSession() == nil {
		t.Error("expected active session after successful activation")
	}
}

func TestPromoteInactiveSession_ExpiredSessionNotLost(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	cfg := DefaultConfig()
	device := NewDeviceRecord(1)

	// Create an expired session in inactive list.
	expiredSession := NewSessionWrapper(
		record.NewSession(&noopSessionSerializer{}, &noopStateSerializer{}), nil, now,
	)
	device.inactiveSessions = []*SessionWrapper{expiredSession}

	expiredTime := now.Add(cfg.MaxSend + time.Hour)
	promoted := device.PromoteInactiveSession(0, cfg, expiredTime)

	if promoted {
		t.Error("should not promote an expired session")
	}
	// The session should still be in the inactive list (not lost).
	if len(device.InactiveSessions()) != 1 {
		t.Fatalf("expired session should remain in inactive list, got %d sessions", len(device.InactiveSessions()))
	}
}

func TestPromoteInactiveSession_ValidSessionPromoted(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	cfg := DefaultConfig()
	device := NewDeviceRecord(1)

	validSession := NewSessionWrapper(
		record.NewSession(&noopSessionSerializer{}, &noopStateSerializer{}), nil, now,
	)
	device.inactiveSessions = []*SessionWrapper{validSession}

	promoted := device.PromoteInactiveSession(0, cfg, now.Add(time.Hour))
	if !promoted {
		t.Error("should promote a valid non-expired session")
	}
	if device.ActiveSession() == nil {
		t.Error("expected session to be active after promotion")
	}
}

func TestDeviceRecord_IsStaleExpired_Inclusive(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	cfg := DefaultConfig()
	device := NewDeviceRecord(1)
	device.MarkStale(now)

	// At exactly MaxLatency, should be expired (inclusive).
	atMaxLatency := now.Add(cfg.MaxLatency)
	if !device.IsStaleExpired(cfg, atMaxLatency) {
		t.Error("expected device to be stale-expired at exactly MaxLatency (inclusive)")
	}

	// Just before MaxLatency, should not be expired.
	beforeMaxLatency := now.Add(cfg.MaxLatency - time.Nanosecond)
	if device.IsStaleExpired(cfg, beforeMaxLatency) {
		t.Error("expected device to NOT be stale-expired just before MaxLatency")
	}
}

func TestDeactivateSession_TrimsInactiveList(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	cfg := &Config{
		MaxSend:             DefaultMaxSend,
		MaxRecv:             DefaultMaxRecv,
		MaxLatency:          DefaultMaxLatency,
		MaxInactiveSessions: 2,
		MaxSendRetries:      DefaultMaxSendRetries,
	}
	device := NewDeviceRecord(1)

	// Add 3 inactive sessions manually.
	for i := 0; i < 3; i++ {
		device.inactiveSessions = append(device.inactiveSessions, NewSessionWrapper(
			record.NewSession(&noopSessionSerializer{}, &noopStateSerializer{}), nil,
			now.Add(time.Duration(i)*time.Second),
		))
	}

	// Activate a session, then deactivate it with config.
	active := NewSessionWrapper(
		record.NewSession(&noopSessionSerializer{}, &noopStateSerializer{}), nil, now,
	)
	device.activeSession = active
	device.DeactivateSession(cfg)

	// Should be trimmed to MaxInactiveSessions (2).
	if len(device.InactiveSessions()) > cfg.MaxInactiveSessions {
		t.Errorf("expected at most %d inactive sessions, got %d",
			cfg.MaxInactiveSessions, len(device.InactiveSessions()))
	}
}

func TestDeactivateSession_NilConfig_NoTrim(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	device := NewDeviceRecord(1)

	// Add 5 inactive sessions.
	for i := 0; i < 5; i++ {
		device.inactiveSessions = append(device.inactiveSessions, NewSessionWrapper(
			record.NewSession(&noopSessionSerializer{}, &noopStateSerializer{}), nil,
			now.Add(time.Duration(i)*time.Second),
		))
	}

	active := NewSessionWrapper(
		record.NewSession(&noopSessionSerializer{}, &noopStateSerializer{}), nil, now,
	)
	device.activeSession = active
	device.DeactivateSession(nil)

	// With nil config, no trimming occurs; all 6 sessions (5 + 1 deactivated) remain.
	if len(device.InactiveSessions()) != 6 {
		t.Errorf("expected 6 inactive sessions (no trim), got %d", len(device.InactiveSessions()))
	}
}

func TestDeviceRecord_Clone_DeepCopiesSessionWrappers(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	device := NewDeviceRecord(1)

	active := NewSessionWrapper(
		record.NewSession(&noopSessionSerializer{}, &noopStateSerializer{}), nil, now,
	)
	inactive := NewSessionWrapper(
		record.NewSession(&noopSessionSerializer{}, &noopStateSerializer{}), nil, now.Add(time.Second),
	)
	device.InsertSession(active, nil, now)
	device.inactiveSessions = append(device.inactiveSessions, inactive)

	clone, err := device.Clone()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// Mutating clone's active session should not affect original.
	clone.ActiveSession().RecordSend(now.Add(time.Hour))
	if !device.ActiveSession().LastSend().IsZero() {
		t.Error("mutating clone's active session should not affect original")
	}

	// Mutating clone's inactive session should not affect original.
	clone.InactiveSessions()[0].RecordReceive(now.Add(2 * time.Hour))
	if !device.InactiveSessions()[0].LastReceive().IsZero() {
		t.Error("mutating clone's inactive session should not affect original")
	}
}

func TestNewDeviceRecordWithIdentity(t *testing.T) {
	key := testIdentityKey(0x01)
	device := NewDeviceRecordWithIdentity(42, key)

	if device.DeviceID() != 42 {
		t.Errorf("expected deviceID=42, got %d", device.DeviceID())
	}
	if device.IdentityKey() != key {
		t.Error("expected identity key to be set")
	}
}

func TestNewDeviceRecordWithIdentity_Nil(t *testing.T) {
	device := NewDeviceRecordWithIdentity(42, nil)
	if device.IdentityKey() != nil {
		t.Error("expected nil identity key")
	}
}

func TestDeviceRecord_SetIdentityKey(t *testing.T) {
	device := NewDeviceRecord(1)
	key := testIdentityKey(0x42)
	device.SetIdentityKey(key)
	if device.IdentityKey() != key {
		t.Error("SetIdentityKey did not set key")
	}
}

func TestDeviceRecord_IsExpired_ActiveSessionExpired(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	cfg := DefaultConfig()
	device := NewDeviceRecord(1)

	sw := NewSessionWrapper(
		record.NewSession(&noopSessionSerializer{}, &noopStateSerializer{}), nil, now,
	)
	sw.RecordSend(now)
	device.ActivateSession(sw, nil, time.Time{})

	// Before MaxSend: not expired.
	if device.IsExpired(cfg, now.Add(DefaultMaxSend-time.Hour)) {
		t.Error("expected not expired before MaxSend")
	}

	// After MaxSend: expired.
	if !device.IsExpired(cfg, now.Add(DefaultMaxSend+time.Hour)) {
		t.Error("expected expired after MaxSend")
	}
}

func TestDeviceRecord_IsExpired_NoActiveSession(t *testing.T) {
	cfg := DefaultConfig()
	device := NewDeviceRecord(1)
	now := time.Now()

	// No active session means not expired.
	if device.IsExpired(cfg, now) {
		t.Error("expected not expired when no active session exists")
	}
}

func TestDeviceRecord_IsExpired_ActiveSessionNoSend(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	cfg := DefaultConfig()
	device := NewDeviceRecord(1)

	sw := NewSessionWrapper(
		record.NewSession(&noopSessionSerializer{}, &noopStateSerializer{}), nil, now,
	)
	device.ActivateSession(sw, nil, time.Time{})

	// Per spec: expiration is based on createdAt. Even without a send recorded,
	// the session expires after MaxSend from creation.
	if device.IsExpired(cfg, now.Add(DefaultMaxSend+time.Hour)) != true {
		t.Error("expected expired after MaxSend from creation regardless of send activity")
	}

	// Before MaxSend: not yet expired.
	if device.IsExpired(cfg, now.Add(DefaultMaxSend-time.Hour)) {
		t.Error("expected not expired before MaxSend from creation")
	}
}

func TestDeviceRecord_CleanExpiredSessions_DeactivatesExpired(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	cfg := DefaultConfig()
	device := NewDeviceRecord(1)

	// Create and activate a session with a send timestamp.
	sw := NewSessionWrapper(
		record.NewSession(&noopSessionSerializer{}, &noopStateSerializer{}), nil, now,
	)
	sw.RecordSend(now)
	device.ActivateSession(sw, nil, time.Time{})

	// Advance past MaxSend: active session should be deactivated.
	device.CleanExpiredSessions(cfg, now.Add(DefaultMaxSend+time.Hour))
	if device.ActiveSession() != nil {
		t.Error("expected active session to be deactivated after MaxSend")
	}
	if len(device.InactiveSessions()) != 1 {
		t.Errorf("expected 1 inactive session, got %d", len(device.InactiveSessions()))
	}
}

func TestDeviceRecord_StaledAt(t *testing.T) {
	now := time.Date(2026, 3, 15, 10, 30, 0, 0, time.UTC)
	device := NewDeviceRecord(1)
	device.MarkStale(now)

	if device.StaledAt() != now {
		t.Errorf("expected staledAt=%v, got %v", now, device.StaledAt())
	}
}
