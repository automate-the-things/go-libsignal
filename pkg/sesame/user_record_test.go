package sesame

import (
	"testing"
	"time"

	"github.com/jeremyhahn/go-libsignal/pkg/state/record"
)

func TestUserRecord_IsStaleExpired_Inclusive(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	cfg := DefaultConfig()
	user := NewUserRecord("alice")
	user.MarkStale(now)

	// At exactly MaxLatency, should be expired (inclusive).
	atMaxLatency := now.Add(cfg.MaxLatency)
	if !user.IsStaleExpired(cfg, atMaxLatency) {
		t.Error("expected user to be stale-expired at exactly MaxLatency (inclusive)")
	}

	// Just before MaxLatency, should not be expired.
	beforeMaxLatency := now.Add(cfg.MaxLatency - time.Nanosecond)
	if user.IsStaleExpired(cfg, beforeMaxLatency) {
		t.Error("expected user to NOT be stale-expired just before MaxLatency")
	}
}

func TestRemoveStaleDevices_CascadeDeleteEmptyDevice(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	cfg := DefaultConfig()

	user := NewUserRecord("alice")
	device, _ := user.AddDevice(1, 0)

	// Add a session that's recv-expired.
	sw := NewSessionWrapper(
		record.NewSession(&noopSessionSerializer{}, &noopStateSerializer{}), nil, now,
	)
	device.InsertSession(sw, nil, now)

	expiredTime := now.Add(cfg.MaxRecv + time.Hour)
	user.RemoveStaleDevices(cfg, expiredTime)

	// Device should be removed because it became empty after session cleanup.
	if user.GetDevice(1) != nil {
		t.Error("expected empty device to be cascade-deleted")
	}
}

func TestNewUserRecordWithIdentity(t *testing.T) {
	key := testIdentityKey(0x01)
	user := NewUserRecordWithIdentity("alice", key)

	if user.UserID() != "alice" {
		t.Errorf("expected userID=alice, got %s", user.UserID())
	}
	if user.IdentityKey() != key {
		t.Error("expected identity key to be set")
	}
}

func TestNewUserRecordWithIdentity_Nil(t *testing.T) {
	user := NewUserRecordWithIdentity("alice", nil)
	if user.IdentityKey() != nil {
		t.Error("expected nil identity key")
	}
}

func TestUserRecord_SetIdentityKey(t *testing.T) {
	user := NewUserRecord("alice")
	key := testIdentityKey(0x42)
	user.SetIdentityKey(key)
	if user.IdentityKey() != key {
		t.Error("SetIdentityKey did not set key")
	}
}

func TestUserRecord_AddDeviceWithIdentity(t *testing.T) {
	key := testIdentityKey(0x01)
	user := NewUserRecord("alice")
	device, err := user.AddDeviceWithIdentity(1, key, 0)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if device.IdentityKey() != key {
		t.Error("expected identity key on device")
	}

	// Adding again should return existing.
	device2, err := user.AddDeviceWithIdentity(1, testIdentityKey(0x02), 0)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if device2 != device {
		t.Error("expected same device when already exists")
	}
}

func TestUserRecord_Devices(t *testing.T) {
	user := NewUserRecord("alice")
	_, _ = user.AddDevice(1, 0)
	_, _ = user.AddDevice(2, 0)

	devices := user.Devices()
	if len(devices) != 2 {
		t.Fatalf("expected 2 devices, got %d", len(devices))
	}
	if _, ok := devices[1]; !ok {
		t.Error("expected device 1 in map")
	}
	if _, ok := devices[2]; !ok {
		t.Error("expected device 2 in map")
	}
}

func TestUserRecord_DevicesEmpty(t *testing.T) {
	user := NewUserRecord("bob")
	devices := user.Devices()
	if len(devices) != 0 {
		t.Fatalf("expected 0 devices, got %d", len(devices))
	}
}
