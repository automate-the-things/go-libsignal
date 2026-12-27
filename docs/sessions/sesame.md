# Sesame Multi-Device Session Management

> **Status: REFERENCE** · Last verified: 2026-12-23
> As-built description of go-libsignal code owned by this repository.

The `sesame` package implements the Sesame session management algorithm for the Signal Protocol. It coordinates session lifecycle across multiple users and devices, handling session creation, expiration, device list reconciliation, and routing of encrypt/decrypt operations.

## Data Model

Sesame organizes state into a three-level hierarchy:

```
UserRecord (keyed by userID)
  |- IdentityKey
  |- Stale flag + timestamp
  |- DeviceRecord (keyed by deviceID)
       |- IdentityKey
       |- Stale flag + timestamp
       |- ActiveSession (at most one)
       |- InactiveSessions (ordered list, max 40 by default)
            |- SessionWrapper
                 |- Signal Protocol session record
                 |- IdentityKey
                 |- CreatedAt, LastSend, LastReceive timestamps
```

A `UserRecord` holds all device records for a single remote user. Each `DeviceRecord` contains at most one active session and a list of inactive (previous) sessions. `SessionWrapper` decorates a Signal Protocol `record.Session` with lifecycle timestamps.

Per the Sesame specification, a device must not store a `DeviceRecord` for its own `DeviceID`. When `WithLocalIdentity` supplies a non-empty user ID, `PrepForEncrypting` returns `ErrSelfDevice` for the local device, and `Send` and `SendWithServerLoop` skip it. `ReceiveNewSession` does not make this check, so the caller must not pass it the local device.

## Lifecycle Limits: MAXSEND and MAXRECV

Session expiration is driven by two duration-based limits, `MaxSend` and `MaxRecv`, both measured from the session's creation time (not from last use). `MaxLatency` is measured from the time a record was marked stale:

| Parameter | Default | Purpose |
|-----------|---------|---------|
| `MaxSend` | 30 days | Sessions this old or older are not used to encrypt |
| `MaxRecv` | 90 days | Inactive sessions this old or older are deleted by `CleanupExpired` |
| `MaxLatency` | 14 days | Grace period before stale records are purged |

The specification requires `MaxRecv > MaxSend + 2*MaxLatency`. The `Config.Validate()` method checks this constraint. `NewManager` does not call `Validate()`, so call it on a custom configuration.

When a session reaches MAXSEND, the next `PrepForEncrypting` or `CleanupExpired` call deactivates it (moves it to the inactive list). It can still decrypt incoming messages. Once it reaches MAXRECV, the next `CleanupExpired` call deletes it; `Receive` does not check MAXRECV itself. This asymmetry accounts for in-flight messages that were encrypted before the sender knew the session expired.

## Manager

`Manager` is the main entry point. It holds a `Store`, a `Config`, a `CreateSessionFunc` callback for establishing new sessions from prekey bundles, and an optional local identity for self-device exclusion.

```go
store := sesame.NewMemoryStore()
config := sesame.DefaultConfig()

// createSessionFromBundle is supplied by the caller. It fetches a prekey
// bundle for the device and returns the session built from it.
createSessionFromBundle := func(userID string, deviceID uint32) (*record.Session, error) {
    // ...
}

manager := sesame.NewManager(store, config, createSessionFromBundle,
    sesame.WithLocalIdentity("alice", 1),
)
```

The `Manager` uses a `sync.RWMutex` internally. All public methods acquire the lock, so callers do not need external synchronization. Callbacks and `Store` methods run while the lock is held, so they must not call back into the same `Manager`. A nil `config` selects `DefaultConfig()`.

### PrepForEncrypting

`PrepForEncrypting(userID, deviceID, identityKey)` ensures a valid active session exists for a given user and device, and returns `(*SessionWrapper, error)`. `identityKey` may be nil, which skips the identity key check. It follows section 3.2 of the Sesame specification:

1. Delete the `UserRecord` if it has been stale for `MaxLatency`; otherwise delete any stale `DeviceRecord` entries unconditionally (the send path does not wait for `MaxLatency`)
2. Create or replace records as needed, including on identity key change
3. If no active session exists, call the `CreateSessionFunc` to establish one from a prekey bundle
4. Check MAXSEND on the active session. If expired, deactivate it and create a new session
5. Return the active `SessionWrapper`

If the active session's age reaches `MaxSend`, `PrepForEncrypting` deactivates it and attempts to create a fresh session. If that session cannot be created, it returns an error that matches `ErrSendExpired`. If there was no active session to begin with and creation fails, the error matches `ErrNoActiveSession`.

### Send (Snapshot/Restore Rollback)

`Send(userID, deviceIDs, plaintext, encrypt)` encrypts plaintext for a list of device IDs belonging to a single user and returns a `map[uint32][]byte` of ciphertexts keyed by device ID. It follows section 3.3 of the specification, with snapshot/restore rollback on partial failure:

1. Snapshot the `UserRecord` via `Clone()` before any modifications
2. For each device: run the `PrepForEncrypting` steps, which store the `UserRecord`, then call the `EncryptFunc` callback with the active session
3. If any device fails, restore the snapshot (discard all changes) and return the error
4. On full success, store the `UserRecord`

The snapshot uses `UserRecord.Clone()`, which deep-copies all device records and session wrappers. If `Clone()` fails, `Send` returns the clone error directly rather than proceeding without rollback guarantees. If the restore itself fails, `Send` returns a `*RestoreError` that carries both errors.

### SendWithServerLoop

`SendWithServerLoop(userID, plaintext, encrypt, sendToServer)` implements the full 8-step iterative send process. It encrypts for all known devices, sends to the server via a `SendToServerFunc` callback, processes the server's device list response (marking old devices stale, establishing sessions for new devices), and retries if new devices were discovered. The loop makes at most `MaxSendRetries` attempts (default: 3). Any error, including an unknown user or an exhausted retry limit, restores the `UserRecord` snapshot taken at the start.

The `ServerResponse` from the server includes:
- `Accepted`: whether the server accepted the messages. The loop does not act on this field: when there are no new devices it returns the ciphertexts with a nil error either way, so a callback that needs a rejection to fail must return an error
- `UserExists`: whether the user exists. When false, the call returns `ErrUserNotFound`
- `OldDevices`: device IDs that are no longer registered
- `NewDevices`: map of new device IDs to identity keys (`map[uint32]*identity.Key`)

### Receive

`Receive` attempts to decrypt a ciphertext from a known user/device. It tries the active session first, then each inactive session in order. If an inactive session succeeds, it is promoted to active via `PromoteInactiveSession`. Promotion checks MAXSEND before completing, so an expired inactive session stays inactive even if it can decrypt.

### ReceiveNewSession

`ReceiveNewSession` handles initiation messages that establish a new session. The caller provides the `record.Session` created from processing the prekey message. The method attempts decryption first and only persists the new session if decryption succeeds.

### CleanupExpired

`CleanupExpired` iterates over all stored users and performs cascade cleanup:
- Removes stale users past `MaxLatency`
- Removes stale devices past `MaxLatency`
- Deactivates active sessions past `MaxSend`, then deletes inactive sessions past `MaxRecv`
- Removes empty device records, then removes empty user records

Call this periodically as part of maintenance.

## Store Interface

```go
type Store interface {
    LoadUserRecord(userID string) (*UserRecord, error)
    StoreUserRecord(userID string, record *UserRecord) error
    DeleteUserRecord(userID string)
    ContainsUserRecord(userID string) bool
    AllUserIDs() []string
}
```

`LoadUserRecord` returns `(*UserRecord, error)`. A nil `UserRecord` with nil error means the user does not exist. A non-nil error means the record exists but could not be loaded (for example, a clone failure in `MemoryStore`).

`StoreUserRecord` returns an error to allow store implementations to report persistence or cloning failures.

### MemoryStore

`MemoryStore` is the provided in-memory implementation. It clones records on both load and store to prevent external mutation from corrupting stored state. This is what makes snapshot/restore rollback possible: mutations to a loaded record do not affect the stored copy until `StoreUserRecord` is called.

If cloning fails, `MemoryStore` returns an error that matches `ErrStoreCloneFailed` rather than falling back to a raw pointer, which would break rollback guarantees.

## Error Types

Errors the package creates are `*SesameError` values with a `Kind` field, matched with `errors.Is` against a sentinel. There are two exceptions:

- When an operation fails and restoring the snapshot also fails, `Send` and `SendWithServerLoop` return a `*RestoreError` with `OriginalErr` and `RestoreErr` fields. Match it with `errors.As`. It unwraps to the original error.
- Errors from a custom `Store` are returned unchanged.

The kinds the package returns are:

| ErrorKind | Sentinel | When |
|-----------|----------|------|
| `ErrorKindStoreCloneFailed` | `ErrStoreCloneFailed` | Clone failed during store load/save |
| `ErrorKindSendExpired` | `ErrSendExpired` | Active session reached MAXSEND and new session creation failed |
| `ErrorKindNoActiveSession` | `ErrNoActiveSession` | Session creation failed, the encryption callback failed, or the server callback failed |
| `ErrorKindDecryptionFailed` | `ErrDecryptionFailed` | All sessions failed to decrypt |
| `ErrorKindSelfDevice` | `ErrSelfDevice` | Attempted to create session for the local device |
| `ErrorKindMaxDevicesExceeded` | `ErrMaxDevicesExceeded` | Per-user device limit reached (default: 20) |
| `ErrorKindMaxUsersExceeded` | `ErrMaxUsersExceeded` | Total user record limit reached (default: 1000) |
| `ErrorKindMaxRetriesExceeded` | `ErrMaxRetriesExceeded` | Send loop exceeded retry limit |
| `ErrorKindUserNotFound` | `ErrUserNotFound` | Server reported user does not exist |
| `ErrorKindInvalidConfig` | `ErrInvalidConfig` | Configuration fails validation |

A `*SesameError` that wraps another error holds it in the `Cause` field, accessible via `errors.Unwrap()`.

## Identity Key Handling

Identity key comparison uses `crypto/subtle.ConstantTimeCompare` to prevent timing side-channel attacks. When `PrepForEncrypting` receives an identity key for a device it already has a record of, it compares that key with the active session's key and with the user record's key. On a mismatch with either, it replaces the entire `UserRecord` with an empty one, discarding all existing sessions for that user.

## Configuration

```go
config := &sesame.Config{
    MaxSend:             30 * 24 * time.Hour,  // 30 days
    MaxRecv:             90 * 24 * time.Hour,  // 90 days
    MaxLatency:          14 * 24 * time.Hour,  // 14 days
    MaxInactiveSessions: 40,
    MaxSendRetries:      3,
    MaxDevicesPerUser:   20,
    MaxUsers:            1000,
}

if err := config.Validate(); err != nil {
    // handle invalid config
}
```

`Validate()` requires every field, durations and counts alike, to be positive. `MaxRecv` must be greater than `MaxSend + 2*MaxLatency`.

## Files

| File | Contents |
|------|----------|
| `pkg/sesame/manager.go` | `Manager` type, `Send`, `Receive`, `PrepForEncrypting`, `SendWithServerLoop` |
| `pkg/sesame/store.go` | `Store` interface |
| `pkg/sesame/memory_store.go` | `MemoryStore` in-memory implementation |
| `pkg/sesame/config.go` | `Config` struct, defaults, validation |
| `pkg/sesame/session_wrapper.go` | `SessionWrapper` with lifecycle timestamps |
| `pkg/sesame/device_record.go` | `DeviceRecord` with active/inactive session management |
| `pkg/sesame/user_record.go` | `UserRecord` with device map and stale tracking |
| `pkg/sesame/errors.go` | Typed errors and sentinel values |
