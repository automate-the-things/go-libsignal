# Sesame: API

> **Status: NORMATIVE** · Scope: go-libsignal · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

This is the Go API of `pkg/sesame`. The behavior is in [engineering.md](engineering.md).

## Create a manager

```go
func NewManager(store Store, config *Config, createSession CreateSessionFunc, opts ...ManagerOption) *Manager
func WithLocalIdentity(userID string, deviceID uint32) ManagerOption

type CreateSessionFunc func(userID string, deviceID uint32) (*record.Session, error)
```

```go
store := sesame.NewMemoryStore()
config := sesame.DefaultConfig()

// createSessionFromBundle is supplied by the caller. It fetches a pre-key
// bundle for the device and returns the session built from it.
createSessionFromBundle := func(userID string, deviceID uint32) (*record.Session, error) {
    // Fetch the bundle and build the session here.
    return nil, errors.New("not implemented")
}

manager := sesame.NewManager(store, config, createSessionFromBundle,
    sesame.WithLocalIdentity("alice", 1),
)
```

A nil `config` selects `DefaultConfig()`. `WithLocalIdentity` excludes [the local device](engineering.md#the-local-device).

Callbacks must not call back into the same `Manager`. See [concurrency](engineering.md#concurrency).

## Configure

```go
func DefaultConfig() *Config
func (c *Config) Validate() error
```

This configuration has the default values:

```go
config := &sesame.Config{
    MaxSend:             30 * 24 * time.Hour, // 30 days
    MaxRecv:             90 * 24 * time.Hour, // 90 days
    MaxLatency:          14 * 24 * time.Hour, // 14 days
    MaxInactiveSessions: 40,
    MaxSendRetries:      3,
    MaxDevicesPerUser:   20,
    MaxUsers:            1000,
}

if err := config.Validate(); err != nil {
    // handle invalid config
}
```

`NewManager` does not validate the configuration. The rules are in [limits](engineering.md#limits).

## Send

```go
func (m *Manager) PrepForEncrypting(userID string, deviceID uint32, identityKey *identity.Key) (*SessionWrapper, error)
func (m *Manager) Send(userID string, deviceIDs []uint32, plaintext []byte, encrypt EncryptFunc) (map[uint32][]byte, error)
func (m *Manager) SendWithServerLoop(userID string, plaintext []byte, encrypt EncryptFunc, sendToServer SendToServerFunc) (map[uint32][]byte, error)

type EncryptFunc func(session *SessionWrapper, plaintext []byte) ([]byte, error)
type SendToServerFunc func(userID string, messages map[uint32][]byte) (*ServerResponse, error)

type ServerResponse struct {
    Accepted   bool
    UserExists bool
    OldDevices []uint32
    NewDevices map[uint32]*identity.Key
}
```

- `Send` and `SendWithServerLoop` return the ciphertexts keyed by device ID.
- `Send` encrypts for the given devices. `SendWithServerLoop` encrypts for all known devices that are not stale, and sends the result. Both skip the local device.
- The loop does not act on `Accepted`. To fail on a rejection, return an error from the callback.
- In `PrepForEncrypting`, a nil `identityKey` skips the identity key check.
- The manager does not store the session state that the `EncryptFunc` produces. See below.

### Keep the encrypted session

`Send` and `SendWithServerLoop` do not keep the change that encryption makes to the session record. The callback stores it itself, before it returns. The reasons are in [who stores the encrypted session](engineering.md#who-stores-the-encrypted-session).

```go
// recordStore is a store.Session that serves the record of the wrapper and
// keeps what the cipher stores. It shares that record on purpose: if Encrypt
// fails, the callback returns the error and Send restores its snapshot.
type recordStore struct{ rec *record.Session }

func (s *recordStore) LoadSession(*protocol.SignalAddress) (*record.Session, error) { return s.rec, nil }
func (s *recordStore) StoreSession(_ *protocol.SignalAddress, r *record.Session) error {
    s.rec = r
    return nil
}
func (s *recordStore) GetSubDeviceSessions(string) ([]uint32, error)        { return nil, nil }
func (s *recordStore) ContainsSession(*protocol.SignalAddress) (bool, error) { return true, nil }
func (s *recordStore) DeleteSession(*protocol.SignalAddress) error           { return nil }
func (s *recordStore) DeleteAllSessions() error                              { return nil }

encrypt := func(sw *sesame.SessionWrapper, plaintext []byte) ([]byte, error) {
    before, err := sw.Session().Serialize()
    if err != nil {
        return nil, err
    }
    rs := &recordStore{rec: sw.Session()}
    cipher := session.NewCipherFromSessionWithLocalAddress(nil, localAddress, remoteAddress,
        rs, preKeyStore, ser.PreKeySignalMessage, ser.SignalMessage)
    ciphertext, err := cipher.Encrypt(plaintext)
    if err != nil {
        return nil, err
    }

    // Write the new state to the record in the store. Call the store,
    // never the manager, from a callback.
    userRecord, err := sesameStore.LoadUserRecord(userID)
    if err != nil {
        return nil, err
    }
    for _, deviceID := range userRecord.DeviceIDs() {
        active := userRecord.GetDevice(deviceID).ActiveSession()
        if active == nil {
            continue
        }
        stored, err := active.Session().Serialize()
        if err != nil {
            return nil, err
        }
        if bytes.Equal(stored, before) {
            active.Session().SetState(rs.rec.SessionState())
            if err := sesameStore.StoreUserRecord(userID, userRecord); err != nil {
                return nil, err
            }
            return ciphertext.Serialize()
        }
    }
    return nil, errors.New("active session not found")
}
```

`sesameStore` (the store given to `NewManager`), `userID`, the two addresses, `preKeyStore` and `ser` come from the caller. The cipher in this callback has no identity store, so it makes no trust check; call `cipher.SetIdentityStore` to add one.

## Receive

```go
func (m *Manager) Receive(userID string, deviceID uint32, ciphertext []byte, decrypt DecryptFunc) ([]byte, error)
func (m *Manager) ReceiveNewSession(userID string, deviceID uint32, newSession *record.Session, ciphertext []byte, decrypt DecryptFunc) ([]byte, error)

type DecryptFunc func(session *SessionWrapper, ciphertext []byte) ([]byte, error)
```

Use `ReceiveNewSession` for a message that sets up a session. Do not call it for the local device.

After the `DecryptFunc` succeeds, the manager stores the record that holds the wrapper. The callback must therefore change `session.Session()` in place, for example with a cipher over the `recordStore` above. A callback that decrypts with a copy of the session loses the change. On error, the manager stores nothing, and the callback must leave the session unchanged. See [receive](engineering.md#receive).

## Maintain

```go
func (m *Manager) UpdateDeviceList(userID string, currentDevices []uint32) error
func (m *Manager) CleanupExpired() error
```

Call `CleanupExpired` periodically.

## Inspect

```go
func (m *Manager) Config() *Config
func (m *Manager) Store() Store
func (m *Manager) LocalUserID() string
func (m *Manager) LocalDeviceID() uint32
func (m *Manager) SetClock(clock func() time.Time)
```

`SetClock` replaces the source of the current time.

## Implement a store

```go
type Store interface {
    LoadUserRecord(userID string) (*UserRecord, error)
    StoreUserRecord(userID string, record *UserRecord) error
    DeleteUserRecord(userID string)
    ContainsUserRecord(userID string) bool
    AllUserIDs() []string
}

func NewMemoryStore() *MemoryStore
```

A store must meet the [store contract](engineering.md#store-contract). `MemoryStore` is the implementation in this package. It keeps the records in memory.

## Records

A store keeps one `UserRecord` per user. A `UserRecord` holds one `DeviceRecord` per device, and a `DeviceRecord` holds `SessionWrapper` values: one active session and a list of inactive sessions. The manager changes these records. A store implementation uses them to save and load state.

```go
func NewUserRecord(userID string) *UserRecord
func NewUserRecordWithIdentity(userID string, identityKey *identity.Key) *UserRecord
func (u *UserRecord) AddDevice(deviceID uint32, maxDevices int) (*DeviceRecord, error)
func (u *UserRecord) AddDeviceWithIdentity(deviceID uint32, identityKey *identity.Key, maxDevices int) (*DeviceRecord, error)
func (u *UserRecord) GetDevice(deviceID uint32) *DeviceRecord
func (u *UserRecord) RemoveDevice(deviceID uint32)
func (u *UserRecord) DeviceIDs() []uint32
func (u *UserRecord) Devices() map[uint32]*DeviceRecord
func (u *UserRecord) Clone() (*UserRecord, error)

func NewDeviceRecord(deviceID uint32) *DeviceRecord
func NewDeviceRecordWithIdentity(deviceID uint32, identityKey *identity.Key) *DeviceRecord
func (d *DeviceRecord) ActiveSession() *SessionWrapper
func (d *DeviceRecord) InactiveSessions() []*SessionWrapper
func (d *DeviceRecord) InsertSession(session *SessionWrapper, config *Config, now time.Time)
func (d *DeviceRecord) ActivateSession(session *SessionWrapper, config *Config, now time.Time) bool
func (d *DeviceRecord) PromoteInactiveSession(index int, config *Config, now time.Time) bool
func (d *DeviceRecord) DeactivateSession(config *Config)
func (d *DeviceRecord) CleanExpiredSessions(config *Config, now time.Time)
func (d *DeviceRecord) SessionCount() int
func (d *DeviceRecord) Clone() (*DeviceRecord, error)

func NewSessionWrapper(session *record.Session, identityKey *identity.Key, now time.Time) *SessionWrapper
func (sw *SessionWrapper) Session() *record.Session
func (sw *SessionWrapper) IdentityKey() *identity.Key
func (sw *SessionWrapper) HasIdentityKeyChanged(other *identity.Key) bool
func (sw *SessionWrapper) CreatedAt() time.Time
func (sw *SessionWrapper) LastSend() time.Time
func (sw *SessionWrapper) LastReceive() time.Time
func (sw *SessionWrapper) RecordSend(now time.Time)
func (sw *SessionWrapper) RecordReceive(now time.Time)
func (sw *SessionWrapper) IsSendExpired(config *Config, now time.Time) bool
func (sw *SessionWrapper) IsRecvExpired(config *Config, now time.Time) bool
func (sw *SessionWrapper) Clone() (*SessionWrapper, error)
```

- `AddDevice` returns the existing record when the device is already present. It returns `ErrMaxDevicesExceeded` when the user already has `maxDevices` devices. A `maxDevices` of zero or less sets no limit.
- `UserRecord` and `DeviceRecord` also have `UserID` or `DeviceID`, `IdentityKey`, `SetIdentityKey`, `IsStale`, `StaledAt`, `MarkStale`, `ClearStale`, `IsStaleExpired` and `IsEmpty`. `UserRecord` has `RemoveStaleDevices`. `DeviceRecord` has `IsExpired`.
- `Clone` makes a deep copy, including a copy of each session.
- `HasIdentityKeyChanged` returns false when either key is nil.

## Constants and errors

```go
const (
    DefaultMaxSend             = 30 * 24 * time.Hour
    DefaultMaxRecv             = 90 * 24 * time.Hour
    DefaultMaxLatency          = 14 * 24 * time.Hour
    DefaultMaxInactiveSessions = 40
    DefaultMaxSendRetries      = 3
    DefaultMaxDevicesPerUser   = 20
    DefaultMaxUsers            = 1000
)

type SesameError struct {
    Kind    ErrorKind
    Message string
    Cause   error
}

type RestoreError struct {
    OriginalErr error
    RestoreErr  error
}
```

- Each sentinel error, such as `ErrNoActiveSession`, is a `*SesameError` with its own `ErrorKind`. `errors.Is` matches a `*SesameError` by its `Kind`, and `Unwrap` returns `Cause`.
- `RestoreError` reports a failed operation whose restore also failed. Find it with `errors.As`. `errors.Is` does not match it to `ErrRestoreFailed`. `Unwrap` returns `OriginalErr`.
- The `New...Error` functions, such as `NewNoActiveSessionError(userID, deviceID)`, build a `*SesameError` of one kind with a message.
- `ErrNoUserRecord`, `ErrNoDeviceRecord`, `ErrSessionExpired`, `ErrStaleDevice`, `ErrStaleUser` and `ErrMaxLatencyExceeded` exist, but the manager does not return them. The errors that the manager returns are in [errors](engineering.md#errors).
