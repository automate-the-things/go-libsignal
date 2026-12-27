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
    // ...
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

## Receive

```go
func (m *Manager) Receive(userID string, deviceID uint32, ciphertext []byte, decrypt DecryptFunc) ([]byte, error)
func (m *Manager) ReceiveNewSession(userID string, deviceID uint32, newSession *record.Session, ciphertext []byte, decrypt DecryptFunc) ([]byte, error)

type DecryptFunc func(session *SessionWrapper, ciphertext []byte) ([]byte, error)
```

Use `ReceiveNewSession` for a message that sets up a session. Do not call it for the local device.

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
