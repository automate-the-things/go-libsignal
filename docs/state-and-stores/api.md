# State and stores: API

> **Status: NORMATIVE** · Scope: go-libsignal · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

This is the Go API of `pkg/state/store` and `pkg/state/record`. The behavior is in [engineering.md](engineering.md).

## Store interfaces

An application implements these interfaces from `pkg/state/store`. The rules for each are in [store contracts](engineering.md#store-contracts).

### Session

```go
type Session interface {
    LoadSession(address *protocol.SignalAddress) (*record.Session, error)
    GetSubDeviceSessions(name string) ([]uint32, error)
    StoreSession(remoteAddress *protocol.SignalAddress, record *record.Session) error
    ContainsSession(remoteAddress *protocol.SignalAddress) (bool, error)
    DeleteSession(remoteAddress *protocol.SignalAddress) error
    DeleteAllSessions() error
}
```

### IdentityKey

```go
type IdentityKey interface {
    GetIdentityKeyPair() *identity.KeyPair
    GetLocalRegistrationId() uint32
    SaveIdentity(address *protocol.SignalAddress, identityKey *identity.Key) (IdentityChange, error)
    IsTrustedIdentity(address *protocol.SignalAddress, identityKey *identity.Key, direction Direction) (bool, error)
    GetIdentity(address *protocol.SignalAddress) (*identity.Key, error)
}
```

`Direction` is `DirectionSending` (1) or `DirectionReceiving` (2). `IdentityChange` is `IdentityChangeNewOrUnchanged` (0) or `IdentityChangeReplacedExisting` (1). `IdentityChangeFromChanged(bool)` converts a flag to an `IdentityChange`.

### PreKey

```go
type PreKey interface {
    LoadPreKey(preKeyID uint32) (*record.PreKey, error)
    StorePreKey(preKeyID uint32, preKeyRecord *record.PreKey) error
    ContainsPreKey(preKeyID uint32) (bool, error)
    RemovePreKey(preKeyID uint32) error
}
```

### SignedPreKey

```go
type SignedPreKey interface {
    LoadSignedPreKey(signedPreKeyID uint32) (*record.SignedPreKey, error)
    LoadSignedPreKeys() ([]*record.SignedPreKey, error)
    StoreSignedPreKey(signedPreKeyID uint32, record *record.SignedPreKey) error
    ContainsSignedPreKey(signedPreKeyID uint32) (bool, error)
    RemoveSignedPreKey(signedPreKeyID uint32) error
}
```

### KyberPreKey

```go
type KyberPreKey interface {
    LoadKyberPreKey(kyberPreKeyID uint32) (*record.KyberPreKey, error)
    StoreKyberPreKey(kyberPreKeyID uint32, record *record.KyberPreKey) error
    MarkKyberPreKeyUsed(kyberPreKeyID uint32, signedPreKeyID uint32, baseKey ecc.ECPublicKeyable) error
    ContainsKyberPreKey(kyberPreKeyID uint32) (bool, error)
}
```

### MessageKey

This interface is optional. It is not part of `SignalProtocol`.

```go
type MessageKey interface {
    LoadMessageKey(keyID uint32) *message.Keys
    StoreMessageKey(keyID uint32, key *message.Keys)
    ContainsMessageKey(keyID uint32) bool
    RemoveMessageKey(keyID uint32)
}
```

### SignalProtocol

```go
type SignalProtocol interface {
    IdentityKey
    PreKey
    Session
    SignedPreKey
    KyberPreKey
    store.SenderKey // from pkg/groups/state/store
}
```

It combines the store interfaces. [`session.NewBuilderFromSignal`](../session-setup/api.md#create-a-builder) takes one.

## Session records

```go
func NewSession(serializer SessionSerializer, stateSerializer StateSerializer) *Session
func NewSessionFromBytes(serialized []byte, serializer SessionSerializer, stateSerializer StateSerializer) (*Session, error)
func (r *Session) Serialize() ([]byte, error)
func (r *Session) Copy() (copied *Session, err error)
func (r *Session) IsFresh() bool
func (r *Session) SessionState() *State
func (r *Session) PreviousSessionStates() []*State
func (r *Session) ArchiveCurrentState()
func (r *Session) HasUsableSenderChain(now time.Time, req SessionUsabilityRequirements) (bool, error)
```

A store calls `Serialize` to save a record and `NewSessionFromBytes` to load it. A store that keeps records in memory calls `Copy` on load and on store instead, so that it never hands out the record it keeps. See [store contracts](engineering.md#sessions).

To stop using a session, call `ArchiveCurrentState` and store the record. The archived state can still decrypt messages.

```go
func (s *State) Version() int
func (s *State) RemoteIdentityKey() *identity.Key
func (s *State) LocalIdentityKey() *identity.Key
func (s *State) RemoteRegistrationID() uint32
func (s *State) LocalRegistrationID() uint32
func (s *State) SessionWithSelf() bool
func (s *State) HasUnacknowledgedPreKeyMessage() bool
func (s *State) UnacknowledgedTimestamp() uint64
```

The other methods of `State` are for the session cipher and the builder. `SetSenderChain`, `SetSenderChainKey`, `SetReceiverChainKey`, `SetRootKey` and `AddReceiverChain` keep the object that they get. The setters destroy the object that they replace.

Other constructors and methods of a record:

```go
func NewSessionFromStructure(structure *SessionStructure, serializer SessionSerializer,
    stateSerializer StateSerializer) (*Session, error)
func NewSessionFromState(sessionState *State, serializer SessionSerializer) *Session
func (r *Session) SetState(sessionState *State)

func NewState(serializer StateSerializer) *State
func NewStateFromBytes(serialized []byte, serializer StateSerializer) (*State, error)
func NewStateFromStructure(structure *StateStructure, serializer StateSerializer) (*State, error)

func (r SessionUsabilityRequirements) Contains(flag SessionUsabilityRequirements) bool
```

`NewSessionFromState` and `NewSessionFromStructure` give a record that is not fresh. `SetState` replaces the current state without archiving it.

The cipher and the builder also use these helper types: `Chain` (`NewChain`, `NewChainFromStructure`), `ReceiverChainPair` (`NewReceiverChainPair`), `PendingPreKey` (`NewPendingPreKey`, `NewPendingPreKeyFromStruct`), `PendingKeyExchange` (`NewPendingKeyExchange`, `NewPendingKeyExchangeFromStruct`) and `UnackPreKeyMessageItems` (`NewUnackPreKeyMessageItems`, `NewUnackPreKeyMessageItemsFromStruct`). Each of these except `ReceiverChainPair` has a `...Structure` type for serialization.

## Pre-key records

```go
func NewPreKey(id uint32, keyPair *ecc.ECKeyPair, serializer PreKeySerializer) *PreKey
func NewPreKeyFromBytes(serialized []byte, serializer PreKeySerializer) (*PreKey, error)
func NewPreKeyFromStruct(structure *PreKeyStructure, serializer PreKeySerializer) (*PreKey, error)

func NewSignedPreKey(id uint32, timestamp int64, keyPair *ecc.ECKeyPair,
    sig [64]byte, serializer SignedPreKeySerializer) *SignedPreKey
func NewSignedPreKeyFromBytes(serialized []byte, serializer SignedPreKeySerializer) (*SignedPreKey, error)
func NewSignedPreKeyFromStruct(structure *SignedPreKeyStructure,
    serializer SignedPreKeySerializer) (*SignedPreKey, error)

func NewKyberPreKey(id uint32, timestamp int64, keyPair *kem.GuardedKeyPair, signature []byte,
    serializer KyberPreKeySerializer) *KyberPreKey
func NewKyberPreKeyFromStructure(structure KyberPreKeyStructure, serializer KyberPreKeySerializer) (*KyberPreKey, error)
func (k *KyberPreKey) GuardedKeyPair() (*kem.GuardedKeyPair, error)
func (k *KyberPreKey) Destroy()
```

Each record has `ID` and `Serialize`. `PreKey.ID()` returns `*optional.Uint32`; the other two return `uint32`. `KeyPair()` of `PreKey` and `SignedPreKey` returns the record's own key pair, not a copy. `KyberPreKey` also has `PublicKey()` and `Signature()`. `SignedPreKey` and `KyberPreKey` also implement `GenericSignedPreKey`, which has `ID`, `Timestamp`, `SignatureBytes`, `SerializedPublicKey` and `Serialize`.

`Timestamp` returns the value given to the constructor, unchanged. The records do not convert or check it. `keyhelper.GenerateSignedPreKey` and `keyhelper.GenerateKyberPreKey` set it to `time.Now().Unix()`, which is seconds since the Unix epoch.

`NewKyberPreKey` takes ownership of the key pair and copies the signature. The caller of `GuardedKeyPair` must call `Destroy()` on the result.

## Structures

A serializer converts between bytes and these types:

```go
type PreKeyStructure struct {
    ID         uint32
    PublicKey  []byte
    PrivateKey secret.Secret
}

type SignedPreKeyStructure struct {
    ID         uint32
    PublicKey  []byte
    PrivateKey secret.Secret
    Signature  []byte
    Timestamp  int64
}
```

`KyberPreKeyStructure` has the same five fields as `SignedPreKeyStructure`. Its public key includes the type prefix. Each structure has `Zeroize()`, which destroys the private key.

## Store errors

```go
func NewErrLastResortReplay(kyberPreKeyID, signedPreKeyID uint32, baseKey []byte) *ErrLastResortReplay
```

A Kyber pre-key store returns this from `MarkKyberPreKeyUsed`. The other error types are in [engineering.md](engineering.md#errors).
