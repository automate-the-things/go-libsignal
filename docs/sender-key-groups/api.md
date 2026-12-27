# Sender key groups: API

> **Status: NORMATIVE** · Scope: go-libsignal · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

This is the Go API that a program embeds. The types are in `pkg/groups` and its subpackages. The message types and `SenderKeyName` are in `pkg/protocol`.

## Constructors

```go
func NewGroupSessionBuilder(senderKeyStore store.SenderKey, serializer *serialize.Serializer) *SessionBuilder
func NewGroupCipher(builder *SessionBuilder, senderKeyID *protocol.SenderKeyName, senderKeyStore store.SenderKey) *GroupCipher
```

## Session builder

```go
func (b *SessionBuilder) Create(distributionID [16]byte, senderKeyName *protocol.SenderKeyName) (*protocol.SenderKeyDistributionMessage, error)
func (b *SessionBuilder) Process(senderKeyName *protocol.SenderKeyName, msg *protocol.SenderKeyDistributionMessage) error
```

`Create` makes new keys only when the store has no record for the name. If there is a record, it returns a message for the current state of that record.

Call `Release()` on the message from `Create` after you serialize and send it. Also call it on a message from `protocol.NewSenderKeyDistributionMessageFromBytes` after `Process`. `Process` does not keep the message.

## Cipher

```go
func (c *GroupCipher) Encrypt(distributionID [16]byte, plaintext []byte) (protocol.CiphertextMessage, error)
func (c *GroupCipher) Decrypt(senderKeyMessage *protocol.SenderKeyMessage) ([]byte, error)
```

`Encrypt` returns a `*protocol.SenderKeyMessage`. Its `SignedSerialize()` gives the bytes to send. Its `Serialize()` gives the bytes without the signature.

## Distribution ID

```go
func DistributionIDToGroupID(id [16]byte) string
```

It returns the lowercase, hyphenated UUID string. `Decrypt` uses this string as the group ID when it loads and stores the record. It takes only the sender address from the `SenderKeyName` of the cipher. Use the same string in the `SenderKeyName` that you pass to `Process`.

## Store interface

The caller implements this interface, from `pkg/groups/state/store/SenderKeyStore.go`:

```go
type SenderKey interface {
    StoreSenderKey(senderKeyName *protocol.SenderKeyName, keyRecord *record.SenderKey) error
    LoadSenderKey(senderKeyName *protocol.SenderKeyName) (*record.SenderKey, error)
}
```

Both methods return an error, like the `SenderKeyStore` trait in the Rust reference. `LoadSenderKey` returns nil and no error when there is no record. It returns a record that the store does not keep, and `StoreSenderKey` keeps its own copy. See [persistence](engineering.md#persistence).

## Records

A store saves and loads records with these functions, from `pkg/groups/state/record`:

```go
func NewSenderKey(serializer SenderKeySerializer, stateSerializer SenderKeyStateSerializer) *SenderKey
func NewSenderKeyFromBytes(serialized []byte, serializer SenderKeySerializer,
    stateSerializer SenderKeyStateSerializer) (*SenderKey, error)
func NewSenderKeyFromStruct(structure *SenderKeyStructure, serializer SenderKeySerializer,
    stateSerializer SenderKeyStateSerializer) (*SenderKey, error)

func (k *SenderKey) Serialize() ([]byte, error)
func (k *SenderKey) IsEmpty() bool
func (k *SenderKey) SenderKeyState() (*SenderKeyState, error)
func (k *SenderKey) GetSenderKeyStateByID(keyID uint32) (*SenderKeyState, error)
func (k *SenderKey) AddSenderKeyState(messageVersion uint32, id uint32, iteration uint32,
    chainKey []byte, signatureKey ecc.ECPublicKeyable)
func (k *SenderKey) SetSenderKeyState(messageVersion uint32, id uint32, iteration uint32,
    chainKey []byte, signatureKey *ecc.ECKeyPair)
```

The result of `Serialize` contains secret keys. `SenderKeyState()` returns the newest state. `AddSenderKeyState` adds a state and keeps the others. `SetSenderKeyState` replaces all the states. Both copy the chain key, so the caller wipes its own copy.

The builder and the cipher also use these types:

- `record.SenderKeyState`: one chain of a record. The constructors are `NewSenderKeyState`, `NewSenderKeyStateFromPublicKey`, `NewSenderKeyStateFromBytes` and `NewSenderKeyStateFromStructure`. `SigningKey()` and `SenderChainKey()` return the state's own objects, not copies. The caller of `RemoveSenderMessageKey` owns the key that it returns.
- `ratchet.SenderChainKey`: a chain key and its iteration. The constructors are `NewSenderChainKey` and `NewSenderChainKeyFromStruct`. `Next()` returns the next chain key and `SenderMessageKey()` returns the message key. The caller wipes the bytes from `Seed()` and calls `Destroy()` on the result of `SeedSecret()`.
- `ratchet.SenderMessageKey`: the IV, the cipher key and the seed of one message. The constructors are `NewSenderMessageKey` and `NewSenderMessageKeyFromStruct`. `Iv()`, `CipherKey()` and `Seed()` return copies that the caller wipes.

`SenderChainKey` and `SenderMessageKey` have `Zeroize()`. Each type has a `...Structure` type for serialization, and that type also has `Zeroize()`. `ratchet.NewStructFromSenderChainKey` and `ratchet.NewStructFromSenderMessageKey` return a structure that the caller must zeroize. `ratchet.KdfInfo` is the HKDF info string, `WhisperGroup`.

`record.SenderKeySerializer` and `record.SenderKeyStateSerializer` are the serializer interfaces. `serialize.Serializer` has one of each, in the fields `SenderKeyRecord` and `SenderKeyState`.

## Errors

The errors are listed in [engineering.md](engineering.md#errors).
