# Sender key groups: API

> **Status: NORMATIVE** · Scope: go-libsignal · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

This is the Go API that a program embeds. The types are in `pkg/groups` and its subpackages.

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

Call `Release()` on the message from `Create` after you serialize and send it.

## Cipher

```go
func (c *GroupCipher) Encrypt(distributionID [16]byte, plaintext []byte) (protocol.CiphertextMessage, error)
func (c *GroupCipher) Decrypt(senderKeyMessage *protocol.SenderKeyMessage) ([]byte, error)
```

## Distribution ID

```go
func DistributionIDToGroupID(id [16]byte) string
```

It returns the lowercase, hyphenated UUID string. `Decrypt` uses this string as the group ID when it loads the record. Use the same string in the `SenderKeyName` that you pass to `Process`.

## Store interface

The caller implements this interface, from `pkg/groups/state/store/SenderKeyStore.go`:

```go
type SenderKey interface {
    StoreSenderKey(senderKeyName *protocol.SenderKeyName, keyRecord *record.SenderKey) error
    LoadSenderKey(senderKeyName *protocol.SenderKeyName) (*record.SenderKey, error)
}
```

Both methods return an error, like the `SenderKeyStore` trait in the Rust reference. `LoadSenderKey` returns nil and no error when there is no record. It returns a record that the store does not keep, and `StoreSenderKey` keeps its own copy. See [persistence](engineering.md#persistence).

The errors are listed in [engineering.md](engineering.md#errors).
