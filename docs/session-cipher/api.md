# Session cipher: API

> **Status: NORMATIVE** · Scope: go-libsignal · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

This is the Go API of `session.Cipher` in `pkg/session`, and of the ratchet keys below it. The behavior is in [engineering.md](engineering.md). For a smaller API, see the [session facade](../session-facade/api.md).

## Create a cipher

```go
func NewCipherWithLocalAddress(builder *Builder, localAddress, remoteAddress *protocol.SignalAddress) *Cipher
func NewCipherWithIdentityAndLocalAddress(builder *Builder, localAddress, remoteAddress *protocol.SignalAddress,
    identityStore store.IdentityKey) *Cipher
func NewCipherFromSessionWithLocalAddress(sess *record.Session, localAddress, remoteAddress *protocol.SignalAddress,
    sessionStore store.Session, preKeyStore store.PreKey,
    preKeyMessageSerializer protocol.PreKeySignalMessageSerializer,
    signalMessageSerializer protocol.SignalMessageSerializer) *Cipher
func (d *Cipher) SetIdentityStore(s store.IdentityKey)
```

- `NewCipherWithLocalAddress` is the usual constructor. It takes its stores, including the identity store, from the [builder](../session-setup/api.md#create-a-builder).
- `NewCipherWithIdentityAndLocalAddress` uses the given identity store instead of the one from the builder.
- `NewCipherFromSessionWithLocalAddress` takes the stores and serializers directly and sets no identity store. Call `SetIdentityStore` to enable the identity trust checks.

Address binding is active when both addresses are canonical service IDs and both device IDs are from 1 to 127. Each `SignalMessage` then carries the sender and recipient addresses. If a message carries addresses, decryption fails with `protocol.ErrAddressMismatch` when they do not match those of the cipher, or when the addresses of the cipher do not meet these conditions. A received message that carries no addresses is accepted after the MAC check, for compatibility with senders that do not bind addresses. See [engineering](engineering.md#one-state) for how to refuse it. A cipher without a local address does not compare the addresses in a message.

`NewCipher`, `NewCipherWithIdentity` and `NewCipherFromSession` are deprecated, because they set no local address.

A `Cipher` is not safe for concurrent use. Synchronize access for the same address.

## Encrypt

```go
func (d *Cipher) Encrypt(plaintext []byte) (protocol.CiphertextMessage, error)
```

`Encrypt` needs an established session. If this side set up the session from a bundle, it returns a `PreKeySignalMessage` until the first reply is decrypted. Otherwise it returns a `SignalMessage`.

```go
// Service IDs and device IDs from 1 to 127 turn on address binding.
aliceAddress := protocol.NewSignalAddress("00000000-0000-4000-8000-00000000000a", 1)
bobAddress := protocol.NewSignalAddress("00000000-0000-4000-8000-00000000000b", 1)

cipher := session.NewCipherWithLocalAddress(builder, aliceAddress, bobAddress)
ciphertext, err := cipher.Encrypt([]byte("hello"))
```

## Decrypt

```go
func (d *Cipher) Decrypt(ciphertextMessage *protocol.SignalMessage) ([]byte, error)
func (d *Cipher) DecryptAndGetKey(ciphertextMessage *protocol.SignalMessage) ([]byte, *message.Keys, error)
func (d *Cipher) DecryptPreKeyMessage(builder *Builder, preKeyMessage *protocol.PreKeySignalMessage) ([]byte, *DeferredActions, error)
```

- `Decrypt` needs an established session.
- `DecryptAndGetKey` also returns the message keys. The caller must call `Zeroize()` on them.
- `DecryptPreKeyMessage` sets up the session, decrypts, and commits the side effects on success. Do not call `Complete()` on the returned `DeferredActions` again. With a store that keeps its own copy, the caller calls `Destroy()` on `DeferredActions.SessionRecord` when it is done with it. With a store that keeps the record it receives, that record is the store's. An error from a step after a successful `StoreSession` comes with the `DeferredActions` and a nil plaintext, and the same rule applies to its record; every other error comes with none. See [the store's record](engineering.md#the-stores-record).

## Decrypt without the store

```go
func (d *Cipher) DecryptWithRecord(sessionRecord *record.Session, ciphertext *protocol.SignalMessage) ([]byte, *message.Keys, error)
func (d *Cipher) DecryptWithRecordPreKey(sessionRecord *record.Session, ciphertext *protocol.SignalMessage) ([]byte, *message.Keys, error)
func (d *Cipher) DecryptWithState(sessionState *record.State, ciphertextMessage *protocol.SignalMessage) ([]byte, *message.Keys, error)
func (d *Cipher) DecryptWithKey(ciphertextMessage *protocol.SignalMessage, key *message.Keys) ([]byte, error)
```

These methods do not check identity trust and do not store the record. The caller does both. On success, the methods that take a record or a state change it in memory. The caller must call `Zeroize()` on the returned message keys.

- `DecryptWithRecord` tries the current state first, and then the previous states.
- `DecryptWithRecordPreKey` is for the inner message of a `PreKeySignalMessage`. It tries only the current state.
- `DecryptWithState` tries one state.
- `DecryptWithKey` decrypts a message again with keys that the caller kept from an earlier decryption. It does not verify the MAC. Use it only for a message that was already verified.

## Ratchet keys

The cipher calls these functions. Most callers do not need them.

```go
// pkg/keys/root
func (k *Key) CreateChain(theirRatchetKey ecc.ECPublicKeyable, ourRatchetKey *ecc.ECKeyPair) (*session.KeyPair, error)

// pkg/keys/chain
func (c *Key) NextKey() *Key
func (c *Key) MessageKeys() (*message.Keys, error)
func (c *Key) MessageKeysWithSalt(pqrSalt []byte) (*message.Keys, error)
func (c *Key) MessageKeysWithSeed() (*message.Keys, error)
func DeriveMessageKeysFromSeed(kdfFunc kdf.HKDF, inputKeyMaterial []byte, pqrSalt []byte, index uint32) (*message.Keys, error)
```

`NextKey` destroys the key it is called on. Derive the message keys first. `DeriveMessageKeysFromSeed` consumes its `inputKeyMaterial`.
