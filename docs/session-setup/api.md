# Session setup: API

> **Status: NORMATIVE** · Scope: go-libsignal · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

This is the Go API of `session.Builder` in `pkg/session` and of PQXDH in `pkg/ratchet`. The behavior is in [engineering.md](engineering.md).

## Create a builder

```go
func NewBuilder(sessionStore store.Session, preKeyStore store.PreKey, signedStore store.SignedPreKey,
    identityStore store.IdentityKey, remoteAddress *protocol.SignalAddress, serializer *serialize.Serializer) *Builder
func NewBuilderWithKyber(sessionStore store.Session, preKeyStore store.PreKey, signedStore store.SignedPreKey,
    identityStore store.IdentityKey, kyberStore store.KyberPreKey, remoteAddress *protocol.SignalAddress,
    serializer *serialize.Serializer) *Builder
func NewBuilderFromSignal(signalStore store.SignalProtocol, remoteAddress *protocol.SignalAddress,
    serializer *serialize.Serializer) *Builder
```

- `NewBuilderFromSignal` takes one store that implements all [store interfaces](../state-and-stores/api.md#store-interfaces).
- `NewBuilderWithKyber` takes the stores one by one, including the Kyber store that the receiver side needs.
- `NewBuilder` has no Kyber store. The builder can process a bundle, but a new session from an incoming message fails with `ratchet.ErrMissingKyberPreKey`.

A builder is for one remote address.

## Set up a session as the sender

```go
func (b *Builder) ProcessBundle(preKey *prekey.Bundle) error
```

After this call, the session is stored and the [session cipher](../session-cipher/api.md) can encrypt.

```go
builder := session.NewBuilderFromSignal(signalStore, bobAddress, serializer)
if err := builder.ProcessBundle(bobBundle); err != nil {
    return err
}
```

## Set up a session as the receiver

Most callers use [`Cipher.DecryptPreKeyMessage`](../session-cipher/api.md#decrypt), which sets up the session, decrypts and commits. Use `Process` only to control the commit:

```go
func (b *Builder) Process(message *protocol.PreKeySignalMessage) (*DeferredActions, error)
func (d *DeferredActions) Complete() error

type DeferredActions struct {
    SessionRecord    *record.Session
    UnsignedPreKeyID *optional.Uint32
    KyberPreKeyID    *optional.Uint32
    TheirIdentityKey *identity.Key
    // unexported fields
}
```

Decrypt the inner message, and call `Complete` only if that succeeds. See [deferred actions](engineering.md#deferred-actions).

`Process` calls `LoadPreKey` for every new session. For a message without a one-time pre-key ID it asks for ID 0, and no store answer makes that setup succeed. Publish bundles with a one-time pre-key. See [the one-time pre-key lookup](engineering.md#the-one-time-pre-key-lookup).

## Key agreement

The builder calls these functions. Most callers do not need them.

```go
func CalculateSenderSession(parameters *SenderParameters) (*session.KeyPair, *kem.Ciphertext, error)
func CalculateReceiverSession(parameters *ReceiverParameters) (*session.KeyPair, error)

func NewSenderParameters(ourIdentityKey *identity.KeyPair, ourBaseKey *ecc.ECKeyPair,
    theirIdentityKey *identity.Key, theirSignedPreKey ecc.ECPublicKeyable,
    theirRatchetKey ecc.ECPublicKeyable, theirOneTimePreKey ecc.ECPublicKeyable) *SenderParameters
func NewReceiverParameters(ourIdentityKey *identity.KeyPair, ourSignedPreKey *ecc.ECKeyPair,
    ourOneTimePreKey *ecc.ECKeyPair, ourRatchetKey *ecc.ECKeyPair,
    theirBaseKey ecc.ECPublicKeyable, theirIdentityKey *identity.Key) *ReceiverParameters
```

The constructors do not take the Kyber input. Set it with `SetTheirKyberPreKey` on the sender, and with `SetOurKyberPreKeyPair` and `SetTheirKyberCiphertext` on the receiver. `NewEmptySenderParameters` and `NewEmptyReceiverParameters` return empty values to fill with setters.

Every parameter has a getter and a setter. The setter has the prefix `Set`.

Here `session.KeyPair` is the type in `pkg/keys/session`. The caller owns the returned key pair and must erase it:

- `KeyPair.Zeroize()` destroys only `InitialPQRKey`.
- `RootKey` and `ChainKey` hold a `*root.Key` and a `*chain.Key`. Each has its own `Zeroize()`.

The functions do not erase the private keys in the parameters. The caller erases the base key with `ZeroizePrivateKey()` and destroys the Kyber key pair with `Destroy()`.

The errors `ErrMissingKyberPreKey`, `ErrMissingKyberCiphertext`, `ErrNonCanonicalBaseKey` and `ErrNilBaseKey` are sentinels for `errors.Is`. Each has a type with the same name and the suffix `Error`, for `errors.As`.

## Legacy key agreement

These functions need the build tag `legacy_x3dh`. The builder does not call them. See [legacy X3DH](engineering.md#legacy-x3dh).

```go
func CalculateSymmetricSession(parameters *SymmetricParameters) (*session.KeyPair, error)
func CalculateLegacySenderSession(parameters *SenderParameters) (*session.KeyPair, error)
func CalculateLegacyReceiverSession(parameters *ReceiverParameters) (*session.KeyPair, error)
```

They use no Kyber input, and the returned key pair has no `InitialPQRKey`. `SymmetricParameters` is a struct with exported fields, and is part of every build.
