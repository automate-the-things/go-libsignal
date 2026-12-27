# Session facade: API

> **Status: NORMATIVE** · Scope: go-libsignal · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

This is the Go API of `pkg/sessionmanagement`. The overview is in [architecture.md](architecture.md).

The remote address comes before the local address. The constructors of `session.Cipher` have the opposite order.

Each function takes the stores one by one. A `store.SignalProtocol` value fits each store parameter.

## Encrypt

```go
func MessageEncrypt(
    plaintext []byte,
    remoteAddress, localAddress *protocol.SignalAddress,
    sessionStore store.Session,
    identityStore store.IdentityKey,
    serializer *serialize.Serializer,
) (protocol.CiphertextMessage, error)
```

The session must exist. Set it up with [`Builder.ProcessBundle`](../session-setup/api.md#set-up-a-session-as-the-sender).

```go
ciphertext, err := sessionmanagement.MessageEncrypt(
    []byte("hello"), bobAddress, aliceAddress, signalStore, signalStore, serializer)
```

## Decrypt any message

```go
func MessageDecrypt(
    ciphertext protocol.CiphertextMessage,
    remoteAddress, localAddress *protocol.SignalAddress,
    sessionStore store.Session,
    identityStore store.IdentityKey,
    preKeyStore store.PreKey,
    signedPreKeyStore store.SignedPreKey,
    kyberPreKeyStore store.KyberPreKey,
    serializer *serialize.Serializer,
) ([]byte, error)
```

It accepts a `*protocol.SignalMessage` or a `*protocol.PreKeySignalMessage`. Anything else gives an `*InvalidCiphertextTypeError`.

## Decrypt a known type

```go
func MessageDecryptSignal(
    ciphertext *protocol.SignalMessage,
    remoteAddress, localAddress *protocol.SignalAddress,
    sessionStore store.Session,
    identityStore store.IdentityKey,
    serializer *serialize.Serializer,
) ([]byte, error)

func MessageDecryptPreKey(
    ciphertext *protocol.PreKeySignalMessage,
    remoteAddress, localAddress *protocol.SignalAddress,
    sessionStore store.Session,
    identityStore store.IdentityKey,
    preKeyStore store.PreKey,
    signedPreKeyStore store.SignedPreKey,
    kyberPreKeyStore store.KyberPreKey,
    serializer *serialize.Serializer,
) ([]byte, error)
```

`MessageDecryptPreKey` commits its side effects once, on success. The caller has nothing to commit.

## Errors

```go
type InvalidCiphertextTypeError struct {
    Kind string
}
```

`Kind` names the type that the caller passed: `SenderKeyMessage`, `SenderKeyDistributionMessage`, `PlaintextContent` or `unknown`. It is empty when the caller passed nil. There is no sentinel, so match this error with `errors.As`:

```go
var typeErr *sessionmanagement.InvalidCiphertextTypeError
if errors.As(err, &typeErr) {
    // typeErr.Kind is not supported here
}
```

All other errors come unchanged from the [session cipher](../session-cipher/engineering.md#errors), [session setup](../session-setup/engineering.md#errors) and your stores. A decrypt function also returns `protocol.ErrAddressMismatch`.

## Tests

The tests are next to the code in `pkg/sessionmanagement/*_test.go`.
