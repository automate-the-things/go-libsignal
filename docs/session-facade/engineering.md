# Session facade: engineering

> **Status: NORMATIVE** · Scope: go-libsignal · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

The overview is in [architecture.md](architecture.md). The Go API is in [api.md](api.md). The code is in `pkg/sessionmanagement`.

## Contracts

The facade holds no state. Each call builds a new `session.Cipher` from its parameters, sets the identity store on it, and makes one cipher call.

The caller must meet these conditions. The facade does not check them.

- Every store and the serializer are non-nil. This includes the Kyber pre-key store.
- The remote address is non-nil. The local address can be nil, which turns off [address binding](#address-binding).
- For `MessageEncrypt`, the session store has a session for the remote address.
- For `MessageDecryptPreKey`, `LoadSession` returns a new record from `record.NewSession` when the remote address has no session. The interface text permits a nil record, but the builder does not accept it.
- `LoadSession` returns a record that the call can change. A store in memory must return a copy. Otherwise, a failed call can change the stored record.

## Address binding

`effectiveLocalAddress` passes the local address to the cipher only when `protocol.IsCanonicalServiceIdAddress` is true for both addresses. Otherwise, it passes nil.

| Local address | Remote address | Address binding |
|---|---|---|
| service ID | service ID | on |
| service ID | phone number | off |
| phone number | service ID | off |
| phone number | phone number | off |
| nil | any | off |

A service ID name is a bare UUID, `PNI:` and a UUID, or `ACI:` and a UUID.

With binding on, the sender puts both addresses in the message when both device IDs are 1 to 127 (otherwise it adds none), and the receiver checks the addresses that a message carries. With binding off, the sender adds no addresses, and the receiver checks only the MAC. The format and the rule for a message without addresses are in [message types](../message-types/engineering.md#address-binding).

Each party decides from its own parameters. Use service IDs on both sides to get the check.

## Encrypt

`MessageEncrypt` calls `Encrypt` of the cipher. The cipher loads the session, advances the sending chain, checks trust in the remote identity, saves the identity, and stores the session. If the trust check fails, the cipher does not store the session and returns no ciphertext.

The result is a `*protocol.PreKeySignalMessage` until the remote party answers. After that, it is a `*protocol.SignalMessage`. The steps are in [session cipher](../session-cipher/engineering.md#encrypt).

## Decrypt

`MessageDecrypt` selects the function from the Go type of the ciphertext:

| Type | Result |
|---|---|
| `*protocol.SignalMessage` | calls `MessageDecryptSignal` |
| `*protocol.PreKeySignalMessage` | calls `MessageDecryptPreKey` |
| any other type, or nil | `*InvalidCiphertextTypeError` |

It rejects a type before it reads a store. A nil pointer of one of the two accepted types is not caught, so check the pointer before the call.

`MessageDecryptSignal` decrypts, checks trust, saves the identity, and stores the session, in this order. The caller gets the plaintext only when all four succeed.

`MessageDecryptPreKey` makes a builder with `session.NewBuilderWithKyber` and calls `DecryptPreKeyMessage` of the cipher. The trust check is before the decryption.

### Commit once

`DecryptPreKeyMessage` commits its own [deferred actions](../session-setup/engineering.md#deferred-actions). The facade does not call `Complete` again. On success, each of these store calls occurs at most once, in this order:

1. `StoreSession`
2. `SaveIdentity`
3. `MarkKyberPreKeyUsed`
4. `RemovePreKey`

The facade commits nothing when the decryption fails. The commit is not atomic. If one call fails, the calls before it stay in effect, and the caller gets the error and no plaintext.

`MessageDecryptPreKey` does not return the `DeferredActions`, so the caller never gets the session record passed to `StoreSession`, on success or on error. The session store must keep the record `StoreSession` receives as its own entry, hand out copies from `LoadSession`, and call `Destroy()` on the entry it replaces. A store that copies in `StoreSession` cannot get the passed record back through this function, so that record's guarded memory stays in use until the process ends. See [store contracts](../state-and-stores/engineering.md#sessions).

## Post-quantum protection

The facade adds no post-quantum step of its own. Its sessions have what `session.Builder` gives them:

- Session setup uses [PQXDH](../session-setup/engineering.md#pqxdh).
- Each session starts an SPQR state with `spqr.InitialState`, which attaches no [ML-KEM Braid](../mlkem-braid/architecture.md).

No parameter of the facade attaches a Braid. Without a Braid, SPQR adds no new post-quantum secret after setup. These sessions have no post-quantum post-compromise security. See [with and without a Braid](../spqr/architecture.md#with-and-without-a-braid).

## Limits

The facade has no limits of its own. The [limits of the session cipher](../session-cipher/engineering.md#limits) apply to each call.

## Concurrency

The facade takes no locks. Each call loads the session, changes it and stores it. Two calls for the same remote address at the same time can overwrite the result of each other.

Run one call at a time for each remote address. This includes encryption and decryption together. Calls for different remote addresses can run at the same time if the stores are safe for concurrent use.

## Errors

The facade makes one error, `*InvalidCiphertextTypeError`. It returns all other errors unchanged, so `errors.Is` and `errors.As` work on them.

| Error | From | Condition |
|---|---|---|
| `*InvalidCiphertextTypeError` | `MessageDecrypt` | the ciphertext is nil or has a type that is not for a session |
| `session.ErrNoSession` | `MessageDecryptSignal` | there is no session for the remote address |
| `session.ErrUntrustedIdentity` | encrypt and both decrypt functions | the identity store does not trust the remote identity |
| `session.ErrNoValidSessions` | both decrypt functions | no session state decrypts the message |
| `session.ErrDuplicateMessage` | both decrypt functions | the message key was used before |
| `session.ErrStaleSession` | `MessageEncrypt` | the session was not acknowledged for too long |
| `protocol.ErrAddressMismatch` | both decrypt functions | the addresses in the message are not the addresses of the call |

An address mismatch or a duplicate message ends the call. The cipher does not try previous session states after it.

The full lists are in [session cipher](../session-cipher/engineering.md#errors), [session setup](../session-setup/engineering.md#errors) and [message types](../message-types/engineering.md#errors). Errors from a store come through too.

## Tests

The unit tests are next to the code. The tests that run a session use X25519 keys and stores in memory. They have the build tag `!fips140only`.

| File | Covers |
|---|---|
| `pkg/sessionmanagement/internal_test.go` | the choice of the local address for each kind of name, and the `Kind` text for nil, an unknown type and `PlaintextContent` |
| `pkg/sessionmanagement/sessionmanagement_test.go` | the error text, and the rejection of nil and `PlaintextContent` |
| `pkg/sessionmanagement/sessionmanagement_coverage_test.go` | round trips, dispatch, rejection of sender key messages, one commit, a store that fails, and address binding |
| `tests/sessionmanagement_facade_test.go` | a round trip from a pre-key bundle, and the rejection of other types |
| `tests/sessionmanagement_stress_test.go` | 1000 messages in one session |

These tests hold the main invariants:

- `TestMessageDecryptPreKey_NoDoubleCommit` uses a Kyber store that counts calls. It fails if the pre-key is marked as used more than once.
- `TestMessageDecryptPreKey_DeferredCompleteError` uses a Kyber store that fails. It checks that the call returns an error.
- `TestMessageDecryptSignal_MismatchedLocalAddress` checks that the error is `protocol.ErrAddressMismatch`.
- The `TestBackCompat_` tests cover phone numbers, mixed names, `ACI:` and `PNI:` names, and a mismatch between UUID names.

The facade tests do not cover an identity that is not trusted. The trust check itself is in the [session cipher](../session-cipher/engineering.md#identity-trust-checks).
