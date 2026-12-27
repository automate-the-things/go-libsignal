# Design Patterns

> **Status: REFERENCE** · Last verified: 2026-12-27
> As-built description of go-libsignal code owned by this repository.

This document covers the major design patterns used throughout go-libsignal.

## Guarded Keys with go-enclave

The guarded key types store private key material in mlock'd, guard-page-protected memory via the `github.com/jeremyhahn/go-enclave` library. go-enclave prevents keys from being paged to swap, places guard pages around buffers to catch overflows, adds a canary to detect corruption, and zeroizes memory on destruction. Material is held as plaintext in locked memory; there is no at-rest encryption in this layer.

### The secret Package

`pkg/util/crypto/secret` wraps go-enclave's locked-memory buffer in two types:

- `secret.Secret` -- variable-length guarded buffer for KEM secret keys and other non-32-byte secrets
- `secret.Secret32` -- fixed 32-byte specialization for EC private keys, chain keys, root keys, shared secrets, and HMAC keys

Both types provide:

- `WithBytes(fn func([]byte) error) error` -- lends `fn` a view of the guarded memory; `Secret32` also has `WithArray(fn func(*[32]byte) error) error` for APIs that take a `*[32]byte`
- `Destroy()` -- zeroizes and frees the buffer (idempotent)
- `Clone()` -- deep copy into new guarded memory
- `EqualTo()` -- constant-time comparison

Neither type has a method that returns the raw key bytes. `Secret` implements `json.Marshaler`, and that output contains the plaintext in base64, so protect and wipe it. The borrowed view is valid only while the callback runs. It must not escape or be retained: a value that must outlive the callback is copied inside it and wiped by the caller. The callback must not call back into the same secret. `WithBytes` and `WithArray` return the callback's error, or the enclave's error if the borrow fails; a destroyed secret returns `ErrSecretDestroyed` without calling the callback. A `Secret` with no material calls it with a nil slice. See [Protected memory](../protected-memory/engineering.md#rules-for-a-borrow) for the full contract.

`secret.New` and `secret.NewRandom` return frozen, read-only secrets (write attempts segfault); `secret.NewEmpty` returns a writable buffer for in-place fill, and `Clone` returns a writable copy.

### Move Semantics

`secret.New(data)` zeroizes the source slice when moving data into guarded memory. After calling `New`, the caller's original slice contains zeros. If the caller needs to retain the data, they must copy it first. `secret.NewSecret32FromSlice` wipes a 32-byte source slice in the same way. A slice of any other length is rejected with a `*secret.Error`.

`secret.NewSecret32` takes a `[32]byte` by value, so it can wipe only its own copy. The caller wipes the original array.

```go
// sourceSlice is zeroized after this call
s, err := secret.New(sourceSlice)
```

To keep `sourceSlice`, pass a copy instead:

```go
tmp := make([]byte, len(sourceSlice))
copy(tmp, sourceSlice)
s, err := secret.New(tmp)
```

### Guarded Key Types

The `ecc` and `kem` packages build on `secret.Secret32` and `secret.Secret`:

**`ecc.GuardedECPrivateKey`** wraps a `secret.Secret32` and implements:
- `ECPrivateKeyable` -- backward compatibility with the original key interface; its `Serialize` returns a copy of the raw private key, which the caller wipes
- `keyops.Signer` -- XEdDSA signing without exposing raw bytes
- `keyops.VRFSigner` -- VXEdDSA for key transparency
- `keyops.KeyAgreement` -- X25519 DH returning a guarded `Secret32`
- `keyops.PrivateKey` -- composite of Signer + KeyAgreement

**`kem.GuardedSecretKey`** wraps a `secret.Secret` and implements:
- `keyops.Decapsulator` -- KEM decapsulation returning a guarded `Secret32`

Its `Data` method returns a copy of the raw secret key, which the caller wipes.

**`kem.GuardedSharedSecret`** wraps a `secret.Secret32` for KEM shared secrets.

### Key Pair Generation

`ecc.GenerateGuardedKeyPair()` generates a Curve25519 key pair and returns the private key in guarded memory:

1. Generate 32 random bytes in a local array
2. Apply Curve25519 clamping
3. Derive public key via `ScalarBaseMult`
4. Copy the private key into guarded memory
5. Return a `GuardedECKeyPair` that holds the public key and the guarded private key

### Panic Recovery

Guarded key constructors that allocate return a typed error when the locked-memory allocation fails. `secret.New*` reports the failure directly. A `defer`/`recover` backstop also converts an unexpected panic into the same typed error:

```go
func NewGuardedECPrivateKey(data [32]byte) (k *GuardedECPrivateKey, err error) {
    defer func() {
        if r := recover(); r != nil {
            k = nil
            err = &ErrGuardedKeyAllocation{...}
        }
    }()
    clampCurve25519(&data)
    s, sErr := secret.NewSecret32(data)
    // ...
}
```

## keyops Interfaces

The `pkg/crypto/keyops` package defines interfaces for cryptographic operations, separating the operation (sign, agree, decapsulate) from the backing implementation (software go-enclave, HSM, secure enclave).

| Interface | Methods | Used By |
|---|---|---|
| `keyops.Signer` | `Sign`, `PublicKey`, `Destroy` | EC signing |
| `keyops.VRFSigner` | extends Signer with `VRFSign` | Key transparency |
| `keyops.KeyAgreement` | `Agreement`, `PublicKey`, `Destroy` | X25519 DH |
| `keyops.PrivateKey` | combines Signer + KeyAgreement | EC private keys |
| `keyops.Decapsulator` | `Decapsulate`, `Destroy` | KEM secret keys |
| `keyops.Encapsulator` | `Encapsulate` | KEM public keys (no implementation in this library) |
| `keyops.RSASigner` | extends `crypto.Signer` with `Destroy` | Device transfer certificates |

Software implementations (`ecc.GuardedECPrivateKey`, `kem.GuardedSecretKey`) back the EC and decapsulation interfaces with go-enclave. Hardware implementations can implement the same interfaces, delegating to HSM or secure enclave APIs.

## Snapshot/Restore for Rollback

Decrypt operations are speculative: the ratchet state is advanced before the message is authenticated. If authentication fails, the state must be rolled back. Two patterns handle this.

### Clone-Based Rollback (Session State)

`record.State.Clone()` (`pkg/state/record`) creates a deep copy by serializing and deserializing through the state's serializer. `CommitClone()` moves a successfully modified clone into the original. `DiscardClone()` releases the guarded memory of a clone that is not used:

```go
// In session.Cipher.DecryptWithState:
workingState, err := sessionState.Clone()
// ... advance ratchet on workingState, verify MAC, decrypt ...
// On success:
sessionState.CommitClone(workingState)
// On failure:
workingState.DiscardClone() // original state unchanged
```

### Interface-Based Rollback (Triple Ratchet)

The `pkg/tripleratchet` package defines `ECCipherSnapshotable`:

```go
type ECCipherSnapshotable interface {
    TakeECSnapshot() ([]byte, error)
    RestoreECSnapshot(data []byte) error
}
```

The EC cipher must implement this interface: the constructors return `*ErrInvalidInput` if it does not. For each message that parses, the Triple Ratchet takes a snapshot, attempts the decrypt, and restores on failure. If the restore also fails, `Decrypt` returns `*ErrStateCorrupted`. This prevents a forged message from permanently advancing the receive chain.

### Session-Level Deep Copy

`record.Session.Copy()` creates a deep copy of the entire session record (current state plus all previous states) by cloning each state independently. `session.Builder.Process` and the Sesame session wrapper use it to modify a session without affecting the original record. `session.Cipher.Encrypt` and `session.Builder.ProcessBundle` do not: they change the loaded record itself.

## Typed Errors

The library reports most errors as typed structs or sentinel `var` values. A few places create an error inline with `fmt.Errorf` or `errors.New`, for example to hold a recovered panic value as the cause of a typed error. Callers match errors with `errors.Is` (for sentinels) or `errors.As` (for typed structs).

### Sentinel Errors

For cases where no additional context is needed:

```go
var ErrGuardedKeyDestroyed error = &ErrGuardedKeyDestroyedType{}
var ErrSignFailed error = &ErrSignFailedType{}
```

### Typed Error Structs

For errors that carry context (wrapped causes, operation names, key types):

```go
type ErrGuardedKeyAllocation struct {
    Operation string
    Err       error
}

func (e *ErrGuardedKeyAllocation) Error() string {
    return fmt.Sprintf("ecc: %s failed: %v", e.Operation, e.Err)
}

func (e *ErrGuardedKeyAllocation) Unwrap() error {
    return e.Err
}
```

A typed error struct that holds a cause implements `Unwrap() error`, so that `errors.As` and `errors.Is` can follow the chain. As a rule, an error message must not contain sensitive data (key bytes, plaintext, shared secrets).

### Package-Level Error Files

Most packages declare their errors in an `errors.go` file. Some use other files as well: `pkg/ecc`, for example, declares the errors of the guarded keys in `guarded_errors.go`.

## Store Semantics

The store interfaces (`pkg/state/store`) return records by pointer. They do not say whether the pointer is a copy, so a store should return a record that it does not share. The session layer works in three steps:

1. **Load**: `store.Session.LoadSession(address)` returns a `*record.Session`
2. **Clone/Mutate**: The session cipher clones the state before it decrypts. Session setup from a pre-key message works on a `Copy()` of the loaded record. Encryption and session setup from a bundle change the loaded record in place
3. **Store**: `store.Session.StoreSession(address, session)` persists the final state

The library does not manage locking or transactions. A store must be safe for concurrent use if several goroutines use it. The application must also run one operation at a time for each address, because the library loads, changes and stores a session in separate calls.

## Session State Archival

Sessions maintain a current state and up to 40 previous states (`archivedStatesMaxLength`). When a new session is established on an existing record:

1. The current state's pending pre-key is cleared
2. The current state is prepended to `previousStates`
3. The new state becomes current
4. If `previousStates` exceeds 40, the oldest is dropped

When a message decrypts with a previous state, that state is promoted to current (`PromoteOldSession`). The previous entry is removed first to prevent duplicates, then the promotion follows the same archive flow.

## Constant-Time Base Key Comparison

`Session.HasSessionState()` uses `subtle.ConstantTimeCompare` when comparing sender base keys to prevent timing side channels that could leak session identity information.

## Protocol Versioning

Session states carry a version number (`protocol.CurrentVersion = 4`). Version 3 is `PreKyberVersion`, the version of sessions that predate PQXDH; `pkg/session` does not set up new sessions with it. The derived secrets size is 96 bytes: 32 for root key + 32 for chain key + 32 for initial PQ ratchet key. The X3DH functions behind the `legacy_x3dh` build tag derive only 64 bytes (no PQR key).

## SPQR Version Negotiation

The Sparse Post-Quantum Ratchet uses a two-phase version negotiation:

1. **Pending**: New sessions start with `negotiationPending`. The SPQR sends empty PQR messages and holds the initial PQR key in `authKey`.
2. **Resolved**: On first received message, the negotiation resolves to V0 (PQR disabled, `authKey` discarded) or V1 (PQR enabled, `authKey` used to initialize the epoch chain).

If the configured minimum version is V1, the first `Send` resolves the negotiation to V1 at once.

Only a minimum version of V0 accepts a peer that does not support post-quantum ratcheting. `InitialState` sets the minimum to V1, and `pkg/session` uses it for new sessions. While the negotiation is pending with a minimum of V1, `spqr.Recv` returns `*ErrVersionNegotiationFailed` for an empty PQR message.

## Bounded Deserialization

SPQR applies limits when it loads a serialized state:

- It rejects a state with more than 2000 epoch links (`maxEpochLinks`) with `*ErrProtoChainUnderflow`.
- It keeps at most 2000 skipped message keys (`maxSkippedKeys`) and drops the oldest ones above that.

During use, `Decrypt` drops the oldest skipped key before it stores one above the limit, so the store never holds more than 2000. The cleanup that starts above `trimSize` = 2201 therefore does not run today. A message that is more than `maxJump` = 25000 ahead of the receive counter is rejected with `*ErrMaxJump`. For a session with the own identity, `InitialState` raises that limit to the largest `uint32`.

The protobuf serializer in `pkg/serialize` applies similar limits. It returns `*BoundsExceededError` for a session record with more than 40 previous sessions, a session state with more than 5 receiver chains, a receiver chain with more than 2000 message keys, or a sender key record with more than 5 states.

## Zeroization Strategy

Stack-local copies of key material are usually wiped with `defer`:

```go
var secret [32]byte
defer crypto.ZeroizeArray32(&secret)
```

The compiler keeps the zero-writes of `crypto.Zeroize` because the memory is reachable from outside the function. `runtime.KeepAlive` keeps the buffer reachable until the writes are complete. Variants: `Zeroize([]byte)`, `ZeroizeArray32(*[32]byte)`, `ZeroizeArray64(*[64]byte)`.

For heap-allocated secrets, `secret.Secret.Destroy()` delegates to go-enclave, which zeroizes the locked pages before unmapping them.
