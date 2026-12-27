# Session Cipher and Builder

> **Status: REFERENCE** · Last verified: 2026-12-23
> As-built description of go-libsignal code owned by this repository.

The `session.Cipher` and `session.Builder` types provide the encrypt/decrypt API and PQXDH key agreement for session establishment.

Source files: `pkg/session/SessionCipher.go`, `pkg/session/Session.go`, `pkg/session/errors.go`

## Session Builder

`session.Builder` establishes encrypted sessions. It uses the session, key and identity stores and is constructed per remote address (name and device ID).

### Constructors

```go
func NewBuilder(sessionStore store.Session, preKeyStore store.PreKey, signedStore store.SignedPreKey,
    identityStore store.IdentityKey, remoteAddress *protocol.SignalAddress, serializer *serialize.Serializer) *Builder
func NewBuilderWithKyber(sessionStore store.Session, preKeyStore store.PreKey, signedStore store.SignedPreKey,
    identityStore store.IdentityKey, kyberStore store.KyberPreKey, remoteAddress *protocol.SignalAddress,
    serializer *serialize.Serializer) *Builder
func NewBuilderFromSignal(signalStore store.SignalProtocol, remoteAddress *protocol.SignalAddress,
    serializer *serialize.Serializer) *Builder
```

- `NewBuilder`: constructor without a Kyber store. The builder can process a bundle (sender side), but a new session from an incoming message fails with `ratchet.ErrMissingKyberPreKey`
- `NewBuilderWithKyber`: includes `store.KyberPreKey` for PQXDH, which the receiver side needs
- `NewBuilderFromSignal`: accepts a `store.SignalProtocol` composite that implements all store interfaces

### ProcessBundle (Sender-Side Session Setup)

`Builder.ProcessBundle(preKey *prekey.Bundle) error` establishes a session from a pre-key bundle fetched from the server. This is the sender (Alice) side of PQXDH.

Steps:

1. Verify trust of the remote identity key via `IsTrustedIdentity(address, key, DirectionSending)`.
2. Reject bundles without a signed pre-key, and verify the signed pre-key's signature.
3. Verify the Kyber pre-key signature if present. Reject bundles with a Kyber key but missing signature.
4. Reject bundles missing a Kyber pre-key (PQXDH is mandatory for v4 sessions).
5. Generate an ephemeral base key pair.
6. Call `ratchet.CalculateSenderSession(parameters)` to perform the PQXDH DH agreement and Kyber encapsulation.
7. Zeroize the ephemeral base key's private key immediately after the calculation, whether or not it succeeded.
8. Perform a DH ratchet step to derive the sender chain.
9. Initialize SPQR state from the `InitialPQRKey` with `DirectionA2B`.
10. Store the unacknowledged pre-key message info (including Kyber pre-key ID and ciphertext).
11. Store the session and save the remote identity key.

The session version is set to `protocol.CurrentVersion` (4) since PQXDH is mandatory.

### Process (Receiver-Side Session Setup)

`Builder.Process(message *protocol.PreKeySignalMessage) (*DeferredActions, error)` establishes a session from an incoming `PreKeySignalMessage`. This is the receiver (Bob) side of PQXDH.

The return value is a `DeferredActions` struct. The caller must decrypt the inner `SignalMessage` and only call `DeferredActions.Complete()` on success. If decryption fails, discard the deferred actions: no store has been changed, so the pre-keys are still available. `Process` works on a copy of the stored session record.

Steps:

1. Verify trust of the sender's identity key via `IsTrustedIdentity(address, key, DirectionReceiving)`.
2. Check for an existing session with the same version and base key. If found, skip the remaining setup steps and return `DeferredActions` whose pre-key IDs are nil. A matching previous state becomes the current state of the copy.
3. Reject X3DH (version 3) messages: `ErrX3DHNoLongerSupported`.
4. Require Kyber pre-key ID and ciphertext for v4+ messages: `ErrMissingPQPreKeyID` or `ErrMissingPQCiphertext`.
5. Load the signed pre-key and, if the message names one, the one-time pre-key. A missing record gives `ErrNoSignedPreKey` or `ErrNilOneTimePreKey`.
6. Load the Kyber pre-key pair into locked memory.
7. Call `ratchet.CalculateReceiverSession(parameters)` to perform PQXDH DH agreement and Kyber decapsulation.
8. Set up the session state with the derived keys.
9. Initialize SPQR state from the `InitialPQRKey` with `DirectionB2A`.
10. Return `DeferredActions` containing the session record, unsigned pre-key ID, Kyber pre-key ID, and identity key.

The guarded copy of the Kyber key pair is destroyed when session setup returns, on success and on failure.

### DeferredActions

```go
type DeferredActions struct {
    SessionRecord    *record.Session
    UnsignedPreKeyID *optional.Uint32
    KyberPreKeyID    *optional.Uint32
    TheirIdentityKey *identity.Key
    // unexported fields
}
```

`Complete()` executes the deferred side effects:

1. `StoreSession`: persists the new session record
2. `SaveIdentity`: saves the remote identity key
3. `MarkKyberPreKeyUsed`: marks the Kyber pre-key as consumed (if present and the builder has a Kyber store)
4. `RemovePreKey`: removes the one-time pre-key (if present)

## PQXDH Key Agreement

Both `CalculateSenderSession` and `CalculateReceiverSession` in `pkg/ratchet/Ratchet.go` perform the same DH calculations in symmetric order:

### Sender (Alice) DH Components

1. `DH(our_identity_private, their_signed_prekey)`: identity-to-signed-prekey
2. `DH(our_base_private, their_identity_public)`: base-to-identity
3. `DH(our_base_private, their_signed_prekey)`: base-to-signed-prekey
4. `DH(our_base_private, their_one_time_prekey)`: optional one-time pre-key
5. `Kyber.Encapsulate(their_kyber_prekey)`: Kyber-1024 KEM encapsulation

### Receiver (Bob) DH Components

1. `DH(their_identity_public, our_signed_prekey_private)`: identity-to-signed-prekey
2. `DH(their_base_public, our_identity_private)`: base-to-identity
3. `DH(their_base_public, our_signed_prekey_private)`: base-to-signed-prekey
4. `DH(their_base_public, our_one_time_prekey_private)`: optional one-time pre-key
5. `Kyber.Decapsulate(our_kyber_secret, their_ciphertext)`: Kyber-1024 KEM decapsulation

The master secret is constructed as:

```
master_secret = 0xFF*32 || DH1 || DH2 || DH3 || [DH4] || KEM_shared_secret
```

The leading 32 bytes of `0xFF` are the "discontinuity" bytes of the X3DH and PQXDH key derivation.

The receiver validates the sender's base key before any DH operation: it must be present (`ratchet.ErrNilBaseKey`) and canonical (`IsCanonical()`, `ratchet.ErrNonCanonicalBaseKey`), matching the Rust `initialize_bob_session` check. Both sides require the Kyber input: a missing pre-key gives `ratchet.ErrMissingKyberPreKey`, and on the receiver a missing ciphertext gives `ratchet.ErrMissingKyberCiphertext`.

All DH agreements reject all-zero shared secrets (constant-time check), which a low-order peer public key would produce.

## Session Cipher

`session.Cipher` provides the encrypt and decrypt API. It operates on the session stored for the remote address. `Encrypt` and `Decrypt` need an established session; `DecryptPreKeyMessage` establishes one.

### Constructors

```go
func NewCipherWithLocalAddress(builder *Builder, localAddress, remoteAddress *protocol.SignalAddress) *Cipher
func NewCipherWithIdentityAndLocalAddress(builder *Builder, localAddress, remoteAddress *protocol.SignalAddress,
    identityStore store.IdentityKey) *Cipher
func NewCipherFromSessionWithLocalAddress(sess *record.Session, localAddress, remoteAddress *protocol.SignalAddress,
    sessionStore store.Session, preKeyStore store.PreKey,
    preKeyMessageSerializer protocol.PreKeySignalMessageSerializer,
    signalMessageSerializer protocol.SignalMessageSerializer) *Cipher
```

- `NewCipherWithLocalAddress`: the usual constructor. Takes its stores, including the identity store, from the builder
- `NewCipherWithIdentityAndLocalAddress`: the same, with a given identity store instead of the builder's
- `NewCipherFromSessionWithLocalAddress`: takes the stores and serializers directly and sets no identity store. Call `SetIdentityStore` to enable identity trust checks

Address binding is active when both addresses are canonical ServiceIds: each `SignalMessage` then carries the sender and recipient addresses, and decryption fails with `protocol.ErrAddressMismatch` when they do not match. Messages that carry no addresses are still accepted. `NewCipher`, `NewCipherWithIdentity` and `NewCipherFromSession` are deprecated because they set no local address.

A `Cipher` instance is not safe for concurrent use. Callers must synchronize access for the same address.

### Encrypt

`Cipher.Encrypt(plaintext []byte) (protocol.CiphertextMessage, error)`

1. Load the session record for the remote address.
2. Get the sender chain key from the current session state.
3. If SPQR is active (`PqRatchetState` is non-empty), advance the SPQR ratchet via `spqr.Send()` and derive message keys with the PQR salt.
4. Encrypt the plaintext with AES-256-CBC using the message key's cipher key and IV.
5. Build a `SignalMessage` with the ciphertext, ratchet key, counters, MAC, and optional PQR ratchet key.
6. If the session has an unacknowledged pre-key message:
   - Check the stale session age (max 30 days, `maxUnacknowledgedSessionAge`) if the session has a timestamp. If exceeded, return `ErrStaleSession`.
   - Wrap the `SignalMessage` in a `PreKeySignalMessage` with the pending pre-key info.
7. Advance the sender chain key via `NextKey()`.
8. If an identity store is configured, verify trust via `IsTrustedIdentity(address, key, DirectionSending)`. If untrusted, the in-memory session with the advanced chain key is discarded (never persisted). If trusted, call `SaveIdentity`.
9. Store the updated session record.

### Decrypt

The decrypt path has several entry points:

**`Decrypt(ciphertextMessage *protocol.SignalMessage) ([]byte, error)`**: decrypts a `SignalMessage` using the stored session.

**`DecryptAndGetKey(ciphertextMessage *protocol.SignalMessage) ([]byte, *message.Keys, error)`**: same as `Decrypt` but also returns the message keys used. The caller must call `Zeroize()` on them.

**`DecryptPreKeyMessage(builder *Builder, preKeyMessage *protocol.PreKeySignalMessage) ([]byte, *DeferredActions, error)`**: full `PreKeySignalMessage` flow:
1. Call `builder.Process()` to establish the session (without persisting)
2. Decrypt the inner `SignalMessage`
3. On success only: call `DeferredActions.Complete()` to commit side effects. The caller must not call it again

**`DecryptWithRecord(sessionRecord *record.Session, ciphertext *protocol.SignalMessage) ([]byte, *message.Keys, error)`**: tries decryption against the current session state first, then falls back to previous states. It does not check identity trust or store the record.

### Decrypt Fallback Logic

`decryptWithRecordAndType()` implements the session state search:

1. Try the current session state.
2. On failure:
   - `ErrDuplicateMessage` and `protocol.ErrAddressMismatch`: short-circuit, return immediately (no fallback).
   - `protocol.PREKEY_TYPE` messages: short-circuit, return `ErrNoValidSessions` (pre-key messages create fresh sessions, so previous states are irrelevant).
   - Other errors: iterate through `previousStates`, trying each one. The same two errors stop the search.
3. If a previous state succeeds, promote it to current via `PromoteOldSession()`.
4. If no state succeeds, return `ErrNoValidSessions`.

### Clone-on-Decrypt (Snapshot/Restore)

`DecryptWithState()` clones the session state before attempting decryption:

```go
workingState, err := sessionState.Clone()
// ... attempt decrypt on workingState ...
sessionState.CommitClone(workingState) // commit on success
```

Per the Double Ratchet spec (section 3.5): "If an exception is raised then the message is discarded and changes to the state object are discarded."

The clone is created via `State.Clone()`, which serializes the state to bytes and deserializes it back. On success, `CommitClone()` moves the working copy's fields into the original and releases the key material they replace. On failure, `DiscardClone()` destroys the clone's key material.

The decrypt path mutates state by advancing chain keys, storing skipped message keys, and advancing SPQR state. Without cloning, a failed MAC verification would leave the session in a corrupted state.

### Identity Trust Checks

When an identity store is configured:

- **Encrypt**: Trust is checked after chain key advancement but before `StoreSession`. If the check fails, the advanced session is discarded.
- **Decrypt** (`Decrypt` and `DecryptAndGetKey`): Trust is checked after successful decryption but before `StoreSession`. If the check fails, the plaintext is not returned.
- **Pre-key messages** (`DecryptPreKeyMessage`): `Builder.Process` checks trust with the builder's identity store before decryption.

`SaveIdentity` is called after a successful trust check; for pre-key messages, `DeferredActions.Complete()` calls it.

## Error Types

Errors that the `session` package creates are of type `session.Error` and support `errors.Is` with the sentinels below. Errors from the stores and from other packages, such as `ratchet`, `kem`, `spqr` and `protocol`, are returned unchanged.

| Sentinel | Condition |
|----------|-----------|
| `ErrNoSession` | No session exists for the address |
| `ErrNoValidSessions` | No session state could decrypt the message |
| `ErrUninitializedSession` | Session state has no sender chain |
| `ErrWrongMessageVersion` | Message version does not match session version |
| `ErrTooFarIntoFuture` | Message counter is more than `maxFutureMessages` (25000) ahead of the chain; not applied to sessions with the local identity |
| `ErrOldCounter` | Defined but not returned |
| `ErrMaxSkippedKeysExceeded` | Defined but not returned: a receiver chain keeps at most 2000 skipped keys and evicts the oldest |
| `ErrDuplicateMessage` | Message key already consumed |
| `ErrUntrustedIdentity` | Remote identity key failed trust check |
| `ErrMissingPQPreKeyID` | v4+ message missing the Kyber pre-key ID |
| `ErrMissingPQCiphertext` | v4+ message missing the Kyber ciphertext |
| `ErrX3DHNoLongerSupported` | X3DH (v3) PreKey message rejected |
| `ErrStaleSession` | Unacknowledged session older than 30 days |
| `ErrNoSignedPreKey` | Bundle has no signed pre-key, or the store has no record for the ID in a message |
| `ErrInvalidSignature` | Invalid signature on signed pre-key |
| `ErrInvalidKyberSignature` | Invalid Kyber pre-key signature |
| `ErrMissingKyberSignature` | Kyber pre-key present but signature missing |
| `ErrNilOneTimePreKey` | Pre-key store returned nil for one-time pre-key |
| `ErrMissingKyberPreKey` | Pre-key bundle missing Kyber pre-key |
