# Session setup: engineering

> **Status: NORMATIVE** · Scope: go-libsignal · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

The overview is in [architecture.md](architecture.md). The Go API is in [api.md](api.md).

## Sender side: ProcessBundle

`Builder.ProcessBundle` sets up a session from a pre-key bundle. This is the sender (Alice) side of PQXDH.

1. Verify trust of the remote identity key with `IsTrustedIdentity(address, key, DirectionSending)`.
2. Reject a bundle without a signed pre-key, and verify the signature of the signed pre-key.
3. Verify the Kyber pre-key signature if a Kyber pre-key is present. Reject a bundle that has a Kyber pre-key but no signature. A signature that is not 64 bytes long is invalid.
4. Reject a bundle without a Kyber pre-key. PQXDH is mandatory for version 4 sessions.
5. Generate an ephemeral base key pair.
6. Call `ratchet.CalculateSenderSession` for the DH agreements and the Kyber encapsulation.
7. Zeroize the private key of the base key pair immediately after the calculation, whether or not it succeeded.
8. Perform a DH ratchet step to derive the sender chain.
9. Initialize the SPQR state from the `InitialPQRKey` with `DirectionA2B`.
10. Record the unacknowledged pre-key message data, including the Kyber pre-key ID and ciphertext.
11. Store the session and save the remote identity key.

The session version is `protocol.CurrentVersion` (4).

`ProcessBundle` works on the record that `LoadSession` returns, not on a copy. Before step 6 it archives the current state of that record. If a later step fails, it returns without `StoreSession`. The stored session stays unchanged only if `LoadSession` returns a detached record, as [the session cipher requires](../session-cipher/engineering.md#the-stores-record).

## Receiver side: Process

`Builder.Process` sets up a session from an incoming `PreKeySignalMessage`. This is the receiver (Bob) side of PQXDH. It works on a copy of the stored session record.

1. Verify trust of the sender's identity key with `IsTrustedIdentity(address, key, DirectionReceiving)`.
2. Look for an existing session with the same version and base key. If there is one, skip the remaining setup steps and return `DeferredActions` whose pre-key IDs are nil. A matching previous state becomes the current state of the copy.
3. Reject an X3DH (version 3) message with `ErrX3DHNoLongerSupported`.
4. Require the Kyber pre-key ID and ciphertext in a message of version 4 or later. The errors are `ErrMissingPQPreKeyID` and `ErrMissingPQCiphertext`.
5. Load the signed pre-key. A nil record gives `ErrNoSignedPreKey`. Then load the one-time pre-key, as described in [the one-time pre-key lookup](#the-one-time-pre-key-lookup). A nil one-time pre-key record gives `ErrNilOneTimePreKey`. An error from either store is returned unchanged.
6. Load the Kyber pre-key pair into locked memory. A nil record gives a `*store.ErrStoreNotFound`. A builder without a Kyber store skips this step, and step 7 fails.
7. Call `ratchet.CalculateReceiverSession` for the DH agreements and the Kyber decapsulation.
8. Set up the session state with the derived keys. The session keeps its own guarded copy of the signed pre-key as its first ratchet key. The session version is the version of the message.
9. Initialize the SPQR state from the `InitialPQRKey` with `DirectionB2A`.
10. Return `DeferredActions` with the session record, the one-time pre-key ID, the Kyber pre-key ID and the identity key.

The guarded copy of the Kyber key pair is destroyed when session setup returns, on success and on failure.

On both sides, the SPQR forward jump limit is 25000 for a normal session and `math.MaxUint32` for a session with the local identity.

### The one-time pre-key lookup

`ProcessBundle` accepts a bundle without a one-time pre-key. The message it produces then has no one-time pre-key ID.

When that ID is absent, parsing gives an empty optional value (`IsEmpty` is true and `Value` is 0), not nil. `Process` checks only for nil. So it calls `LoadPreKey` for every new session, and for a message without the ID the store sees ID 0.

| The store returns for ID 0 | Result |
|---|---|
| An error | `Process` returns that error |
| Nil and no error | `Process` returns `ErrNilOneTimePreKey` |
| A record | `Process` uses its key pair for DH4. The sender computed no DH4, so the derived keys differ and the inner message does not decrypt |

None of these sets up the session. In this version, the receiver cannot set up a session from a message without a one-time pre-key, whatever the store returns. A receiver must publish bundles that include a one-time pre-key.

## Deferred actions

`Process` changes no store. The caller decrypts the inner `SignalMessage` first:

- If decryption succeeds, call `DeferredActions.Complete()`.
- If it fails, drop the deferred actions and call `Destroy()` on `DeferredActions.SessionRecord`. The pre-keys are still available.

`Complete()` runs these steps in order:

1. `StoreSession`: store the new session record.
2. `SaveIdentity`: save the remote identity key.
3. `MarkKyberPreKeyUsed`: mark the Kyber pre-key as used, if there is one and the builder has a Kyber store.
4. `RemovePreKey`: remove the one-time pre-key, if there is one.

`Complete()` returns the first error and skips the later steps. It does not undo the earlier ones.

`Cipher.DecryptPreKeyMessage` calls `Complete()` itself. The caller must not call it again.

`DeferredActions.SessionRecord` is a copy that `Process` made of the loaded record, and it belongs to the caller. `Complete()` passes it to `StoreSession`. With a store that keeps its own copy, the caller calls `Destroy()` on it when it is done with it. With a store that keeps the record it receives, the record is the store's once `StoreSession` has received it. When `StoreSession` returns an error, the library takes it that the store kept nothing and releases only a record it made itself: the copy that `Builder.Process` made, which `Cipher.DecryptPreKeyMessage` passed to `StoreSession`. After an error from `DeferredActions.Complete()` the record stays the caller's, and the record that `LoadSession` returned, which `Cipher.Encrypt`, `Cipher.Decrypt`, `Cipher.DecryptAndGetKey` and `Builder.ProcessBundle` pass, stays the store's. A store that keeps the record it was given must not return an error from `StoreSession`. A caller that drops the actions without `Complete()` calls `Destroy()` on the record with either kind of store. The store releases the record it handed out to `Process` itself, as described in [the store's record](../session-cipher/engineering.md#the-stores-record).

## PQXDH

Both sides compute the same values in the same order.

| Value | Sender (Alice) | Receiver (Bob) |
|---|---|---|
| DH1, identity to signed pre-key | `DH(our_identity_private, their_signed_prekey)` | `DH(their_identity_public, our_signed_prekey_private)` |
| DH2, base to identity | `DH(our_base_private, their_identity_public)` | `DH(their_base_public, our_identity_private)` |
| DH3, base to signed pre-key | `DH(our_base_private, their_signed_prekey)` | `DH(their_base_public, our_signed_prekey_private)` |
| DH4, optional one-time pre-key | `DH(our_base_private, their_one_time_prekey)` | `DH(their_base_public, our_one_time_prekey_private)` |
| Kyber-1024 KEM | `Kyber.Encapsulate(their_kyber_prekey)` | `Kyber.Decapsulate(our_kyber_secret, their_ciphertext)` |

The master secret is:

```
master_secret = 0xFF*32 || DH1 || DH2 || DH3 || [DH4] || KEM_shared_secret
```

The first 32 bytes of `0xFF` are the "discontinuity" bytes of the X3DH and PQXDH key derivation.

### Input checks

- The receiver validates the sender's base key before any DH operation. The key must be present (`ratchet.ErrNilBaseKey`) and canonical (`IsCanonical()`, `ratchet.ErrNonCanonicalBaseKey`). This matches the check in the Rust `initialize_bob_session`.
- Both sides require the Kyber input. A missing pre-key gives `ratchet.ErrMissingKyberPreKey`. On the receiver, a missing ciphertext gives `ratchet.ErrMissingKyberCiphertext`.
- All DH agreements reject an all-zero shared secret with a constant-time check. A low-order peer public key would produce one.

### Initial keys

The master secret goes through HKDF, which gives three keys of 32 bytes each:

```
HKDF(master_secret, salt=nil, info=KdfInfoPQXDH) -> [RootKey][ChainKey][InitialPQRKey]
```

- `DerivedSecretsSize` is 96 bytes (3 x 32).
- `KdfInfoPQXDH` is `"WhisperText_X25519_SHA-256_CRYSTALS-KYBER-1024"`.
- `InitialPQRKey` (bytes 64 to 95) seeds the SPQR ratchet. Both sides call `spqr.InitialState`, which attaches no ML-KEM Braid.

Both constants are in `pkg/keys/root/RootKey.go`.

`session.DerivedSecrets` in `pkg/keys/session` holds the three keys in locked memory. The source is zeroized after it is split. `DerivedSecrets.Zeroize()` destroys all three keys.

## Legacy X3DH

The X3DH functions in `pkg/ratchet/ratchet_legacy_x3dh.go` exist only with the build tag `legacy_x3dh`. The tag does not change the builder, which rejects version 3 messages in every build.

## Errors

Errors that `pkg/session` creates are of type `*session.Error`. Match them with `errors.Is` and these sentinels. The exception is a nil Kyber pre-key record, which gives a `*store.ErrStoreNotFound`. Match that with `errors.As`. Errors from the stores and from other packages, such as `ratchet`, `kem` and `spqr`, are returned unchanged. The errors of encryption and decryption are in [session cipher: engineering](../session-cipher/engineering.md#errors).

| Sentinel | Condition |
|---|---|
| `ErrUntrustedIdentity` | The remote identity key failed the trust check |
| `ErrNoSignedPreKey` | The bundle has no signed pre-key, or the signed pre-key store returned nil for the ID in a message |
| `ErrInvalidSignature` | The signature of the signed pre-key is invalid |
| `ErrMissingKyberPreKey` | The bundle has no Kyber pre-key |
| `ErrMissingKyberSignature` | The bundle has a Kyber pre-key but no signature for it |
| `ErrInvalidKyberSignature` | The signature of the Kyber pre-key is invalid |
| `ErrX3DHNoLongerSupported` | The message is an X3DH (version 3) pre-key message |
| `ErrMissingPQPreKeyID` | A message of version 4 or later has no Kyber pre-key ID |
| `ErrMissingPQCiphertext` | A message of version 4 or later has no Kyber ciphertext |
| `ErrNilOneTimePreKey` | The pre-key store returned nil for the one-time pre-key. For a message without a one-time pre-key ID, the ID looked up is 0; see [the one-time pre-key lookup](#the-one-time-pre-key-lookup) |

Errors from other packages for a missing Kyber pre-key:

| Error | Package | Condition |
|---|---|---|
| `*store.ErrStoreNotFound` | `store` | The Kyber pre-key store returned no record and no error for the Kyber pre-key ID of a message. Session setup returns it with `Op` set to `"LoadKyberPreKey"` and `ID` set to that ID. A store that returns its own error for a missing key gets that error back unchanged |
| `ratchet.ErrMissingKyberPreKey` | `ratchet` | The key agreement has no Kyber pre-key pair, for example because the builder of the receiver has no Kyber store |

`session.ErrMissingKyberPreKey` and `ratchet.ErrMissingKyberPreKey` are different errors. The first is about a bundle. The second is about the input of the key agreement. Neither is returned when the store has no record for the ID: that case is `*store.ErrStoreNotFound`. Match it with `errors.As`.

## Tests

The tests are next to the code in `pkg/session/*_test.go` and `pkg/ratchet/*_test.go`.
