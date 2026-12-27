# Triple ratchet: engineering

> **Status: NORMATIVE** · Scope: go-libsignal · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

The exported functions are in [api.md](api.md). This page holds the state, algorithms, formats, limits and errors.

| Constant | Value | Meaning |
|---|---|---|
| `maxSkippedPQKeys` | 2000 | Most out-of-order PQ keys that are kept |
| `maxPQJump` | 25000 | Largest forward jump in the PQ counter |
| `epochsToKeepPriorToSendEpoch` | 1 | Epoch retention window |
| `HMACSize` | 32 | HMAC-SHA256 tag |
| `HybridKeySize` | 80 | KDF output: `CipherKey(32) + MacKey(32) + IV(16)` |

## State

| Field of `TripleRatchet` | Type | Meaning |
|---|---|---|
| `ecCipher` | `ECCipher` | The EC Double Ratchet, source of EC message keys and headers |
| `braid` | `*mlkembraid.Braid` | The ML-KEM Braid state machine |
| `rootKey` | `*secret.Secret` | Current SPQR root key, the salt in `KdfSckaRK` |
| `sendChain`, `recvChain` | `*secret.Secret` | Chain keys of the current epoch |
| `sendCounter`, `recvCounter` | `uint32` | Message counters in the epoch |
| `pqEpoch` | `uint64` | Current PQ epoch |
| `isResponder` | `bool` | True for Bob. Decides which chain is for sending |
| `braidHandshakeComplete` | `bool` | Set after the first epoch change |
| `skippedPQKeys` | `map[pqSkippedKeyID]*secret.Secret` | Out-of-order PQ message keys |
| `skippedPQKeysFIFO`, `skippedPQKeysFIFOHead` | | Insertion order of the skipped keys, for eviction |

The root key, chain keys, message keys and hybrid keys are in locked memory. The serialized Braid and EC snapshots that `Decrypt` takes are ordinary byte slices. They are wiped when the snapshot is destroyed.

## Initialization

`NewAlice` and `NewBob` start the Braid with `mlkembraid.InitAlice` or `InitBob`. They derive the first chain keys from the shared secret with `spqr.KdfSckaInit`. Bob's send and receive chain keys are swapped relative to Alice's.

The `ECCipher` must also implement `ECCipherSnapshotable`. If it does not, the constructor returns `*ErrInvalidInput`.

## Key derivation

**File:** `pkg/tripleratchet/kdf.go`

`KDFHybrid` combines the EC and PQ message keys. The PQ key is the HKDF salt and the EC key is the input key material, so both contribute to the output:

```
HKDF(salt=pqMK, ikm=ecMK, info="WhisperMessageKeys", length=80)
```

`KDFHybridECOnly` is a fallback. `Decrypt` uses it for a message with PQ counter 0 while the epoch is 0. `Encrypt` never sends such a message, because its first counter is 1:

```
HKDF(salt=zeros(32), ikm=ecMK, info="WhisperMessageKeys", length=80)
```

The Rust library uses the same info string for both. Only the salt differs.

Both functions return `HybridKeys`. Every field is a `*secret.Secret`, and `Zeroize()` destroys them:

| Field | Size | Use |
|---|---|---|
| `CipherKey` | 32 bytes | AES-256 key |
| `MacKey` | 32 bytes | HMAC-SHA256 key |
| `IV` | 16 bytes | AES initialization vector |

## Encrypt

1. Call `ecCipher.SendKey()` for an EC message key and a serialized EC header.
2. Call `braid.Send()` for the next Braid message.
3. If the Braid gives an `OutputKey`, advance the PQ epoch with `advancePQEpoch()`. The current Braid gives output keys only on receive, so this step does not run today.
4. Add 1 to `sendCounter` and derive a PQ message key with `spqr.KdfSckaCK(sendChain, sendCounter)`. The first key has index 1.
5. Combine the EC and PQ keys with `KDFHybrid`.
6. Encrypt the plaintext with AES-CBC under the hybrid cipher key and IV.
7. Compute HMAC-SHA256 over the encrypted payload with the hybrid MAC key.
8. Build the ciphertext: `encrypted_payload || mac(32 bytes)`.
9. Build a `CompositeHeader` with the EC header, the PQ counter and the Braid message.
10. Serialize the [composite message](#composite-message).

`Encrypt` takes no snapshot. An error after step 1 leaves the changes of steps 1, 2 and 4 in place: the EC cipher has given out a key, the Braid has advanced, and `sendCounter` may have grown.

## Decrypt

1. Parse the composite message into header and ciphertext. A ciphertext shorter than the 32-byte MAC returns `*ErrInvalidCompositeMessage`.
2. Take a snapshot of all state that can change: PQ keys and counters, Braid and EC state.
3. Call `ecCipher.ReceiveKey(ecHeader)` for the EC message key.
4. Give the Braid message, if the header has one, to `braid.Receive()`. Once `braidHandshakeComplete` is set, a Braid error is returned as `*ErrBraidFailed`.
5. If the Braid gives an `OutputKey`, advance the PQ epoch.
6. Derive the PQ message key with `receivePQKey(pqCounter)`.
7. Combine the keys with `KDFHybrid`, or with `KDFHybridECOnly` if there is no PQ key.
8. Check the HMAC with `hmac.Equal`, in constant time. A wrong MAC returns `*ErrMACVerificationFailed`.
9. Decrypt with AES-CBC. A failure, such as a padding error, returns `*ErrDecryptFailed`.
10. Destroy the snapshot and return the plaintext.

An error in steps 3 to 9 restores the snapshot, both PQ and EC state, before `Decrypt` returns. If the restore also fails, `Decrypt` returns `*ErrStateCorrupted`. The caller must then discard the session.

## Snapshot and restore

`takeSnapshot()` runs before `Decrypt` changes anything. The `decryptSnapshot` struct holds:

- the serialized Braid
- clones of the root key and the chain keys (`rootKey`, `sendChainKey`, `recvChainKey`)
- `sendCounter` and `recvCounter`
- `pqEpoch`, and `braidHandshakeComplete` as `handshakeDone`
- a deep copy of the `skippedPQKeys` map
- the serialized EC state (`ecSnapshot`)

It does not hold the insertion order of the skipped keys. After a restore the order is empty, and only keys that are stored later are added to it. An eviction that finds no key in it rebuilds it from the store, sorted by epoch and counter.

Every secret in the snapshot is an independent clone. To destroy the snapshot does not affect the live state.

`restoreSnapshot()` replaces all the state that can change. It rebuilds the Braid with `mlkembraid.DeserializeBraid()`, which always attaches `MLKEM768IncrementalKEM`, whatever KEM the ratchet was made with. A ratchet made with another `kemImpl`, such as `IncrementalMLKEM768KEM`, therefore does not get its own KEM back after a restore, and its state is not the state it had before the failed `Decrypt`. Make a Triple Ratchet with `mlkembraid.NewMLKEM768IncrementalKEM()` so that the restore brings back the same KEM. It then replaces the key material and destroys each current value first. The EC state comes last. The key material is restored even if the Braid cannot be.

`destroySnapshot()` runs after success and after failure. It wipes the secrets and serialized data that the snapshot still holds.

## Out-of-order PQ keys

`receivePQKey(counter)` handles these cases:

| Case | Result |
|---|---|
| Epoch 0 and counter 0 | No PQ key. The message uses the EC key only |
| A key that was skipped before | The key is taken out of `skippedPQKeys` and returned |
| A counter equal to or behind the current position | `*ErrPQKeyConsumed` |
| A counter ahead by more than `maxPQJump` | `*ErrPQKeyOutOfRange` |
| A counter ahead within the limit | The keys in between are stored, and the requested key is returned |

The store holds at most `maxSkippedPQKeys`. When it is full, the oldest key in the insertion order is dropped. After a restore, this can be a key that was stored since the restore, while older keys stay.

The lookup always uses the current epoch, because the composite header has no PQ epoch. A message from an earlier epoch cannot be decrypted after the epoch has advanced, even if its key is still kept.

Checks against `math.MaxUint32` protect the counters from overflow.

## Epoch change

`advancePQEpoch(epochSecret)` calls `spqr.KdfSckaRK(rootKey, epochSecret)`. This gives a new root key, kept for the next epoch, and new send and receive chain keys. For the responder (Bob) the two chain keys are swapped, which matches the `Chain` direction in Rust.

After the change:

- Both counters are 0.
- `braidHandshakeComplete` is true.
- Skipped keys from epochs before `pqEpoch - epochsToKeepPriorToSendEpoch` are removed. This starts with the change to epoch 2.

## Composite header

**File:** `pkg/tripleratchet/composite_header.go`

| Field | Type | Meaning |
|---|---|---|
| `ECHeader` | `[]byte` | Serialized header of the EC Signal message |
| `PQCounter` | `uint32` | SPQR chain counter, for out-of-order messages |
| `SCKAMsg` | `*mlkembraid.Message` | The Braid message |

Serialized form:

```
ecHeaderLen(4 BE) + ecHeader(N) + sckaWireMessage(M)
```

The Braid message uses the format of the Rust library: `version(1) + varint(epoch) + varint(chain_index) + msg_type(1) + [chunk_data]`.

## Composite message

```
headerLen(4 BE)
header(N)
ciphertextLen(4 BE)
ciphertext(M)
```

The ciphertext is `encrypted_payload || hmac_tag(32)`.

## Errors

The errors are struct types, returned as pointers. Match them with `errors.As`. `ErrBraidFailed`, `ErrDecryptFailed`, `ErrECRatchetFailed`, `ErrHybridKDFFailed` and `ErrSPQRFailed` wrap their cause. `ErrStateCorrupted` wraps both the decryption error and the restore error.

| Error | Condition |
|---|---|
| `ErrHybridKDFFailed` | The hybrid KDF did not give a valid output |
| `ErrECRatchetFailed` | An EC Double Ratchet operation failed |
| `ErrSPQRFailed` | An SPQR operation failed |
| `ErrInvalidCompositeMessage` | The structure of the composite message is wrong |
| `ErrMACVerificationFailed` | The HMAC tag does not match |
| `ErrInvalidInput` | An input is not valid |
| `ErrBraidFailed` | A Braid operation failed |
| `ErrPQKeyOutOfRange` | The PQ counter jumps by more than `maxPQJump` |
| `ErrPQKeyConsumed` | The PQ message key was already used, or it was dropped from the full store |
| `ErrDecryptFailed` | AES-CBC decryption failed, or encryption failed in `Encrypt` |
| `ErrStateCorrupted` | Decryption failed and the restore failed too. Discard the session |

## Tests

The tests are next to the code in `pkg/tripleratchet/*_test.go`.
