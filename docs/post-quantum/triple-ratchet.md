# Triple Ratchet

> **Status: REFERENCE** · Last verified: 2026-12-23
> As-built description of go-libsignal code owned by this repository.

The Triple Ratchet combines the EC Double Ratchet with the Sparse Post-Quantum Ratchet (SPQR) to provide hybrid EC+PQ forward secrecy. Each message is encrypted using keys derived from both the EC ratchet and the PQ ratchet via `KDFHybrid`. The PQ chain epoch advances when the ML-KEM Braid SCKA produces an output key.

Source: `pkg/tripleratchet/`. The package is standalone: `session.Cipher` does not use it, and combines the Double Ratchet with `spqr` directly.

## Architecture

The `TripleRatchet` struct wraps:

- `ecCipher` (`ECCipher`): the EC Double Ratchet, providing EC message keys and headers
- `braid` (`*mlkembraid.Braid`): the ML-KEM Braid SCKA state machine
- `rootKey` (`*secret.Secret`): current SPQR root key, used as salt in `KdfSckaRK`
- `sendChain`, `recvChain` (`*secret.Secret`): current epoch's chain keys
- `sendCounter`, `recvCounter` (uint32): per-epoch message counters
- `pqEpoch` (uint64): current PQ chain epoch
- `isResponder` (bool): true for Bob, controls chain key assignment
- `braidHandshakeComplete` (bool): set after the first epoch advancement
- `skippedPQKeys` (`map[pqSkippedKeyID]*secret.Secret`): out-of-order PQ message keys
- `skippedPQKeysFIFO`, `skippedPQKeysFIFOHead`: insertion order of the skipped keys, used for eviction

The root key, chain keys, message keys and hybrid keys are held in locked-memory-backed `secret.Secret` values. The serialized braid and EC snapshots taken during `Decrypt` are ordinary byte slices, zeroed when the snapshot is destroyed.

## ECCipher interface

The `ECCipher` interface (in `pkg/tripleratchet/triple_ratchet.go`) abstracts the EC Double Ratchet:

```go
type ECCipher interface {
    SendKey() (ecHeader []byte, messageKey []byte, err error)
    ReceiveKey(ecHeader []byte) (messageKey []byte, err error)
}
```

The interface yields message keys and headers only. The EC cipher does not encrypt or decrypt anything, because the Triple Ratchet does that itself with the hybrid keys.

## ECCipherSnapshotable interface

`ECCipherSnapshotable` provides atomic rollback of EC ratchet state. The `ECCipher` passed to `NewAlice` or `NewBob` must also implement it, otherwise the constructor returns `*ErrInvalidInput`:

```go
type ECCipherSnapshotable interface {
    TakeECSnapshot() ([]byte, error)
    RestoreECSnapshot(data []byte) error
}
```

The Triple Ratchet snapshots EC state before `ReceiveKey()` and restores it if that call or any later step fails. Without the rollback, a forged message with a valid-looking EC header could permanently advance the EC receive chain, even when decryption fails.

## Key derivation

### KDFHybrid

Defined in `pkg/tripleratchet/kdf.go`. Combines the EC message key and PQ message key:

```
HKDF(salt=pqMK, ikm=ecMK, info="WhisperMessageKeys", length=80)
```

Output split: `CipherKey(32) || MacKey(32) || IV(16)`

The PQ key is used as the HKDF salt and the EC key as the input key material, so both contribute to the output.

### KDFHybridECOnly

Fallback used by `Decrypt` for a message with PQ counter 0 while the epoch is 0. `Encrypt` never sends such a message, because its first counter is 1:

```
HKDF(salt=zeros(32), ikm=ecMK, info="WhisperMessageKeys", length=80)
```

Same output split. The Rust reference uses the same info string for both paths; only the salt differs.

### HybridKeys

The output of both KDF functions is a `HybridKeys` struct:

| Field       | Size     | Use                        |
|-------------|----------|----------------------------|
| `CipherKey` | 32 bytes | AES-256 encryption key     |
| `MacKey`    | 32 bytes | HMAC-SHA256 key            |
| `IV`        | 16 bytes | AES initialization vector  |

All fields are `*secret.Secret` and cleaned up via `Zeroize()`.

## Encrypt

`Encrypt(plaintext)` performs:

1. Calls `ecCipher.SendKey()` to get an EC message key and serialized EC header.
2. Calls `braid.Send()` to advance the Braid SCKA and get an outbound SCKA message.
3. If the Braid produces an `OutputKey`, advances the PQ epoch via `advancePQEpoch()`. The current Braid produces output keys only on receive, so this step does not run today.
4. Increments `sendCounter` (first key is at index 1) and derives a PQ message key via `spqr.KdfSckaCK(sendChain, sendCounter)`.
5. Combines EC and PQ keys via `KDFHybrid`.
6. Encrypts plaintext with AES-CBC using the hybrid cipher key and IV.
7. Computes HMAC-SHA256 over the encrypted payload using the hybrid MAC key.
8. Constructs the authenticated ciphertext: `encrypted_payload || mac(32 bytes)`.
9. Builds a `CompositeHeader` containing the EC header, PQ counter, and SCKA message.
10. Serializes the composite message: `headerLen(4 BE) + header + ciphertextLen(4 BE) + ciphertext`.

## Decrypt

`Decrypt(compositeMessage)` performs:

1. Parses the composite message into header and ciphertext.
2. Takes a snapshot of all mutable state (PQ chain, braid, and EC state).
3. Calls `ecCipher.ReceiveKey(ecHeader)` to get the EC message key.
4. Feeds the SCKA message to `braid.Receive()`. Once `braidHandshakeComplete` is set, braid errors are returned as `*ErrBraidFailed`.
5. If the Braid produces an `OutputKey`, advances the PQ epoch.
6. Derives the PQ message key via `receivePQKey(pqCounter)`, which handles out-of-order delivery.
7. Combines EC and PQ keys via `KDFHybrid` (or `KDFHybridECOnly` if the PQ key is nil).
8. Verifies HMAC-SHA256 using `hmac.Equal` (constant-time comparison).
9. On MAC failure: returns `*ErrMACVerificationFailed`.
10. On MAC success: decrypts with AES-CBC. A failure (e.g., PKCS7 padding error) returns `*ErrDecryptFailed`.
11. On full success: destroys the snapshot and returns plaintext.

An error in any of steps 3 to 10 restores the snapshot (both PQ and EC state) before `Decrypt` returns it. If the restore also fails, `Decrypt` returns `*ErrStateCorrupted` and the caller must discard the session.

## Snapshot and restore

The `decryptSnapshot` struct captures:

- Serialized braid data
- Cloned root key and chain keys (`rootKey`, `sendChainKey`, `recvChainKey`)
- Counter values (`sendCounter`, `recvCounter`)
- `pqEpoch` and `braidHandshakeComplete` (as `handshakeDone`)
- Deep-copied `skippedPQKeys` map
- Serialized EC state (`ecSnapshot`)

The FIFO order of the skipped keys is not captured. After a restore it is rebuilt on the next eviction.

`takeSnapshot()` is called before any mutation in `Decrypt()`. All secrets in the snapshot are independent clones, so destroying the snapshot does not affect the live state.

`restoreSnapshot()` replaces the entire mutable state. It reconstructs the braid via `mlkembraid.DeserializeBraid()`, then replaces the key material, destroying each current value first, and finally restores the EC state. Key material is restored even if the braid cannot be.

`destroySnapshot()` cleans up a snapshot on both the success and failure paths, zeroizing the secrets and serialized data it still holds.

## Out-of-order PQ key handling

`receivePQKey(counter)` handles these cases:

- **Epoch 0, counter 0**: returns nil (pre-negotiation state, EC-only).
- **Previously skipped key**: removes from `skippedPQKeys` and returns.
- **Counter behind current position**: returns `*ErrPQKeyConsumed`.
- **Counter ahead**: enforces `maxPQJump = 25000`, returning `*ErrPQKeyOutOfRange` beyond it, then skips forward storing intermediate keys. The buffer is capped at `maxSkippedPQKeys = 2000`; at capacity the oldest key is evicted.

Lookup always uses the current epoch, because the composite header carries no PQ epoch. A message from an earlier epoch cannot be decrypted once the epoch has advanced, even if its key is still retained.

Counter overflow is guarded with `math.MaxUint32` checks.

## Epoch advancement

`advancePQEpoch(epochSecret)` calls `spqr.KdfSckaRK(rootKey, epochSecret)` to derive:

- New root key (retained for the next epoch)
- New send and receive chain keys

For the responder (Bob), send and receive chain keys are swapped (matching Rust's `Chain` direction handling).

After epoch advancement:

- Counters reset to 0
- `braidHandshakeComplete` is set to true
- Skipped keys from epochs older than the retention window (`pqEpoch - epochsToKeepPriorToSendEpoch`, where `epochsToKeepPriorToSendEpoch = 1`) are purged, starting with the advance to epoch 2

## Composite header

`CompositeHeader` (in `pkg/tripleratchet/composite_header.go`) carries:

- `ECHeader` ([]byte): serialized EC Signal message header
- `PQCounter` (uint32): SPQR chain counter for out-of-order support
- `SCKAMsg` (`*mlkembraid.Message`): SCKA chunk from the Braid

Serialized format:

```
ecHeaderLen(4 BE) + ecHeader(N) + sckaWireMessage(M)
```

The SCKA wire message uses the Rust-compatible format: `version(1) + varint(epoch) + varint(chain_index) + msg_type(1) + [chunk_data]`.

## Composite message

The full wire message is:

```
headerLen(4 BE)
header(N)
ciphertextLen(4 BE)
ciphertext(M)
```

Where ciphertext is `encrypted_payload || hmac_tag(32)`.

## Constants

| Constant                          | Value | Description                                    |
|-----------------------------------|-------|------------------------------------------------|
| `maxSkippedPQKeys`                | 2000  | Max out-of-order PQ keys retained              |
| `maxPQJump`                       | 25000 | Max forward jump in PQ counters                |
| `epochsToKeepPriorToSendEpoch`    | 1     | Epoch retention window                         |
| `HMACSize`                        | 32    | HMAC-SHA256 tag size                           |
| `HybridKeySize`                   | 80    | KDF output: `CipherKey(32) + MacKey(32) + IV(16)` |

## Error types

The errors are struct types returned as pointers. Match them with `errors.As`.

| Error                       | Condition                                              |
|-----------------------------|--------------------------------------------------------|
| `ErrHybridKDFFailed`        | Hybrid KDF failed to produce valid output              |
| `ErrECRatchetFailed`        | EC Double Ratchet operation failed                     |
| `ErrSPQRFailed`             | SPQR operation failed (wraps inner error)              |
| `ErrInvalidCompositeMessage`| Composite message structural issues                    |
| `ErrMACVerificationFailed`  | HMAC tag does not match                                |
| `ErrInvalidInput`           | Input validation failure                               |
| `ErrBraidFailed`            | Braid operation failed (wraps inner error)             |
| `ErrPQKeyOutOfRange`        | PQ counter jump exceeds `maxPQJump`                    |
| `ErrPQKeyConsumed`          | PQ message key was already used                        |
| `ErrDecryptFailed`          | AES-CBC decryption failed, or encryption failed in `Encrypt` |
| `ErrStateCorrupted`         | Decryption and the snapshot restore both failed; discard the session |

## Initialization

```go
func NewAlice(ecCipher ECCipher, sharedSecret []byte, kemImpl mlkembraid.IncrementalKEM, chunkSize int) (*TripleRatchet, error)
func NewBob(ecCipher ECCipher, sharedSecret []byte, kemImpl mlkembraid.IncrementalKEM, chunkSize int) (*TripleRatchet, error)
```

Both constructors initialize the Braid (via `mlkembraid.InitAlice`/`InitBob`) and derive initial SPQR chain keys from the shared secret (via `spqr.KdfSckaInit`). Bob's send and receive chain keys are swapped relative to Alice's.

## Concurrency

The `TripleRatchet` struct is NOT safe for concurrent use. Like SPQR and Braid, the session-level serialization pattern provides synchronization.
