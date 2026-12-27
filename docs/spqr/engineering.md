# SPQR: engineering

> **Status: NORMATIVE** · Scope: go-libsignal · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

The exported functions are in [api.md](api.md). This page holds the state, the algorithms, the formats, the limits and the errors.

| Constant | Value | Meaning |
|---|---|---|
| `maxSkippedKeys` | 2000 | Most out-of-order message keys that are kept, over all epochs |
| `maxJump` | 25000 | Largest forward jump of the receive counter |
| `trimSize` | 2201 | Cleanup threshold: `maxSkippedKeys * 11/10 + 1` |
| `maxEpochLinks` | 2000 | Most epochs in a stored state |

In a self-session the local and the remote identity key are the same. The largest jump is then `math.MaxUint32`.

## State

| Field of `SPQR` | Type | Meaning |
|---|---|---|
| `rootKey` | `*secret.Secret` | Current root key, the salt in `KdfSckaRK` |
| `epoch` | `uint64` | Current epoch. The first is 0. |
| `sendEpoch` | `uint64` | Last epoch used to send |
| `chains` | `map[uint64]*EpochChain` | The chains of each kept epoch |
| `skippedKeys` | `map[SkippedKeyID]*secret.Secret` | Out-of-order message keys |
| `skippedKeysFIFO`, `skippedKeysFIFOHead` | | Insertion order of the skipped keys, for eviction |
| `direction` | `Direction` | Which chain is for sending |
| `maxJump` | `uint32` | Limit for this session |
| `negotiation`, `version`, `minVersion` | | Version negotiation |
| `authKey` | `[]byte` | The initial key, only while negotiation is pending |
| `braid` | `*mlkembraid.Braid` | The Braid, or nil |

An `EpochChain` holds `sendKey` and `recvKey` (`*secret.Secret`), and `sendCounter` and `recvCounter` (`uint32`). A `SkippedKeyID` is an epoch and a counter.

## Key derivation

All functions are in `pkg/spqr/kdf.go` and use HKDF-SHA256.

```
KdfSckaInit:  HKDF(salt = zeros(32), ikm = sharedSecret,
                   info = "Signal PQ Ratchet V1 Chain  Start", length = 96)
              -> rootKey(32) | sendChainKey(32) | recvChainKey(32)

KdfSckaRK:    HKDF(salt = rootKey, ikm = sckaOutput,
                   info = "Signal PQ Ratchet V1 Chain Add Epoch", length = 96)
              -> rootKey(32) | sendChainKey(32) | recvChainKey(32)

KdfSckaCK:    HKDF(salt = zeros(32), ikm = chainKey,
                   info = counter(4 BE) | "Signal PQ Ratchet V1 Chain Next", length = 64)
              -> nextChainKey(32) | messageKey(32)
```

The first label has two spaces before "Start", as in the Rust reference. With `DirectionB2A` the send and receive chain keys are swapped.

The output is split inside locked memory, and the first buffer is wiped.

## Version negotiation

| Version | Meaning |
|---|---|
| `VersionV0` | The ratchet is off |
| `VersionV1` | The ratchet is on |

The four `InitialState` functions differ in how they start:

| Function | Negotiation | Minimum version |
|---|---|---|
| `InitialState` | Pending | V1 |
| `InitialStateWithBraid` | Pending | V1 |
| `InitialStateWithParams` | Pending | From `Params` |
| `InitialStateWithBraidResolved` | Resolved to V1 | V1 |

A pending state resolves on the first call that can decide:

| Call | Minimum V0 | Minimum V1 |
|---|---|---|
| `Send` | Stays pending. Returns an empty PQ message and a nil key. | Resolves to V1 and returns a key. |
| `Recv`, PQ message not empty | Resolves to V1. | Resolves to V1. |
| `Recv`, PQ message empty | Resolves to V0. | `ErrVersionNegotiationFailed` |

`Recv` returns `ErrVersionNegotiationFailed` for an empty PQ message only while the state is pending and the minimum version is V1. In a state that is resolved to V1, an empty PQ message returns `ErrPQRMessage`.

To resolve to V1 derives the first chains from the initial key and wipes that key. To resolve to V0 only wipes it. In V0, `Send` returns an empty PQ message and a nil key, and `Recv` returns a nil key.

The caller must put an empty PQ message on the wire as it is, so that the peer can see the negotiation.

`InitialStateWithParams` rejects an empty `AuthKey`, a `Version` above V1 and a `MinVersion` above `Version`. `MaxOOOKeys` has no effect: the limit is always `maxSkippedKeys`. A `MaxJump` of 0 reads back as `maxJump`. The state does not store `Version`: a pending state always reads back as V1.

## Send a message key

`Encrypt(epoch)`:

1. Rejects an epoch lower than `sendEpoch` with `ErrSendEpochDecreased`.
2. Finds the chain. No chain gives `ErrUnknownEpoch`. A send key that was cleared gives `ErrSendKeyDestroyed`.
3. For a new send epoch, updates `sendEpoch` and removes old epochs.
4. Gives `ErrCounterExhausted` if the counter is `math.MaxUint32`.
5. Adds 1 to `sendCounter`. The first message key has index 1.
6. Calls `KdfSckaCK`, destroys the old send key and keeps the next one.
7. Returns the message key and the counter.

## Receive a message key

`Decrypt(epoch, counter)`:

| Case | Result |
|---|---|
| The key was skipped before | It is taken out of `skippedKeys` and returned |
| No chain for the epoch | `ErrUnknownEpoch` |
| The counter equals `recvCounter` | `ErrKeyAlreadyRequested` |
| The counter is behind by more than `maxSkippedKeys` | `ErrKeyTrimmed` |
| The counter is behind by `maxSkippedKeys` or less | `ErrKeyAlreadyRequested` |
| The counter is ahead by more than the limit | `ErrMaxJump` |
| The counter is ahead within the limit | The keys in between are stored, and the requested key is returned |

`ErrCounterExhausted` comes from `Encrypt`, when the send counter is already `math.MaxUint32`. `Decrypt` accepts the counter `math.MaxUint32`. No higher counter exists, so the chain gives no new keys after it.

## Skipped keys

- The store holds at most `maxSkippedKeys` keys. When it is full, the oldest key is dropped to make room. The jump itself does not fail for this reason.
- The insertion order is in a queue, so an eviction does not need a scan. After a state is read, the queue is built again, sorted by epoch and counter.
- A cleanup for one epoch runs when the store holds more than `trimSize` keys. It removes keys with a counter below `recvCounter - maxSkippedKeys`. The store never holds more than `maxSkippedKeys` keys, which is less than `trimSize`, so this cleanup does not run today.

## Epochs

The Braid path calls `advanceEpoch(outputKey)`, which adds 1 to the epoch. A caller with its own post-quantum secret calls `ReceiveKey(sckaOutput, newEpoch)`. The new epoch must be higher than the current one, or the result is `ErrOldEpoch`. Pass the current epoch plus one: the state format stores consecutive epochs.

Both derive a new root key and new chains with `KdfSckaRK`, destroy the old root key and remove old epochs.

The kept epochs are `min(sendEpoch, epoch) - 1` up to the current one. Outside this window, chains and skipped keys are destroyed. Inside it, the send keys of epochs before `sendEpoch` are destroyed too. The Rust reference keeps the older chains and clears only their send keys. Skipped keys are stored apart from the chains in this library.

## Braid operations

`SendBraid`:

1. Calls `braid.Send()`.
2. If there is an output key, advances the epoch. The current Braid gives output keys only on receive.
3. Derives the message key from the send chain of the current epoch.
4. Writes the Braid message with the chain counter.

`RecvBraid`:

1. Reads the PQ message with `mlkembraid.DeserializeSCKA`.
2. Calls `braid.Receive()`.
3. If there is an output key, advances the epoch.
4. Takes the chain epoch as the epoch on the wire minus one. An epoch of 0 on the wire gives `ErrPQRMessage`.
5. Returns a nil key for chain epoch 0 and counter 0. This is the start, before any chain step.
6. Derives the message key from the receive chain.

Without a Braid, both return `ErrNoBraid`. With one, they first resolve a pending negotiation, as `Send` and `Recv` do. In V0 they do not call the Braid: `SendBraid` returns an empty PQ message and a nil key, and `RecvBraid` returns a nil key. `Send` and `Recv` call them when the state has a Braid.

## Wire format

Both kinds of state use the [Braid wire format](../mlkem-braid/engineering.md#wire-format):

```
version(1) = 0x01
varint(epoch)
varint(counter)
message_type(1)
[varint(chunk_index) | chunk_data(32)]    only for types with a chunk
```

A chain-only state always sends `MessageTypeNone`, with no chunk. The epoch on the wire starts at 1 and the chain epoch starts at 0. A message that cannot be read gives `ErrPQRMessage`.

## State format

`Serialize` and `Deserialize` use the protobuf message `PqRatchetState` of the Rust reference. The Go types are in `pkg/proto/pqratchetpb`.

| Part | When present | Content |
|---|---|---|
| `version_negotiation` | Negotiation is pending | Initial key, direction, minimum version, chain parameters |
| `chain` | The ratchet has chains | Direction, current epoch, send epoch, root key, parameters, one link for each epoch |
| `v1` | A Braid is attached | The Braid state |

- A state in V0 is zero bytes. Zero bytes read as V0.
- Each link has a send and a receive direction, with a counter and the next chain key. The links are in epoch order, and the last is the current epoch.
- The skipped keys of an epoch are in the `prev` field of its receive direction, as records of `counter(4 BE) | key(32)`.
- Parameters with the default value are written as 0.
- The heap copies of the keys that a write needs are wiped after it.
- A Braid that is read from a state always uses `MLKEM768IncrementalKEM`.

A reader applies these limits:

| Condition | Result |
|---|---|
| The bytes are not a valid protobuf message, or a field of the Braid state is not valid | `ErrProtoInvalidState` |
| A Braid encoder has made more chunks than its message needs. `Serialize` writes such a state without an error. | `ErrProtoInvalidState` |
| A required part of the Braid state is missing | `ErrProtoMissingField` |
| More links than the current epoch allows, or more than `maxEpochLinks` | `ErrProtoChainUnderflow` |
| `prev` is not a multiple of 36 bytes | `ErrInvalidPrevEncoding` |
| A Braid epoch of 0 | `ErrProtoEpochOutOfRange` |
| More than `maxSkippedKeys` skipped keys | The oldest are dropped |

`MarshalStateProto` and `UnmarshalStateProto` return these errors. `Serialize` and `Deserialize` put their text in `ErrSerialize` or `ErrDeserialize`, and `errors.As` does not find the first error there.

In the Braid states `Ct1Sampled`, `EkReceivedCt1Sampled` and `Ct1Acknowledged`, the Rust reference stores a header and an encapsulation state that this library drops once the encapsulation is complete. This library writes zeros for the fields it has dropped. A state from Rust keeps its fields when it is read and written again. After you read a state in one of these three Braid states, start a new Braid before you send or receive.

## Errors

The errors are struct types, returned as pointers. Match them with `errors.As`.

| Error | Condition |
|---|---|
| `ErrUnknownEpoch` | No chain for the epoch |
| `ErrOldEpoch` | The new epoch is not higher than the current one |
| `ErrKeyAlreadyRequested` | The key was already used, or it was dropped from the full store |
| `ErrKeyTrimmed` | The key is too old and was removed |
| `ErrMaxJump` | The counter jumps too far |
| `ErrSendEpochDecreased` | The send epoch would go back |
| `ErrSendKeyDestroyed` | The send key of the epoch was cleared |
| `ErrCounterExhausted` | The send counter is at its end |
| `ErrEpochOverflow` | The epoch is at its end |
| `ErrVersionNegotiationFailed` | The peer's version is below the minimum |
| `ErrInvalidInput` | An input is not valid |
| `ErrPQRMessage` | The PQ message is not valid |
| `ErrNoBraid` | A Braid operation without a Braid |
| `ErrBraidSend`, `ErrBraidRecv` | A Braid operation failed. Wraps the cause. |
| `ErrEpochAdvance` | The epoch change failed. Wraps the cause. |
| `ErrSerialize`, `ErrDeserialize` | The state could not be written or read |
| `ErrInvalidPrevEncoding` | The skipped keys in a state have a wrong length |
| `ErrProtoMarshalUnknownState`, `ErrProtoMissingField`, `ErrProtoEpochOutOfRange`, `ErrProtoInvalidState`, `ErrProtoChainUnderflow` | The state message is not valid |

These types are exported, but the package does not return them: `ErrMaxSkippedKeys`, `ErrDecryptionFailed`, `ErrBraidTooLarge`, `ErrMacVerifyFailed`, `ErrVersionMismatch`, `ErrErroneousDataReceived` and `ErrChainNotAvailable`.

## Tests

The tests are next to the code in `pkg/spqr/*_test.go`. They cover the key derivation, skipped keys and their cleanup, negotiation, the Braid path and the state format. `proto_codec_interop_test.go` compares the state bytes with the Rust library. It needs the `interop_live` build tag and the binary that `make interop-live-build` makes.
