# ML-KEM Braid: engineering

> **Status: NORMATIVE** · Scope: go-libsignal · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

The exported functions are in [api.md](api.md). This page holds the sizes, the state machine, the formats and the key derivation.

## Sizes

Defined in `pkg/mlkembraid/params.go`, `encoder.go` and `message.go`. Sizes are in bytes.

| Constant | Value | Meaning |
|---|---|---|
| `HeaderSize` | 64 | The header |
| `MacSize` | 32 | HMAC-SHA256 output |
| `DefaultChunkSize`, `ChunkDataSize` | 32 | Data in one chunk |
| `EKSeedSize` | 32 | The `ek_seed` part of the key |
| `MLKEM768EKSize` | 1152 | The key vector, without `ek_seed` |
| `MLKEM768FullEKSize` | 1184 | `EKSeedSize + MLKEM768EKSize` |
| `MLKEM768CT1Size` | 960 | First ciphertext part |
| `MLKEM768CT2Size` | 128 | Second ciphertext part (reconciliation) |
| `MLKEM768FullCTSize` | 1088 | Both parts |
| `MLKEM768EncapStateSize` | 2080 | State between the two steps of a split encapsulation |
| `MaxChunkIndex` | 65535 | Highest chunk index |
| `SPQRVersion` | 1 | Version byte on the wire |
| `ProtocolInfo` | `"Signal_PQCKA_V1_MLKEM768"` | Label for KDF and MAC |

## State machine

There are 11 states. Alice starts in `StateKeysUnsampled` and Bob starts in `StateNoHeaderReceived`, both at epoch 1.

### States of the side that sends the key

| State | Value | What the side does |
|---|---|---|
| `StateKeysUnsampled` | 0 | No keys yet. The next `Send` makes them. |
| `StateKeysSampled` | 1 | Sends header chunks. |
| `StateHeaderSent` | 2 | Sends `Ek` chunks and collects `ct1`. |
| `StateCt1Received` | 3 | Has `ct1`. Sends the rest of the vector as `EkCt1Ack`, then one `Ct1Ack`. |
| `StateEkSentCt1Received` | 4 | Sends no payload and collects `ct2`. |

### States of the side that sends the ciphertext

| State | Value | What the side does |
|---|---|---|
| `StateNoHeaderReceived` | 5 | Collects header chunks. |
| `StateHeaderReceived` | 6 | Has a checked header. Collects `Ek` chunks. |
| `StateCt1Sampled` | 7 | Sends `ct1` chunks. |
| `StateEkReceivedCt1Sampled` | 8 | Has the vector. Waits for the `ct1` acknowledgment. |
| `StateCt1Acknowledged` | 9 | Has the acknowledgment. Collects the rest of the vector. |
| `StateCt2Sampled` | 10 | Sends `ct2` chunks. |

### Transitions

```
key side:         KeysUnsampled -> KeysSampled -> HeaderSent -> Ct1Received
                    -> EkSentCt1Received -> NoHeaderReceived (epoch + 1)

ciphertext side:  NoHeaderReceived -> HeaderReceived -> Ct1Sampled
                    -> Ct2Sampled -> KeysUnsampled (epoch + 1)
```

The two sides change roles at the end of a round.

- The key side gets its output key in `Receive`, when `ct2` and its MAC are complete and valid. It then moves to the next epoch.
- The ciphertext side gets its output key in `Receive`, when the vector is complete and valid. It moves to the next epoch later, on the first message that carries that epoch.
- `Ct1Sampled` normally has `ct2` ready, because encapsulation runs when the vector is complete. An `EkCt1Ack` or `Ct1Ack` then moves it directly to `Ct2Sampled`.
- `EkReceivedCt1Sampled` and `Ct1Acknowledged` serve a state that is in `Ct1Sampled` without `ct2`. The normal path does not make such a state. When they have the vector and the acknowledgment, both finish the encapsulation, give the output key and move to `Ct2Sampled`.
- A side with nothing to send returns `MessageTypeNone`.

`Send` never gives an output key. If the MAC of `ct2` is wrong, the authenticator returns to its earlier value.

### Epoch rules

`Receive` applies these checks:

| Message epoch | Result |
|---|---|
| Lower than the last received epoch | `ErrInvalidEpoch` |
| Higher than the current epoch | `ErrEpochOutOfRange` |
| Current epoch + 1, in `StateCt2Sampled` | Accepted. It ends the round. |

When the key side ends a round at the largest `uint64` epoch, `Receive` gives `ErrEpochOverflow`. A message type that does not fit the state gives `ErrInvalidMessageType`. `MessageTypeNone` always fits. `StateKeysUnsampled` and `StateCt2Sampled` do not check the type and ignore the content of what they receive.

The epoch number that `Send` and `Receive` return is the current Braid epoch minus one. There is one exception: when a message moves `StateCt2Sampled` to the next epoch, `Receive` returns the epoch before the change, minus one.

## Message types

| Type | Value | Has a chunk | Content |
|---|---|---|---|
| `MessageTypeNone` | 0 | No | Epoch only |
| `MessageTypeHdr` | 1 | Yes | Header and MAC |
| `MessageTypeEk` | 2 | Yes | Key vector |
| `MessageTypeEkCt1Ack` | 3 | Yes | Key vector, and `ct1` has arrived |
| `MessageTypeCt1Ack` | 4 | No | `ct1` has arrived |
| `MessageTypeCt1` | 5 | Yes | First ciphertext part |
| `MessageTypeCt2` | 6 | Yes | Second ciphertext part and MAC |

## Wire format

`Message.SerializeSCKA(chainIndex)` writes:

```
version(1) = 0x01
varint(epoch)
varint(chain_index)
message_type(1)
[varint(chunk_index) | chunk_data(32)]    only for types with a chunk
```

`DeserializeSCKA` returns `ErrSCKADecode` when:

- the input is empty or has no type byte,
- the version is not 1,
- a varint is not valid,
- the epoch is 0,
- the chain index is larger than a `uint32`,
- the type is higher than `MessageTypeCt2`,
- the chunk index is higher than `MaxChunkIndex`.

A type with a chunk but no bytes after the type byte gives a message with nil `Data`.

## Chunks

### Code

The data is read as 16-bit elements of the field GF(2^16) and spread over 16 channels. One chunk holds one element of each channel, which is 32 bytes. The first `ceil(length / 32)` chunks hold the data itself. Each later chunk holds the value of the interpolated polynomials at the next index. The index keeps counting after the first pass. After `MaxChunkIndex` it starts again at 0.

The chunk on the wire is `varint(index) | data(32)`. If the length is odd, one zero byte is added. If the last chunk is still short, the rest of it holds values of the interpolated polynomials, not zeros. The Braid only sends data that fills all its chunks.

The chunk size is always 32. The `chunkSize` arguments must be positive in `InitAlice` and `InitBob`, but they do not change the size.

### Encoder

- `HasMore` returns false after the first full pass. `NextChunk` can still make more chunks.
- `ct1` and `ct2` use these extra chunks until the other side moves on. The header and the key vector are sent in one pass only.
- More chunks than the index can count gives `ErrChunkCount`.

### Decoder

- Any `TotalChunks` different chunks rebuild the message, in any order.
- A repeated index is ignored.
- A chunk with a bad index or a payload that is not 32 bytes gives `ErrChunkFormat`.
- One decoder accepts at most `2 * TotalChunks` different indexes. More gives `ErrChunkIndex`.
- `Message` cuts the result to the expected length. Before enough chunks have arrived it returns `ErrDecoderIncomplete`.

## Headers and the split encapsulation

Both header layouts are 64 bytes: a 32-byte seed and a 32-byte hash.

| KEM | Header | Check of the vector |
|---|---|---|
| `IncrementalMLKEM768KEM` | `rho | H(ek)`, with `H(ek) = SHA3-256(ek_vector | rho)` | The hash, and that each coefficient is in range |
| `MLKEM768IncrementalKEM` | `ek_seed | SHA3-256(ek_seed | ek_vector)` | The hash, with `subtle.ConstantTimeCompare`. A mismatch gives `ErrHeaderFormat`. |

`IncrementalMLKEM768KEM.Encaps1` needs only the header. It returns the real `ct1`, the shared secret and a 3072-byte value that holds the encapsulation state (2080), `ct1` (960) and the shared secret (32). `Encaps2` uses that state and the vector to make `ct2`.

`MLKEM768IncrementalKEM.Encaps1` only keeps `ek_seed | hek` and returns nil for `ct1` and the shared secret. `Encaps2` and `CompleteEncaps2` do the encapsulation when the vector is there. `Encaps2` returns only `ct2` and drops the `ct1` and the shared secret that belong to it. Use `CompleteEncaps2` to get all three.

For both types the state machine calls `CompleteEncaps2`, or `FullEncaps` when the side sent nothing in `StateHeaderReceived` and `Encaps1` did not run. These methods are not part of the `IncrementalKEM` interface. A KEM without both of them cannot finish the ciphertext side and gives `ErrKEMOperation`.

## Authenticator

The authenticator holds a root key and a MAC key. It starts with a root key of 32 zero bytes and one update with the session's shared secret. Each round updates it with the new output key.

`epoch` is the epoch of the authenticator: 8 bytes, big-endian. It is 1 when the Braid is made, and a round does not change it. A Braid that is read from an SPQR state gets the Braid epoch here. The MACs of the two sides match only when this value is the same on both sides. Therefore, from the second round on, both sides must store and read the state around each call, as `spqr.Send` and `spqr.Recv` do, or both must keep the Braid in memory.

```
KDF_AUTH = HKDF(salt = zeros(32),
                ikm  = root_key | update_key,
                info = ProtocolInfo | ":Authenticator Update" | epoch,
                length = 64)
```

The specification puts the root key in the salt and the update key in the input. The Rust reference uses the form above. This library follows the Rust reference, for compatibility on the wire.

```
MAC of header     = HMAC-SHA256(mac_key, ProtocolInfo | ":ekheader"   | epoch | header)
MAC of ciphertext = HMAC-SHA256(mac_key, ProtocolInfo | ":ciphertext" | epoch | ct)
```

`VfyHdr` and `VfyCt` compare with `hmac.Equal`, which takes constant time. An epoch other than the one of the authenticator gives `ErrInvalidEpoch`.

The output key of a round is:

```
KDF_OK = HKDF(salt = zeros(32),
              ikm  = shared_secret,
              info = ProtocolInfo | ":SCKA Key" | epoch,
              length = 32)
```

## Stored state

The [SPQR state format](../spqr/engineering.md#state-format) holds the Braid state. Use it for stored sessions.

`Braid.Serialize` and `DeserializeBraid` are deprecated. They use a format that only this library reads:

```
version(1) = 0x01
kem_type(1) = 0x00
chunk_size(4 BE)
state_length(4 BE)
state
```

The state part holds, in this order:

1. State kind (1), epoch (8 BE), chunk size (4 BE), `ct1` acknowledgment flag (1), header MAC epoch (8 BE), last received epoch (8 BE).
2. The authenticator: root key (32), epoch (8), a flag, and the MAC key (32) if it is set.
3. Eleven optional secrets: `dk`, `ekSeed`, `ekVector`, `bobEkSeed`, `bobHek`, `bobEncapSecret`, `bobEkVector`, `bobCt1`, `bobCt2`, `bobSS`, `receivedCt1`. Each has a flag (1), and if set a length (4 BE) and the data.
4. Four optional encoders and four optional decoders.

The reader rejects a secret or an encoder message longer than 4096 bytes, a decoder with more than 65536 chunks, and an encoder that has made more chunks than its `TotalChunks`. `Serialize` writes such an encoder without an error, so a Braid that has sent extra `ct1` or `ct2` chunks cannot be read back. `DeserializeBraid` always attaches `MLKEM768IncrementalKEM`.

## Errors

| Error | Meaning |
|---|---|
| `ErrInvalidState` | The state does not allow the operation |
| `ErrInvalidEpoch` | The epoch is not the expected one |
| `ErrEpochOutOfRange` | The epoch is too far ahead |
| `ErrEpochOverflow` | The epoch counter is at its end |
| `ErrInvalidMessageType` | The type does not fit the state |
| `ErrMACVerification` | The MAC of the header or the ciphertext is wrong |
| `ErrDecoderIncomplete` | Not enough chunks yet |
| `ErrKEMOperation` | A KEM or authenticator operation failed, or a secret could not be stored. It wraps the cause. |
| `ErrInvalidInput` | An argument is not valid |
| `ErrChunkSize` | The chunk size is not positive |
| `ErrHeaderFormat` | The key vector does not match the header or is not valid |
| `ErrChunkFormat` | A chunk is not valid |
| `ErrChunkIndex` | A decoder got too many different indexes |
| `ErrChunkCount` | The data needs too many chunks |
| `ErrSCKADecode` | The wire message is not valid |
| `ErrSerialize`, `ErrDeserialize` | The Go-only state format could not be written or read |

## Tests

The tests are next to the code in `pkg/mlkembraid/*_test.go`. They cover the transitions, the epoch rules, lost and reordered chunks, the state formats and the KEM errors. The internal packages have their own tests for the field, the polynomials and ML-KEM-768.
