# Sender key groups: engineering

> **Status: NORMATIVE** · Scope: go-libsignal · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

The exported functions are in [api.md](api.md).

## Constants

| Constant | Value | Location |
|---|---|---|
| `maxForwardJumps` | 25000 | `pkg/groups/GroupCipher.go` |
| `maxMessageKeys` | 2000 | `pkg/groups/state/record/SenderKeyState.go` |
| `maxSenderKeyStates` | 5 | `pkg/groups/state/record/SenderKeyState.go` |
| `SenderKeyCurrentVersion` | 3 | `pkg/protocol/CiphertextMessage.go` |
| `KdfInfo` | `"WhisperGroup"` | `pkg/groups/ratchet/SenderMessageKey.go` |
| `messageKeySeed` | `0x01` | `pkg/groups/ratchet/SenderChainKey.go` |
| `chainKeySeed` | `0x02` | `pkg/groups/ratchet/SenderChainKey.go` |

`maxSenderKeyStates` matches `MAX_SENDER_KEY_STATES` in the Rust reference. None of these values is configurable.

## Chain ratchet

`SenderChainKey` holds the iteration counter (`uint32`) and the 32-byte chain key.

- `SenderMessageKey()` computes `HMAC-SHA256(chainKey, 0x01)`. It expands the 32-byte result with `kdf.DeriveSecrets(seed, nil, "WhisperGroup", 48)`.
- `Next()` computes `HMAC-SHA256(chainKey, 0x02)` and adds 1 to the iteration. At `math.MaxUint32` it returns `ErrChainTooLong`, like `checked_add` in the Rust reference.

`SenderMessageKey` holds the iteration of the chain key that produced it, and three secrets:

| Field | Size | Source |
|---|---|---|
| `iv` | 16 bytes | HKDF output bytes 0 to 15 |
| `cipherKey` | 32 bytes | HKDF output bytes 16 to 47 |
| `seed` | 32 bytes | HMAC output, before HKDF |

Both types keep key material in locked memory (`secret.Secret`) and have a `Zeroize()` method. Accessors such as `Iv()` and `Seed()` return heap copies, which the caller must wipe.

## State

A `SenderKeyState` holds:

- `keyID`: the chain ID.
- `messageVersion`: the protocol version. `MessageVersion()` returns 3 when the stored value is 0, like the Rust reference.
- `senderChainKey`: the current chain position.
- `signingKeyPair`: the signing key. A receiver has only the public key.
- `keys`: the buffer of message keys for messages that have not arrived yet.

`AddSenderMessageKey` appends a key. When the buffer exceeds `maxMessageKeys`, it zeroizes and removes the oldest key.

`RemoveSenderMessageKey(iteration)` does a linear scan, removes the key and returns it. The caller then owns the key and must release it.

## Record

A `SenderKey` record holds a list of states, newest first. `SenderKeyState()` returns the first state. `GetSenderKeyStateByID(keyID)` searches by chain ID.

`AddSenderKeyState()` follows the deduplication of the Rust reference:

1. If a state has the same chain ID and signing key, take it out. It goes back to the front with its existing data. The incoming chain key and iteration are ignored.
2. Remove states with the same chain ID and a different signing key.
3. Remove the oldest states until fewer than `maxSenderKeyStates` remain.
4. Insert the state at the front.

`SetSenderKeyState()` replaces all states with one new state. `Create` uses it.

## Session builder

`Create(distributionID, senderKeyName)`:

1. Loads the record.
2. If the record is nil or empty, generates a signing key, a 32-byte sender key and a random 31-bit key ID. It calls `SetSenderKeyState` with version 3 and iteration 0, and stores the record.
3. Returns a `SenderKeyDistributionMessage` for the first state, at its current iteration.

If a record exists, `Create` reuses it and generates nothing. The distribution message holds the chain key in locked memory. Call `Release()` on it after it is serialized and sent.

`Process(senderKeyName, msg)`:

1. Loads the record, or makes a new one if the store returns nil.
2. Calls `AddSenderKeyState` with the version, ID, iteration, chain key and signing key of the message, and wipes its copy of the chain key.
3. Stores the record.

## Encrypt

`Encrypt(distributionID, plaintext)`:

1. Loads the record under the sender key name of the cipher.
2. Derives a message key from the chain key of the first state.
3. Encrypts the plaintext with `cipher.Encrypt` (AES-256-CBC with PKCS7 padding).
4. Builds a `SenderKeyMessage` with the version of the state, and signs it with the private signing key.
5. Advances the chain and stores the record.

If the store fails, `Encrypt` returns the error and no message.

## Decrypt

`Decrypt(senderKeyMessage)`:

1. Formats the distribution ID of the message as a UUID string with `DistributionIDToGroupID`. It loads the record under that group ID and the sender of the cipher. The group ID of the cipher's own sender key name is not used. This matches `group_decrypt` in the Rust reference, which uses `skm.distribution_id()`.
2. Finds the state by key ID.
3. Checks that the message version equals the version of the state.
4. Verifies the XEdDSA signature with the public signing key.
5. Gets the message key, as described below.
6. Decrypts the ciphertext and stores the record.

The record is stored only after successful decryption, but the loaded record has changed by then; see [persistence](#persistence). Because of step 1, a receiver must call `Process` with a sender key name whose group ID is the `DistributionIDToGroupID` string.

### Out-of-order messages

`getSenderKey` compares the message iteration with the chain iteration:

- **Equal.** It derives the key and advances the chain.
- **Behind the chain.** It removes the key from the buffer and returns it. If the key is not there, it returns `ErrOldCounter`.
- **Ahead of the chain.** If the jump is more than `maxForwardJumps`, it returns `ErrTooManyFutureMessages`. Otherwise it advances the chain, buffers each key it passes, and derives the key for the message.

## Wire format

`SenderKeyMessage` is `version_byte || protobuf_body || signature`:

- `version_byte` is `(messageVersion << 4) | SenderKeyCurrentVersion`.
- `protobuf_body` holds the distribution ID (16 bytes), the chain ID, the iteration and the ciphertext.
- `signature` is a 64-byte XEdDSA signature over the version byte and the body.

`SenderKeyDistributionMessage` is `version_byte || protobuf_body`. The body holds the distribution ID, the chain ID, the iteration, the chain key (32 bytes) and the public signing key (33 bytes).

## Errors

Match the `groups` and `record` errors with `errors.Is`. Match the `ratchet` types with `errors.As`.

| Error | Returned when |
|---|---|
| `groups.ErrNilSenderKeyStore` | The cipher has no store |
| `groups.ErrNilSenderKeyRecord` | The store returned nil to `Encrypt` or `Decrypt` |
| `groups.ErrNilSenderKeyState` | The selected state is nil |
| `groups.ErrInvalidSenderKeySession` | The state has no chain key (`Encrypt`) |
| `groups.ErrNoSenderKey` | The record has no states (`Decrypt`) |
| `record.ErrNoSenderKeys` | The record has no states (`Encrypt`) |
| `record.ErrNoSenderKeyForID` | No state has the key ID of the message |
| `groups.ErrUnrecognizedMessageVersion` | The message version differs from the version of the state |
| `groups.ErrSignatureVerification` | The signature is not valid |
| `groups.ErrOldCounter` | The message key was used, evicted, or never held |
| `groups.ErrTooManyFutureMessages` | The jump is more than `maxForwardJumps` |
| `*ratchet.ErrChainTooLong` | The iteration counter is at its maximum |
| `*ratchet.ErrEmptyChainKey` | The chain key has no material |
| `*ratchet.MissingKeyError` | A stored chain key is absent or has no material, or a stored message key structure is nil |

`groups.ErrNoSenderKeyForID` is exported, but no code returns it. Errors from the store, the serializer, `pkg/cipher` and `pkg/protocol` are returned unchanged.

## Persistence

The caller implements `store.SenderKey`. `Encrypt`, `Decrypt`, `Create` and `Process` each load and store a whole record. The package takes no locks. Callers must serialize operations that use the same record.

`LoadSenderKey` returns a nil record and a nil error when no record exists. The session builder then makes a new record. The cipher returns `ErrNilSenderKeyRecord`.

`Decrypt` changes the loaded record before it decrypts: getting the message key advances the chain, buffers skipped keys or removes a buffered key. If a later step fails, `Decrypt` returns without `StoreSenderKey`. The stored record stays unchanged only if `LoadSenderKey` returns a record that the store does not keep, and `StoreSenderKey` keeps its own copy. `record.SenderKey` has no copy method. A store that keeps records in memory can keep the bytes from `Serialize` and load with `NewSenderKeyFromBytes`, as `examples/group-messaging` does. Buffered keys then go through the storage format described below.

The library never releases a record that `LoadSenderKey` returned or that `StoreSenderKey` accepted. When `LoadSenderKey` returns nil, `GroupSessionBuilder.Create` and `Process` make a new record and pass it to `StoreSenderKey`; once accepted, it is the store's. If `StoreSenderKey` returns an error, the library releases a record it made itself. A store that keeps its own copy of what `StoreSenderKey` receives, such as the serialized bytes, calls `Destroy()` once on a received record it did not hand out, after the call that stored it has returned: at the next `LoadSenderKey` for that name or when the store is closed, as `examples/group-messaging` does. A store that hands out a record it does not keep, such as one decoded with `NewSenderKeyFromBytes`, calls `Destroy()` on it at the next `LoadSenderKey` for that sender key name, when the call that loaded it has returned. A store that keeps records in memory calls `Destroy()` on an entry it replaces with a different record. `GroupCipher` passes the record that `LoadSenderKey` returned back to `StoreSenderKey`, so such a store must not call `Destroy()` when the entry is the record it is given. `Destroy()` releases guarded memory and is safe to call twice and on nil.

Structures that go to and from the serializer hold guarded memory. Their owner must call `Zeroize()`.

The protobuf storage format keeps only the iteration and the seed of a buffered message key. A buffered key that was loaded from this format has no IV and no cipher key, and `GroupCipher` does not derive them again. This is a known gap: an out-of-order message that needs such a key does not decrypt, and `Decrypt` returns `*cipher.ErrCipherInvalidKeySize`. The [serialization](../serialization/engineering.md) page describes the format and its bounds.

## Tests

The tests are next to the code: `pkg/groups/*_test.go` and `pkg/groups/ratchet/*_test.go`, with more under `pkg/groups/state/`.
