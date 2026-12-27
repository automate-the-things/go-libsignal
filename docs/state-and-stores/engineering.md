# State and stores: engineering

> **Status: NORMATIVE** · Scope: go-libsignal · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

The overview is in [architecture.md](architecture.md). The Go API is in [api.md](api.md).

## Session record

`record.Session` holds the session data for one remote address:

| Field | Content |
|---|---|
| `sessionState` | The current `State` |
| `previousStates` | Archived states, at most 40 (`archivedStatesMaxLength`) |
| `fresh` | The record is new and no session was set up yet. It is not serialized: a record from `NewSessionFromBytes`, `NewSessionFromStructure` or `NewSessionFromState` is never fresh |
| `serializer` | The `SessionSerializer` for persistence |

`NewSession()` creates a fresh record. During session setup, `MarkEstablished()` clears the flag. If a session is set up again on the same record, the current state is archived first.

### Archived states

`ArchiveCurrentState()` moves the current state to the front of `previousStates` and installs a new empty state. It clears the pending pre-key data of the state first, so that no stale pre-key data stays in an archived state. This matches the Rust `archive_current_state_inner`.

When there are more than 40 archived states, the oldest is removed and its key material is destroyed.

### Promotion

When an archived state decrypts a message, `PromoteOldSession(index, state)` makes it the current state:

1. It removes the entry at `index` from `previousStates`.
2. It calls `PromoteState()`, which archives the current state and installs the promoted one.

So the same state is never in both places.

`HasSessionState(version, senderBaseKey)` looks for a match in the current and the archived states. If an archived state matches, it is promoted. The comparison of the base keys uses `subtle.ConstantTimeCompare` to prevent timing side channels.

### Copy

`Session.Copy()` makes a deep copy. It clones the current state and all archived states with `State.Clone()`. If a clone fails or panics, it returns an error. It never falls back to a shallow copy.

### Serialization

`Session.Serialize()` converts the record to a `SessionStructure`, which holds `SessionState` and `PreviousStates`, and passes it to the `SessionSerializer`.

## Session state

`record.State` holds the cryptographic state of one session:

| Field | Type | Content |
|---|---|---|
| `sessionVersion` | `int` | Protocol version, 3 or 4. The value 0 is read as 2 |
| `rootKey` | `*root.Key` | Current root key, in locked memory |
| `senderChain` | `*Chain` | Our sending chain: ratchet key pair and chain key |
| `receiverChains` | `[]*Chain` | Receiver chains, at most 5 (`maxReceiverChains`) |
| `previousCounter` | `uint32` | Counter of the last message in the previous sender chain |
| `localIdentityPublic` | `*identity.Key` | Our identity public key |
| `remoteIdentityPublic` | `*identity.Key` | Their identity public key |
| `senderBaseKey` | `ecc.ECPublicKeyable` | Ephemeral base key from session setup |
| `pendingPreKey` | `*PendingPreKey` | Unacknowledged pre-key data |
| `pendingKeyExchange` | `*PendingKeyExchange` | Pending symmetric key exchange |
| `localRegistrationID` | `uint32` | Our registration ID |
| `remoteRegistrationID` | `uint32` | Their registration ID |
| `needsRefresh` | `bool` | Flag from `StateStructure`. The library does not act on it |
| `pqRatchetState` | `*secret.Secret` | Serialized SPQR state, opaque, in locked memory |

### Receiver chains

Each receiver chain belongs to one ratchet public key of the sender. `AddReceiverChain()` appends a chain. When there are more than 5, the oldest is removed and its key material is destroyed. The lookup is a linear scan that compares the bytes of the ratchet keys.

### Skipped message keys

The keys of skipped messages are stored in their receiver chain:

- `HasMessageKeys(senderEphemeral, counter)` reports if there is a key for a ratchet key and counter.
- `SetMessageKeys(senderEphemeral, messageKeys)` stores a copy of a key. The caller keeps its own keys. When a chain has more than 2000 keys (`maxMessageKeys`), the oldest is removed.
- `RemoveMessageKeys(senderEphemeral, counter)` removes a key and returns an independent copy in new locked memory. It returns nil if there is none. If the key has seed material, the copy holds only the seed. The original is destroyed.
- `TotalSkippedMessageKeys()` counts the keys in all receiver chains. No limit depends on it.

### Session with self

`SessionWithSelf()` returns true if the local and remote identity public keys have the same bytes. Linked devices of one user have such sessions. The cipher applies no forward jump limit to them, and the SPQR jump limit is `math.MaxUint32`.

### Clone and commit

`Clone()` serializes the state and deserializes it again, which gives a deep copy. The cipher works on a clone, so that it can discard the changes when decryption fails. A clone of a state with version 0 is a new empty state.

- `CommitClone(clone)` moves the fields of the clone into the original and destroys the key material that they replace.
- `DiscardClone()` destroys the key material of a clone.

End each clone with exactly one of the two. `CommitClone` uses `CopyFrom(source)`, which replaces all fields and takes ownership of the guarded objects in the source.

### Unacknowledged pre-key messages

After the sender sets up a session, the state keeps the pre-key data until the remote party answers:

- `SetUnacknowledgedPreKeyMessageWithKyber` stores the data. `SetUnacknowledgedPreKeyMessage` stores it without the Kyber fields.
- `HasUnacknowledgedPreKeyMessage()` reports if there is any.
- `UnackPreKeyMessageItems()` returns the data to build a `PreKeySignalMessage`. Call it only when `HasUnacknowledgedPreKeyMessage()` is true.
- `ClearUnackPreKeyMessage()` clears it. The cipher calls this after each successful decryption.
- `UnacknowledgedTimestamp()` returns the time of creation in Unix seconds, or 0 if nothing is pending. The cipher uses it to detect a stale session.

### Usable for sending

`HasUsableSenderChain(now, req)` on a record or a state reports if the session can be used to send. Without a sender chain the result is false. The flags add requirements:

| Flag | Requirement |
|---|---|
| `SessionRequireNotStale` | The session has not been unacknowledged for more than 30 days |
| `SessionRequireEstablishedWithPqxdh` | The session was set up with PQXDH |
| `SessionRequireSpqr` | The session has an SPQR state |
| `SessionRequirementsAll` | All of the above |

## Chains

`record.Chain` is one ratchet chain:

- `senderRatchetKeyPair`: a sender chain holds the public and the private key. A receiver chain holds only the public key.
- `chainKey`: the current chain key, in locked memory. It advances with each message.
- `messageKeys`: the stored keys of skipped messages.

`ChainStructure` is the form for serialization. It holds the ratchet key bytes, a `chain.KeyStructure` and `message.KeysStructure` entries. `NewChainFromStructure()` builds a `Chain` from it and copies the private key into a `GuardedECPrivateKey`.

## Pre-key records

| Record | Use |
|---|---|
| `record.PreKey` | One-time pre-key. It is used once in session setup, and removed from the store after the first message decrypts |
| `record.SignedPreKey` | Signed pre-key. It is long-lived, and the application rotates it periodically |
| `record.KyberPreKey` | Kyber-1024 pre-key for PQXDH |

The identity key signs the public key of the signed pre-key and of the Kyber pre-key. The remote party verifies the signature during [session setup](../session-setup/engineering.md). Both are XEdDSA signatures of 64 bytes.

Ownership of Kyber key pairs:

- `NewKyberPreKey` takes ownership of the `*kem.GuardedKeyPair`.
- `GuardedKeyPair()` returns an independent copy in locked memory. The caller must call `Destroy()` on it.
- `KyberPreKey.Destroy()` destroys the key pair of the record.

The `*Structure` types hold private keys as `secret.Secret`. The code that creates a structure must call `Zeroize()` on it after use.

## Store contracts

### Sessions

- For an address without a session, `LoadSession` must return a new record from `record.NewSession` when the store is used with `session.Builder` or `session.Cipher`.
- `StoreSession` persists the record. The library calls it after a successful session setup, encryption or decryption.
- `LoadSession` returns a detached record, a copy that the store does not keep. The builder and the cipher change the loaded record before they call `StoreSession`. When they fail, they skip `StoreSession`, and only a detached record leaves the stored session unchanged. See [the store's record](../session-cipher/engineering.md#the-stores-record).
- The library never releases a record that `LoadSession` returned or that it passed to `StoreSession`, with one exception. When `StoreSession` returns an error, the library takes it that the store kept nothing and releases only a record it made itself: the copy that `Builder.Process` made, which `Cipher.DecryptPreKeyMessage` passed to `StoreSession`. The record that `LoadSession` returned, which `Cipher.Encrypt`, `Cipher.Decrypt`, `Cipher.DecryptAndGetKey` and `Builder.ProcessBundle` pass, stays the store's, and after an error from `DeferredActions.Complete()` its record stays the caller's. A store that keeps the record it was given must not return an error from `StoreSession`. A store that hands out copies calls `Destroy()` on each copy at the next `LoadSession` for that address, and on the entry that `StoreSession` replaces or `DeleteSession` removes, unless that entry is the record it is given. `store.SenderKey` follows a similar rule, with its own cases; see [persistence](../sender-key-groups/engineering.md#persistence).
- In `StoreSession` a store does one of two things, and the entry point decides which:
  - It keeps the record it receives as its own entry, and no longer counts it as a copy it handed out. This suits every entry point. Use this kind with `sealed.SealedSenderDecrypt`, `sealed.SealedSenderDecryptWithKyber`, `sessionmanagement.MessageDecryptPreKey` and the pre-key path of `sessionmanagement.MessageDecrypt`. These call `Cipher.DecryptPreKeyMessage` and do not return its `DeferredActions`, so the caller never gets the record passed to `StoreSession`. Once `StoreSession` has received the record of a `DeferredActions`, it is the store's: the caller does not change it or call `Destroy()` on it.
  - It keeps its own copy, and the caller keeps the record it passed. This suits `Cipher.Encrypt`, `Cipher.Decrypt`, `Builder.ProcessBundle`, and `Builder.Process` with `DeferredActions.Complete()`, where the caller calls `Destroy()` on `DeferredActions.SessionRecord`. `Cipher.DecryptPreKeyMessage` also returns its `DeferredActions` with the error when `StoreSession` succeeded and a later step failed (`SaveIdentity`, `MarkKyberPreKeyUsed` or `RemovePreKey`), and the caller releases that record too. This kind does not suit an entry point that returns no `DeferredActions`, the functions above: there the caller cannot get the passed record back, so its guarded memory stays in use until the process ends.
- `GetSubDeviceSessions` returns the device IDs with a session, except device 1.
- The store must be safe for concurrent use if several goroutines use it. The application must also run one operation at a time for each address.
- `GroupSessionBuilder.Create` and `GroupSessionBuilder.Process` release a sender key record they made for an unknown name when `StoreSenderKey` returns an error. A record that `LoadSenderKey` returned stays the store's, whether `StoreSenderKey` accepts it or not. See [persistence](../sender-key-groups/engineering.md#persistence).

### Identity keys

Trust is normally "trust on first use" (TOFU): the first key of an address is accepted, and a different key later is not. `IsTrustedIdentity` gets a `Direction`, so that a store can have different rules for sending and receiving.

- `SaveIdentity` reports if the key replaced a different one: `IdentityChangeNewOrUnchanged` or `IdentityChangeReplacedExisting`.
- `GetIdentity` returns nil if no key is saved for the address.
- `GetLocalRegistrationId` returns a number from 1 to 16380.

### Pre-keys

- A store must report a missing pre-key, so that session setup can fail with an error. `ErrStoreNotFound` is made for this. For a Kyber pre-key, a nil record without an error makes the builder return `*ErrStoreNotFound` itself. For one-time and signed pre-keys, a nil record is also accepted.
- `LoadPreKey` is called for every new session, with ID 0 when the message has no one-time pre-key ID. See [the one-time pre-key lookup](../session-setup/engineering.md#the-one-time-pre-key-lookup).
- `MarkKyberPreKeyUsed` deletes a one-time Kyber pre-key. A store that holds the record in memory also calls `Destroy()` on it. Session setup works on its own copy.
- `RemovePreKey` deletes a one-time pre-key. A store that holds the record in memory also calls `KeyPair().ZeroizePrivateKey()` on it.
- A last-resort Kyber pre-key is kept. The store remembers each combination of Kyber pre-key ID, signed pre-key ID and base key. When a combination repeats, `MarkKyberPreKeyUsed` returns `ErrLastResortReplay`. The parameters match the Rust signature.

## Errors

| Error | Package | Condition |
|---|---|---|
| `ErrKyberPreKeyTypeMismatch` | `record` | Defined but not returned. A secret key of the wrong length gives `KyberPreKeyDeserializeError` |
| `KyberPreKeyDeserializeError` | `record` | A Kyber pre-key record cannot be read, or its secret key cannot be copied, for example in `Serialize` |
| `RootKeyTypeError` | `record` | `SetRootKey` got an unsupported type |
| `ReceiverChainNotFoundError` | `record` | `SetMessageKeys` or `SetReceiverChainKey` found no receiver chain for the ratchet key |
| `SessionCopyError` | `record` | `Session.Copy()` failed |
| `SignedPreKeyPublicKeyLengthError` | `record` | Defined but not returned. An invalid public key gives an error of `pkg/ecc` |
| `ErrStoreIO` | `store` | A store operation failed. `Op` names it and `Err` is the cause |
| `ErrStoreNotFound` | `store` | A record does not exist. `Op` and `ID` name it |
| `ErrLastResortReplay` | `store` | A last-resort Kyber pre-key was used twice with the same signed pre-key ID and base key |

The errors in `pkg/state/store` are types for store implementations to return. The session builder also returns `*ErrStoreNotFound` when `LoadKyberPreKey` gives a nil record without an error.

## Tests

The tests are next to the code in `pkg/state/record/*_test.go` and `pkg/state/store/*_test.go`.
