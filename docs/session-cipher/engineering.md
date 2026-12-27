# Session cipher: engineering

> **Status: NORMATIVE** · Scope: go-libsignal · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

The overview is in [architecture.md](architecture.md). The Go API is in [api.md](api.md).

## Encrypt

1. Load the session record for the remote address.
2. Get the sender chain key from the current session state.
3. If SPQR is active (`PqRatchetState` is not empty), advance it with `spqr.Send()` and derive the message keys with the PQR salt.
4. Encrypt the plaintext with AES-256-CBC. The cipher key and the IV come from the message keys.
5. Build a `SignalMessage` with the ciphertext, ratchet key, counters, MAC and optional PQR ratchet key.
6. If the session has an unacknowledged pre-key message:
   - Check the age of the session, if it has a timestamp. If it is older than 30 days (`maxUnacknowledgedSessionAge`), return `ErrStaleSession`.
   - Wrap the `SignalMessage` in a `PreKeySignalMessage` with the pending pre-key data.
7. Advance the sender chain key with `NextKey()`.
8. If an identity store is configured, verify trust with `IsTrustedIdentity(address, key, DirectionSending)`. If the key is trusted, call `SaveIdentity`. If not, return `ErrUntrustedIdentity`. The cipher does not store the session with the advanced chain key, but the record that `LoadSession` returned has already changed. See [the store's record](#the-stores-record).
9. Store the updated session record.

## Decrypt

The methods of the cipher are entry points to the same procedure:

| Method | Session | Trust check and store |
|---|---|---|
| `Decrypt`, `DecryptAndGetKey` | Stored session | Yes |
| `DecryptPreKeyMessage` | Session from the message, new or already set up | Yes, through the builder and `DeferredActions` |
| `DecryptWithRecord`, `DecryptWithRecordPreKey` | Record from the caller | No |
| `DecryptWithState` | One state from the caller | No |

`DecryptPreKeyMessage` handles a complete `PreKeySignalMessage`:

1. Call `builder.Process()` to set up the session without storing it.
2. Decrypt the inner `SignalMessage`.
3. Only on success, call `DeferredActions.Complete()` to commit the side effects. The caller must not call it again.

### One state

`DecryptWithState` decrypts with one session state. It first checks that the state has a sender chain and that the version of the message is the session version. Then it works on a clone:

1. Look for a stored skipped message key for the sender's ratchet key and counter. If there is one, use it. If it has seed material, SPQR is active and the message carries PQR data, advance SPQR with `spqr.Recv()` and derive the keys again with the PQR salt. Continue with step 6.
2. If the state has no receiver chain for the sender's ratchet key, perform a [DH ratchet step](#dh-ratchet).
3. If SPQR is active and the message carries PQR data, advance it with `spqr.Recv()`. This happens before the MAC is verified, because the message keys depend on the PQR salt.
4. If the chain is behind the counter of the message, move it forward and store each skipped key.
5. Derive the message keys for the counter.
6. Verify the MAC. When the cipher has both addresses, it calls `VerifyMacWithAddresses`, which also compares the addresses in the message with them. That comparison needs addresses on the wire: if the message carries no addresses (field 6), the call succeeds after the MAC check alone. This keeps messages from senders that do not bind addresses readable.
7. Decrypt the ciphertext with the cipher key and the IV.
8. Clear the pending pre-key data of the session.
9. Commit the clone.

A caller that must refuse messages without addresses checks before it decrypts. Deserialize the message, then test `len(msg.Addresses()) == 0` on the `*protocol.SignalMessage`, or on `WhisperMessage()` of a `*protocol.PreKeySignalMessage`, and drop the message if it is empty. The cipher has no option that refuses such messages itself.

### Clone and commit

```go
workingState, err := sessionState.Clone()
// ... attempt decrypt on workingState ...
sessionState.CommitClone(workingState) // commit on success
```

The Double Ratchet specification (section 3.5) says: "If an exception is raised then the message is discarded and changes to the state object are discarded."

`State.Clone()` serializes the state and deserializes it again. On success, `CommitClone()` moves the fields of the clone into the original and releases the key material that they replace. On failure, `DiscardClone()` destroys the key material of the clone.

Decryption advances chain keys, stores skipped message keys and advances the SPQR state. Without the clone, a failed MAC check would leave the session in a corrupted state.

### Fallback to previous states

A record holds the current state and [previous states](../state-and-stores/engineering.md#archived-states). `decryptWithRecordAndType()` searches them:

1. Try the current state.
2. If that fails, the error decides:
   - `ErrDuplicateMessage` and `protocol.ErrAddressMismatch` are returned at once.
   - For a `protocol.PREKEY_TYPE` message, return `ErrNoValidSessions`. A pre-key message creates a new session, so previous states are irrelevant.
   - For any other error, try each previous state. The same two errors stop this search.
3. If a previous state succeeds, make it the current state with `PromoteOldSession()`.
4. If no state succeeds, return `ErrNoValidSessions`.

## Identity trust checks

These checks run when an identity store is configured:

- **Encrypt:** after the chain key is advanced in the loaded record and before `StoreSession`. If the check fails, `Encrypt` returns without calling `StoreSession`.
- **Decrypt** (`Decrypt` and `DecryptAndGetKey`): after the decrypted state is committed to the loaded record and before `StoreSession`. If the check fails, the plaintext is not returned and `StoreSession` is not called.
- **Pre-key messages** (`DecryptPreKeyMessage`): `Builder.Process` checks trust with the identity store of the builder, before decryption.

After a successful check, `SaveIdentity` is called. For pre-key messages, `DeferredActions.Complete()` calls it.

### The store's record

`Encrypt`, `Decrypt` and `DecryptAndGetKey` change the record that `LoadSession` returns before they call `StoreSession`. When they return an error first, from the trust check or from an earlier step such as `ErrStaleSession` in `Encrypt`, they do not call `StoreSession`, but the loaded record has changed.

For direct use of the cipher, `LoadSession` must therefore return a detached record: a copy that the store does not keep, made with `record.Session.Copy()` or by serializing the stored record and deserializing it with `record.NewSessionFromBytes`. `StoreSession` keeps the record it receives or its own copy; [store contracts](../state-and-stores/engineering.md#sessions) says which suits which entry point. A store that hands out the record it keeps has already changed when the call fails. The [session facade](../session-facade/engineering.md) has the same requirement.

The library never releases a record that `LoadSession` returned or that it passed to `StoreSession`, because it cannot tell a copy from a record the store keeps. A store that hands out copies owns them: it calls `Destroy()` on the copy it handed out at the next `LoadSession` for that address, when the call that loaded it has returned, and on the entry that `StoreSession` replaces or `DeleteSession` removes, unless that entry is the record it is given. A store that keeps its own copy never releases the record passed to `StoreSession`, which the caller may still use. One exception: when `StoreSession` returns an error, the library takes it that the store kept nothing and releases only a record it made itself: the copy that `Builder.Process` made, which `Cipher.DecryptPreKeyMessage` passed to `StoreSession`. The record that `LoadSession` returned, which `Cipher.Encrypt`, `Cipher.Decrypt`, `Cipher.DecryptAndGetKey` and `Builder.ProcessBundle` pass, stays the store's, and after an error from `DeferredActions.Complete()` its record stays the caller's. A store that keeps the record it was given must not return an error from `StoreSession`. `Destroy()` releases guarded memory and is safe to call twice and on nil. `examples/simple-session` shows such a store.
When `StoreSession` succeeds and a later step fails (`SaveIdentity`, `MarkKyberPreKeyUsed` or `RemovePreKey`), `DecryptPreKeyMessage` returns its `DeferredActions` together with the error and a nil plaintext, and does not release the record it passed to `StoreSession`. A caller whose store keeps the record it receives leaves that record alone: the store owns it. A caller whose store keeps its own copy calls `Destroy()` on `DeferredActions.SessionRecord`, as on success. In every other error case the `DeferredActions` are nil: when `StoreSession` itself fails, or an earlier step does, the library releases the copy that `Process` made.

## DH ratchet

When a new ratchet key arrives from the remote party, `getOrCreateChainKey()` in `pkg/session/SessionCipher.go` performs a double step:

1. Compute a DH shared secret from the sender's new ratchet key and our current ratchet private key.
2. Derive a new root key and the receiver chain key from it with `RootKey.CreateChain()`.
3. Generate a new ephemeral key pair for our next sender chain.
4. Compute another DH shared secret from the sender's new ratchet key and our new private key.
5. Derive a new root key and the sender chain key.
6. Update the session state with the root key, the receiver chain and the sender chain. The previous counter becomes the index of the old sender chain minus one, and at least 0.

`CreateChain()` in `pkg/keys/root/RootKey.go`:

- Performs an X25519 agreement and rejects an all-zero shared secret with a constant-time check.
- Derives 64 bytes (`ChainDerivedSecretsSize`, 2 x 32) with HKDF. The salt is the current root key. The info string is `KdfInfo`, `"WhisperRatchet"`.
- Returns a `session.KeyPair` with the new root key and chain key. There is no `InitialPQRKey` here; only [session setup](../session-setup/engineering.md#initial-keys) derives one.
- Wipes the intermediate DH secrets.
- Returns `ErrEmptyRootKey` if the root key is empty.

## Symmetric ratchet

The code is in `pkg/keys/chain/ChainKey.go`.

**Next chain key.** `NextKey()` computes `HMAC-SHA256(chain_key, 0x02)` and increments the index by 1. It destroys the old chain key.

**Message keys.** `MessageKeys()` computes `HMAC-SHA256(chain_key, 0x01)` and passes the result through HKDF with the info string `"WhisperMessageKeys"`. The 80 bytes of output are:

| Bytes | Use |
|---|---|
| 0 to 31 | AES-256 cipher key |
| 32 to 63 | HMAC-SHA256 MAC key |
| 64 to 79 | AES-256-CBC IV |

The seeds `0x01` and `0x02` are `messageKeySeed` and `chainKeySeed`.

**With SPQR.** `MessageKeysWithSalt(pqrSalt)` uses the PQR key as the HKDF salt. `MessageKeys()` uses no salt. The salt binds the message keys to the state of the post-quantum ratchet.

The PQR data of a skipped message is not known yet. When the message that moves the chain has a PQR salt, `MessageKeysWithSeed()` derives the keys of the skipped messages. It keeps the HMAC output as seed material next to the derived keys. When the message arrives, `DeriveMessageKeysFromSeed()` derives the keys again with the right salt.

The message key functions return `ErrEmptyChainKey`, `ErrEmptySeed` or `ErrDestroyedChainKey` when their input cannot give a key. `NextKey()` returns no error and panics instead.

## Limits

| Constant | Value | Meaning | Defined in |
|---|---|---|---|
| `maxFutureMessages` | 25000 | Largest forward jump in one chain | `pkg/session/SessionCipher.go` |
| `maxMessageKeys` | 2000 | Skipped message keys kept per receiver chain | `pkg/state/record/SessionState.go` |
| `maxReceiverChains` | 5 | Receiver chains kept per session state | `pkg/state/record/SessionState.go` |

- **Forward jump:** if the counter of a message is more than `maxFutureMessages` ahead of the chain index, `DecryptWithState` returns `ErrTooFarIntoFuture`. A session with the local identity has no such limit, because messages between linked devices can have large gaps.
- **Skipped keys:** when the chain moves forward, `SetMessageKeys()` stores each skipped key. Above `maxMessageKeys`, the oldest key is removed. There is no limit across chains other than the product of the two limits.
- **Duplicates:** if the chain index is past the counter and no key is stored for the counter, the key was already used. The cipher returns `ErrDuplicateMessage`. It does the same when SPQR reports a duplicate under these conditions.

## Key memory

Root keys, chain keys and message keys are in locked memory, created with `secret.New()`. This function:

- Allocates a guarded memory region for the key.
- Zeroizes the source slice after the copy.
- Returns a value with `Destroy()` for explicit cleanup.

Lifecycle:

- `chain.Key.NextKey()` destroys the old chain key after it derives the next one.
- `root.Key.Zeroize()` and `chain.Key.Zeroize()` destroy a key explicitly.
- The caller of a method that returns `*message.Keys` must call `Zeroize()` on them.

## Errors

Errors that `pkg/session` creates are of type `*session.Error`. Match them with `errors.Is` and these sentinels. Errors from the stores and from other packages, such as `ratchet`, `kem`, `spqr` and `protocol`, are returned unchanged, with one exception: the methods that decrypt with a record return only `ErrDuplicateMessage` and `protocol.ErrAddressMismatch` from the decryption of a state, and replace all other errors with `ErrNoValidSessions`. These methods are `Decrypt`, `DecryptAndGetKey`, `DecryptPreKeyMessage`, `DecryptWithRecord` and `DecryptWithRecordPreKey`. The errors of pre-key processing are in [session setup: engineering](../session-setup/engineering.md#errors).

| Sentinel | Condition |
|---|---|
| `ErrNoSession` | `Decrypt` or `DecryptAndGetKey` found no session for the address |
| `ErrNoValidSessions` | No session state could decrypt the message |
| `ErrUninitializedSession` | `DecryptWithState` got a session state without a sender chain |
| `ErrWrongMessageVersion` | `DecryptWithState` got a message whose version is not the session version |
| `ErrTooFarIntoFuture` | `DecryptWithState` got a message whose counter is more than `maxFutureMessages` ahead of the chain |
| `ErrDuplicateMessage` | The message key was already used |
| `ErrUntrustedIdentity` | The remote identity key failed the trust check |
| `ErrStaleSession` | The unacknowledged session is older than 30 days |
| `ErrOldCounter` | Defined but not returned |
| `ErrMaxSkippedKeysExceeded` | Defined but not returned. A receiver chain evicts its oldest key instead |

## Tests

The tests are next to the code in `pkg/session/*_test.go` and `pkg/keys/*/*_test.go`.
