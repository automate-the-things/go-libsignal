# Sesame: engineering

> **Status: NORMATIVE** · Scope: go-libsignal · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

The overview is in [architecture.md](architecture.md). The Go API is in [api.md](api.md).

## Limits

| Field | Default | Meaning |
|---|---|---|
| `MaxSend` | 30 days | Sessions this old or older are not used to encrypt |
| `MaxRecv` | 90 days | Inactive sessions this old or older are deleted by `CleanupExpired` |
| `MaxLatency` | 14 days | Grace period before stale records are purged |
| `MaxInactiveSessions` | 40 | Inactive sessions per device |
| `MaxSendRetries` | 3 | Attempts of `SendWithServerLoop` |
| `MaxDevicesPerUser` | 20 | Devices per user |
| `MaxUsers` | 1000 | User records in the store |

`MaxSend` and `MaxRecv` are measured from the creation of the session, not from its last use. `MaxLatency` is measured from the time when a record was marked stale.

`Config.Validate()` requires every field to be positive. It also requires `MaxRecv > MaxSend + 2*MaxLatency`, as the specification does. `NewManager` does not call `Validate()`, so call it on a custom configuration.

### Expiration

When a session reaches `MaxSend`, the next `PrepForEncrypting` or `CleanupExpired` call deactivates it, which moves it to the inactive list. It can still decrypt incoming messages.

When it reaches `MaxRecv`, the next `CleanupExpired` call deletes it. `Receive` does not check `MaxRecv` itself.

The two limits differ because messages can be in flight that were encrypted before the sender knew that the session had expired.

## Concurrency

`Manager` uses a `sync.RWMutex`. All public methods acquire the lock, so callers need no synchronization. Callbacks and `Store` methods run while the lock is held. They must not call back into the same `Manager`. A callback may call the store directly: the manager holds no store lock while a callback runs, and `MemoryStore` takes its own lock only inside each of its methods.

## The local device

By the Sesame specification, a device must not store a `DeviceRecord` for its own device ID. When `WithLocalIdentity` supplies a non-empty user ID:

- `PrepForEncrypting` returns `ErrSelfDevice` for the local device.
- `Send` and `SendWithServerLoop` skip it.

`ReceiveNewSession` does not make this check, so the caller must not pass it the local device.

## PrepForEncrypting

`PrepForEncrypting` makes sure that a valid active session exists for a user and device. It follows section 3.2 of the Sesame specification:

1. Delete the `UserRecord` if it has been stale for `MaxLatency`. Otherwise delete any stale `DeviceRecord` entries unconditionally. The send path does not wait for `MaxLatency`.
2. Create or replace records as needed, also when the identity key changed.
3. If there is no active session, call the `CreateSessionFunc` to set one up from a pre-key bundle.
4. Check the active session against `MaxSend`. If it has expired, deactivate it and create a new session.
5. Return the active `SessionWrapper`.

If the active session has expired and a new one cannot be created, the error matches `ErrSendExpired`. If there was no active session and creation fails, the error matches `ErrNoActiveSession`.

`PrepForEncrypting` takes no snapshot. When session creation fails, it stores the changed record, for example without the stale devices, before it returns the error.

### Identity keys

When `PrepForEncrypting` gets an identity key for a device that has a record, it compares the key with the key of the active session and with the key of the user record. If either differs, it replaces the entire `UserRecord` with an empty one. This discards all sessions of that user. A nil identity key skips the check.

The comparison uses `crypto/subtle.ConstantTimeCompare` to prevent timing side channels.

## Send

`Send` encrypts for a list of devices of one user. It follows section 3.3 of the specification, and restores a snapshot on partial failure:

1. Take a snapshot of the `UserRecord` with `Clone()` before any change.
2. For each device, run the `PrepForEncrypting` steps, which store the `UserRecord`. Then call the `EncryptFunc` with the active session.
3. If any device fails, restore the snapshot, which discards all changes, and return the error.
4. If all succeed, load the `UserRecord` from the store again and store it.

`UserRecord.Clone()` makes a deep copy of all device records and session wrappers. If it fails, `Send` returns the error and does not continue without a snapshot. If the restore fails, `Send` returns a `*RestoreError` that carries both errors.

### Who stores the encrypted session

The manager does not store the session state that the `EncryptFunc` produces. The caller must store it.

The `SessionWrapper` that the callback gets belongs to a `UserRecord` that `PrepForEncrypting` has already stored. After the callbacks, `Send` loads the record from the store again and stores that copy, and `SendWithServerLoop` stores no record after a callback. When the store returns a detached record on load, as the [store contract](#store-contract) requires and `MemoryStore` does, the change that encryption makes to `SessionWrapper.Session()` is lost, and so is the send time that the manager records on the wrapper. The next send then starts again from the state before the encryption.

A caller keeps the change by writing it to the store from inside the `EncryptFunc`, after the encryption succeeds:

1. Before it encrypts, serialize the record from `Session()` of the wrapper, to find the device again in step 3.
2. Encrypt with that record, for example through a `store.Session` that returns this record and keeps what it is given, and `session.NewCipherFromSessionWithLocalAddress`.
3. Load the `UserRecord` from the store, find the device whose active session serializes to the bytes of step 1, call `SetState` on its record with the state of the encrypted record, and store the `UserRecord`.

`Send` and `SendWithServerLoop` then keep this state, because each later step loads the record from the store. If the call fails afterwards, the snapshot restore discards the change together with the others. The [API page](api.md#keep-the-encrypted-session) has the code. The send time on the wrapper is still not kept.

## SendWithServerLoop

`SendWithServerLoop` implements the full iterative send process of the specification, which has 8 steps:

- It encrypts for all known devices that are not stale, except the local device, and sends with the `SendToServerFunc` callback.
- It applies the device list in the response. It marks old devices as stale and sets up sessions for new devices.
- It repeats if there were new devices, for at most `MaxSendRetries` attempts.

Any error restores the snapshot of the `UserRecord` from the start. This includes an unknown user and an exhausted retry limit.

The server response has these fields:

| Field | Meaning |
|---|---|
| `Accepted` | The server accepted the messages. The loop does not act on this field |
| `UserExists` | The user exists. If false, the call returns `ErrUserNotFound` |
| `OldDevices` | Device IDs that are no longer registered |
| `NewDevices` | New device IDs with their identity keys |

When there are no new devices, the loop returns the ciphertexts with a nil error, whatever `Accepted` says. If a rejection must fail the call, the callback must return an error.

## Receive

`Receive` decrypts a ciphertext from a known user and device. It tries the active session first, and then each inactive session in order.

If an inactive session succeeds, `PromoteInactiveSession` makes it active. Promotion checks `MaxSend` first. An expired inactive session stays inactive, even if it can decrypt.

On success, `Receive` stores the record that it loaded, so the change that the `DecryptFunc` made to the session is kept. The record also carries any change that the callback made to a session that failed before, so a `DecryptFunc` must leave the session unchanged when it returns an error. The cipher's `DecryptWithRecord` works on a clone and meets this.

## ReceiveNewSession

`ReceiveNewSession` handles an initiation message, which sets up a new session. The caller passes the `record.Session` that it created from the pre-key message. The method decrypts first, and stores the new session only if decryption succeeds.

## UpdateDeviceList

`UpdateDeviceList` takes the current device IDs of a user. It marks each stored device that is not in the list as stale. It does nothing for a user without a record, and does not create records for new devices.

## CleanupExpired

`CleanupExpired` goes through all stored users and:

1. Removes users that have been stale for `MaxLatency`.
2. Removes devices that have been stale for `MaxLatency`.
3. Deactivates active sessions past `MaxSend`, and then deletes inactive sessions past `MaxRecv`.
4. Removes empty device records, and then empty user records.

Call it periodically.

## Store contract

- `LoadUserRecord` returns a nil record and a nil error when the user does not exist. An error means that the record exists but could not be loaded, for example because a clone failed in `MemoryStore`.
- `StoreUserRecord` returns an error so that a store can report a failure to persist or clone.
- A change to a loaded record must not affect the stored record until `StoreUserRecord` is called. The snapshot and restore depend on this. It is also why the caller must store the session after encryption; see [who stores the encrypted session](#who-stores-the-encrypted-session).

`MemoryStore` clones records on load and on store to meet this contract. If a clone fails, it returns an error that matches `ErrStoreCloneFailed`. It never falls back to a shared pointer.

## Errors

Errors that the package creates are `*SesameError` values with a `Kind` field. Match them with `errors.Is` and a sentinel. A `*SesameError` that wraps another error holds it in `Cause`, and `errors.Unwrap()` returns it.

There are two exceptions:

- When an operation fails and the restore of the snapshot also fails, `Send` and `SendWithServerLoop` return a `*RestoreError` with the fields `OriginalErr` and `RestoreErr`. Match it with `errors.As`. It unwraps to the original error. The store can then hold a partly changed record. The caller must check the record, and repair or delete it, before the next operation for that user.
- Errors from a custom `Store` are returned unchanged.

| Kind | Sentinel | Condition |
|---|---|---|
| `ErrorKindStoreCloneFailed` | `ErrStoreCloneFailed` | A clone failed while the store loaded or saved |
| `ErrorKindSendExpired` | `ErrSendExpired` | The active session reached `MaxSend` and a new one could not be created |
| `ErrorKindNoActiveSession` | `ErrNoActiveSession` | Session creation, the encryption callback or the server callback failed |
| `ErrorKindDecryptionFailed` | `ErrDecryptionFailed` | No session could decrypt |
| `ErrorKindSelfDevice` | `ErrSelfDevice` | A session was requested for the local device |
| `ErrorKindMaxDevicesExceeded` | `ErrMaxDevicesExceeded` | The device limit of a user is reached |
| `ErrorKindMaxUsersExceeded` | `ErrMaxUsersExceeded` | The limit of user records is reached |
| `ErrorKindMaxRetriesExceeded` | `ErrMaxRetriesExceeded` | The send loop used all attempts |
| `ErrorKindUserNotFound` | `ErrUserNotFound` | The server reported that the user does not exist |
| `ErrorKindInvalidConfig` | `ErrInvalidConfig` | The configuration fails validation |

## Tests

The tests are next to the code in `pkg/sesame/*_test.go`.
