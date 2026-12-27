# Secure value recovery: engineering

> **Status: NORMATIVE** · Scope: exported surface, KDF labels, memory handling and errors of `pkg/svr`, and the client in `pkg/net/svrb.go` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

Design and boundaries are in [architecture.md](architecture.md).

Requests are serialized `Request4` protobuf messages and responses are serialized `Response4` messages. The schema is in `pkg/svr/svrpb/`.

## Backup: `pkg/svr/backup.go`

`NewOPRFBackup4(serverIDs, password, maxTries)` returns an `*OPRFBackup4`:

| Field | Content |
|---|---|
| `Requests` | one serialized create request for each server |
| `Output` | the output key, a `*secret.Secret` |

The caller calls `Zeroize()` when done. No servers, or zero tries, returns `ErrBadData`. An empty password returns `ErrEmptyPIN`.

`FinalizeBackup4(responses)` checks that every status is OK and returns the smallest number of remaining tries.

## Restore: `pkg/svr/restore.go`

| Step | Call | Result |
|---|---|---|
| 1 | `NewRestore1(serverIDs, password)` | `*Restore1` with `Requests` |
| 2 | `restore1.Restore2(responses1, handshakeHashes)` | `*Restore2Result` with `Requests` and `TriesRemaining` |
| 3 | `restore2.Restore(responses2)` | the output key, a `*secret.Secret` |

`Restore1` and `Restore2Result` each have `Zeroize()`. The number of responses, and of handshake hashes in `Restore2`, must match the number of servers, or the call returns `ErrNumServers`.

`Restore2` counts remaining tries from responses that used a try, which are those with status OK or ERROR. If a status is not OK, it returns `ErrRestoreFailed` with the remaining tries, or `ErrBadResponseStatus` when no response reports tries. `Restore` returns `ErrRestoreFailed` with `TriesRemaining` of the `Restore2Result` when a status is not OK, and `ErrBadResponse` when an encryption share does not have 32 bytes. `Restore2` selects the lowest version that every server has, and returns `ErrNoUsableVersion` when there is none.

`RestoreFull` runs the two phases with a callback for the second round trip.

## Query and remove

`Query4` asks whether a backup exists. `Requests()` returns one message, and `RequestsN(n)` returns `n` identical copies. `Finalize` returns the smallest number of remaining tries.

`Remove4` deletes a backup. It has the same `Requests()` and `RequestsN(n)`, and no finalize step.

## Share rotation

Rotation asks the servers to change their OPRF and encryption shares.

| Step | Request | Response check |
|---|---|---|
| Start | `NewRotateStart4(n, version, oprfDelta, encDelta)` | `FinalizeRotateStart4` |
| Commit | `NewRotateCommit4(n, version)` | `FinalizeRotateCommit4` |
| Roll back | `NewRotateRollback4(n, version)` | `FinalizeRotateRollback4` |

The caller computes the deltas. `NewRotateStart4` sends the same version and deltas to all `n` servers; it does not support a different delta for each server.

## Single-secret types

`Secret` is a `[32]byte`. `Backup4` holds one secret for one request:

| Field | Type | Content |
|---|---|---|
| `RequestID` | `[]byte` | random |
| `Entropy` | `*secret.Secret` | random |
| `Secret` | `*secret.Secret32` | the secret |
| `MaxTries` | `uint32` | limit on the server |

`NewBackup4(secret, maxTries)` rejects zero tries. `Restore4` has `RequestID` and `Entropy`. Both have `Destroy()`. `EvaluationResult.Serialize` returns the remaining tries as 4 big-endian bytes followed by the 32-byte value.

## Keys from a PIN

| Function | Derivation |
|---|---|
| `MasterKey(pin, secret)` | HKDF-SHA256; input SHA-256 of the PIN, salt the SVR secret, info `20221003_Signal_SVR_MasterKey`; 32 bytes |
| `MasterKeyGuarded` | the same key in guarded memory |
| `DeriveStorageKey(masterSecret)` | HKDF-SHA256; no salt, info `20231003_Signal_SVR_StorageKey`; 32 bytes |

An empty PIN returns `ErrEmptyPIN`. An empty master secret returns `ErrBadData`. The SHA-256 value is zeroized after use.

`EncryptSecret(key, secret)` and `DecryptSecret(key, encrypted)` use AES-256-GCM-SIV (RFC 8452) with a zero nonce. This is safe only because each key encrypts one secret. The secret must have exactly 32 bytes. The decrypted buffer is zeroized after the copy.

## Internal derivations: `pkg/svr/crypto.go`

| Function | Derivation |
|---|---|
| `passwordToUniformInput` | HKDF-SHA256, info `Signal_SVR_InputFromPassword_20240823`, 64 bytes |
| `inputHashPt` | maps 64 bytes to a Ristretto255 point with `SetUniformBytes` |
| `authPt` | `inputHashPt(input) * kOprf` |
| `authSecret` | HKDF-SHA256, info `Signal_SVR_MasterAuthorizationKey_20240823`, 32 bytes |
| `authCommitments` | for each server: HKDF-SHA256, info `Signal_SVR_ServerAuthorizationKey_20240823`, then SHA-512 and `SetUniformBytes` |
| `encryptionKey` | HKDF-SHA256, info `Signal_SVR_EncryptionKey_20240823`, 32 bytes |
| `scalarsSummingTo` | random scalars with a given sum |
| `bytesXORingTo` | random byte strings with a given XOR |

These helpers panic when guarded memory or the random source fails.

## Memory handling

- The uniform input, the authentication secret, the encryption secret and the KDF input are kept in guarded memory and destroyed after use.
- The OPRF key, its shares, the zero shares and the commitment scalars are zeroized. `zeroScalar` uses `runtime.KeepAlive`, so the compiler cannot remove the write.
- `bytesXORingTo` zeroizes its temporary buffers. The shares of a backup also exist in the serialized requests. `OPRFBackup4.Zeroize()` destroys only `Output`, so the caller must overwrite `Requests` after it sends them.
- During a restore the encryption shares are joined in an ordinary buffer, and the result moves to guarded memory.

## Protocol errors

`errors.Is` matches by kind.

| Sentinel | Condition |
|---|---|
| `ErrBadData` | an argument is not valid, a response of a backup or a query is not the expected message, or a response of a rotation does not parse |
| `ErrBadResponse` | a response of a restore does not parse or has unexpected content, or a response of a rotation is not the expected message or has no status |
| `ErrBadResponseStatus` | a response status is not OK |
| `ErrRestoreFailed` | the restore failed; the error holds the remaining tries |
| `ErrNumServers` | the number of responses or handshake hashes does not match the number of servers |
| `ErrNoUsableVersion` | no version is common to all servers |
| `ErrEmptyPIN` | the PIN or password is empty |
| `ErrHKDFExpansion` | HKDF failed |
| `ErrCipherCreate` | cipher creation failed |
| `ErrDecryption` | decryption failed |
| `ErrSecretSize` | the decrypted secret has the wrong size |

`Error.TriesRemaining()` and `Error.Status()` return the details.

`ResponseStatus` values: `StatusUnset`, `StatusOK`, `StatusInvalidRequest`, `StatusMissing`, `StatusError`, `StatusRestore1Missing`, `StatusVersionMismatch`, `StatusNotRotating`, `StatusAlreadyRotating`, `StatusMerkleFailure`, `StatusDuplicateVersion`.

## Client: `pkg/net/svrb.go`

`NewSvrBNetClient(connector, serverIDs)` returns a client that implements `SvrBClient`:

| Method | Interface | Action |
|---|---|---|
| `Prepare(password, maxTries)` | `SvrBPreparer` | creates the `OPRFBackup4`; no network |
| `Finalize(ctx, backup)` | `SvrBBackuper` | sends the backup and checks the responses |
| `Restore(ctx, password)` | `SvrBRestorer` | runs both restore phases |
| `Query(ctx)` | `SvrBQuerier` | returns the smallest number of remaining tries |
| `Remove(ctx)` | `SvrBRemover` | sends the delete request to every server that can be reached; it does not examine the status in the responses |

The caller implements two interfaces:

- `SvrBConnector.Connect(ctx)` returns one `SvrBConnectionResult` for each server, with either a transport or an error. The results must be in the order of `serverIDs`, because the client matches requests to transports by position.
- `SvrBTransport` has `SendBytes`, `ReceiveBytes`, `HandshakeHash` and `Close`. It encrypts and decrypts through the Noise session of the attested connection. `HandshakeHash` returns the hash of that handshake.

Each operation except `Prepare` opens new connections, sends its request to all servers in parallel, and closes the connections. `Restore` does this with two requests for each server, one after the other, on the same connections. Errors from closing are ignored. `BackupConnectionDelay` (50 ms) is a suggested delay between connection attempts for the connector; the client does not apply it.

### Client errors

Every method returns an `*SvrBError`, except `Prepare`, which returns the error of `pkg/svr`. `errors.Is` matches by `Kind`.

| Kind | Meaning |
|---|---|
| `SvrBErrorConnect` | a connection failed |
| `SvrBErrorAllConnectionAttemptsFailed` | the connector returned an error |
| `SvrBErrorAttestation` | the attestation failed |
| `SvrBErrorService` | a send or receive failed |
| `SvrBErrorProtocol` | a response is missing or invalid, a status is not OK and no other kind applies, the restore failed with no tries left, or the password of `Restore` is empty |
| `SvrBErrorRateLimited` | the server limits requests; `RetryAfter` is set |
| `SvrBErrorRestoreFailed` | the restore failed and tries are left; `TriesRemaining` is set |
| `SvrBErrorDataMissing` | a server has no backup. `Restore` returns `SvrBErrorRestoreFailed` or `SvrBErrorProtocol` instead when another server reports its remaining tries |
| `SvrBErrorDecryption`, `SvrBErrorMetadataInvalid`, `SvrBErrorPreviousBackupDataInvalid` | defined for callers; the client does not return them |

The connector can also cause `SvrBErrorService`, `SvrBErrorProtocol` and `SvrBErrorAllConnectionAttemptsFailed` with an `*SvrError` of the matching kind. `SvrBErrorAttestation` and `SvrBErrorRateLimited` occur only when the connector sets `Err` of the `SvrBConnectionResult` directly to an `*SvrError`. Any other error, and an `*SvrError` that is wrapped, becomes `SvrBErrorConnect`.

When several servers fail, the client returns the first error in server order. The kinds have an order of severity in `prioritizeError`, which the client does not use. From highest to lowest it is: previous backup data invalid, metadata invalid, decryption, attestation, protocol, rate limited, service, connect, all connection attempts failed, restore failed, data missing.
