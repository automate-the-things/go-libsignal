# Secure value recovery: API

> **Status: NORMATIVE** · Scope: go-libsignal · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

This is the Go API of `pkg/svr` and of its client in `pkg/net/svrb.go`. The behavior is in [engineering.md](engineering.md).

Most programs use the client. It connects, sends the requests and checks the responses. `secret` is the package `pkg/util/crypto/secret`, and `crypto` is `pkg/util/crypto`.

## Use the client

```go
func NewSvrBNetClient(connector SvrBConnector, serverIDs []uint64) *SvrBNetClient

func (c *SvrBNetClient) Prepare(password []byte, maxTries uint32) (*svr.OPRFBackup4, error)
func (c *SvrBNetClient) Finalize(ctx context.Context, backup *svr.OPRFBackup4) error
func (c *SvrBNetClient) Restore(ctx context.Context, password []byte) (*secret.Secret, error)
func (c *SvrBNetClient) Query(ctx context.Context) (uint32, error)
func (c *SvrBNetClient) Remove(ctx context.Context) error
```

`Prepare` makes a new random output key. `Restore` returns the same key for the same password. Use this key to encrypt your data. The caller destroys it.

```go
client := net.NewSvrBNetClient(connector, serverIDs)

backup, err := client.Prepare(password, 10)
if err != nil {
    return err
}
defer backup.Zeroize()
// backup.Requests holds the secret shares. Zeroize does not wipe them.
defer func() {
    for _, request := range backup.Requests {
        crypto.Zeroize(request)
    }
}()
// Encrypt your data with backup.Output.
if err := client.Finalize(ctx, backup); err != nil {
    return err
}

// Later, on a new device:
key, err := client.Restore(ctx, password)
if err != nil {
    return err
}
defer key.Destroy()
```

`Finalize`, `Restore` and `Query` need a connection to every server. `Remove` uses the connections that it gets, and does not check the status in the responses.

The client implements `SvrBClient`, which joins five interfaces with one method each:

```go
type SvrBClient interface {
    SvrBPreparer // Prepare
    SvrBBackuper // Finalize
    SvrBRestorer // Restore
    SvrBQuerier  // Query
    SvrBRemover  // Remove
}
```

## Connect the client

The caller implements these interfaces. Return one result for each server, in the order of `serverIDs`.

```go
type SvrBConnector interface {
    Connect(ctx context.Context) ([]SvrBConnectionResult, error)
}

type SvrBConnectionResult struct {
    ServerID  uint64
    Transport SvrBTransport // on success
    Err       error         // on failure
}

type SvrBTransport interface {
    SendBytes(ctx context.Context, data []byte) error
    ReceiveBytes(ctx context.Context) ([]byte, error)
    HandshakeHash() []byte
    Close() error
}

const BackupConnectionDelay = 50 * time.Millisecond
```

Set `Err` to an `*SvrError` to keep its kind and its retry time. The client reports any other error as `SvrBErrorConnect`. When `Connect` itself returns an error, the client returns `SvrBErrorAllConnectionAttemptsFailed`. The [network client](../network-client/api.md) describes `SvrError`. The [attestation API](../attestation/api.md) makes the encrypted connection.

## Client errors

```go
type SvrBError struct {
    Kind           SvrBErrorKind
    TriesRemaining uint32        // for SvrBErrorRestoreFailed
    RetryAfter     time.Duration // for SvrBErrorRateLimited
    Err            error
}

func (e *SvrBError) Error() string
func (e *SvrBError) Unwrap() error
func (e *SvrBError) Is(target error) bool
```

`errors.Is` compares only `Kind`:

```go
if errors.Is(err, &net.SvrBError{Kind: net.SvrBErrorDataMissing}) {
    // A server has no backup.
}
```

The values of `SvrBErrorKind` are `SvrBErrorConnect`, `SvrBErrorRateLimited`, `SvrBErrorService`, `SvrBErrorProtocol`, `SvrBErrorAttestation`, `SvrBErrorRestoreFailed`, `SvrBErrorDataMissing`, `SvrBErrorAllConnectionAttemptsFailed`, `SvrBErrorPreviousBackupDataInvalid`, `SvrBErrorMetadataInvalid` and `SvrBErrorDecryption`. The client does not return the last three. A restore that fails with no tries left has the kind `SvrBErrorProtocol`.

An error of kind `SvrBErrorProtocol` can wrap one of these:

```go
type ErrRequestConnectionMismatch struct {
    Requests    int
    Connections int
}

type ErrNoServerResponse struct {
    ServerIndex int
}
```

## Make a backup

The rest of this page is `pkg/svr`, which has no network code. Send `Requests[i]` to the server `serverIDs[i]`, and keep the responses in the same order.

```go
func NewOPRFBackup4(serverIDs []uint64, password []byte, maxTries uint32) (*OPRFBackup4, error)
func FinalizeBackup4(responses [][]byte) (uint32, error) // the remaining tries
func (b *OPRFBackup4) Zeroize() // destroys Output, not Requests

type OPRFBackup4 struct {
    Requests [][]byte
    Output   *secret.Secret // the output key
}
```

Pass two or more server IDs, each for a server run by an independent operator. `NewOPRFBackup4` also accepts one ID, and that server then receives the whole OPRF key and the whole encryption secret. Do not send all the shares to one operator. It returns `ErrBadData` for no server IDs or a `maxTries` of zero, and `ErrEmptyPIN` for an empty password. `FinalizeBackup4` returns the smallest remaining tries of all the responses.

`Requests` holds the secret shares of every server in ordinary memory. Call `crypto.Zeroize` on each request when you no longer need it, also after an error.

## Restore a backup

```go
func NewRestore1(serverIDs []uint64, password []byte) (*Restore1, error)
func (r *Restore1) Restore2(responses1 [][]byte, handshakeHashes [][]byte) (*Restore2Result, error)
func (r *Restore1) Zeroize()

func (r *Restore2Result) Restore(responses2 [][]byte) (*secret.Secret, error)
func (r *Restore2Result) Zeroize()
```

`Restore1` and `Restore2Result` have a `Requests` field of type `[][]byte`. `Restore2Result` also has `TriesRemaining`. Use the same connections for both rounds, and pass the handshake hash of each one.

```go
r1, err := svr.NewRestore1(serverIDs, password)
if err != nil {
    return err
}
defer r1.Zeroize()
// Send r1.Requests and read responses1.
r2, err := r1.Restore2(responses1, handshakeHashes)
if err != nil {
    return err
}
defer r2.Zeroize()
// Send r2.Requests and read responses2.
key, err := r2.Restore(responses2)
```

```go
func RestoreFull(serverIDs []uint64, password []byte, responses1 [][]byte, handshakeHashes [][]byte, sendRequests func(requests [][]byte) ([][]byte, error)) (*secret.Secret, error)
```

`RestoreFull` makes its own first round state with a new random value. It cannot finish a restore that started with another `NewRestore1` call. Use the steps above.

## Query and remove

```go
type Query4 struct{}

func (Query4) Requests() ([]byte, error)
func (q Query4) RequestsN(n int) ([][]byte, error)
func (Query4) Finalize(responses [][]byte) (uint32, error)

type Remove4 struct{}

func (Remove4) Requests() ([]byte, error)
func (r Remove4) RequestsN(n int) ([][]byte, error)
```

`RequestsN` returns `n` copies of the same request. `Query4.Finalize` returns the smallest remaining tries of all the responses.

## Rotate the shares

Each request type has one field, `Requests`, of type `[][]byte`. `n` is the number of servers and must be more than zero.

```go
func NewRotateStart4(n int, version uint32, oprfDelta, encDelta []byte) (*RotateStart4, error)
func NewRotateCommit4(n int, version uint32) (*RotateCommit4, error)
func NewRotateRollback4(n int, version uint32) (*RotateRollback4, error)

func FinalizeRotateStart4(responses [][]byte) error
func FinalizeRotateCommit4(responses [][]byte) error
func FinalizeRotateRollback4(responses [][]byte) error
```

## Derive keys from a PIN

```go
type Secret [secretSize]byte // 32 bytes

func MasterKey(pin string, secret Secret) ([32]byte, error)
func MasterKeyGuarded(pin string, svrSecret Secret) (*cryptosecret.Secret, error)
func DeriveStorageKey(masterSecret []byte) ([32]byte, error)

func EncryptSecret(key [32]byte, secret Secret) ([]byte, error)
func DecryptSecret(key [32]byte, encrypted []byte) (Secret, error)
```

`cryptosecret` is also `pkg/util/crypto/secret`. `MasterKey` returns `ErrEmptyPIN` for an empty PIN. The caller erases the arrays that `MasterKey` and `DeriveStorageKey` return and the `Secret` that `DecryptSecret` returns, and destroys the result of `MasterKeyGuarded`. Use each key of `EncryptSecret` for one secret only, because the nonce is always zero.

## Hold a single secret

```go
func NewBackup4(secret Secret, maxTries uint32) (*Backup4, error)
func (b *Backup4) Destroy()

type Backup4 struct {
    RequestID []byte
    Entropy   *cryptosecret.Secret
    Secret    *cryptosecret.Secret32
    MaxTries  uint32
}

type Restore4 struct {
    RequestID []byte
    Entropy   *cryptosecret.Secret
}

func (r *Restore4) Destroy()

type EvaluationResult struct {
    Value          Secret
    TriesRemaining uint32
}

func (er *EvaluationResult) Serialize() []byte
```

`NewBackup4` rejects a `maxTries` of zero. It copies the secret into guarded memory, and `Destroy` erases that copy; the caller erases its own copy. `Serialize` writes the remaining tries as a big-endian `uint32`, then the 32-byte value.

## Protocol errors

The errors that `pkg/svr` makes are of type `*Error`. `errors.Is` matches them by kind with these sentinels: `ErrBadData`, `ErrBadResponse`, `ErrBadResponseStatus`, `ErrRestoreFailed`, `ErrNumServers`, `ErrNoUsableVersion`, `ErrEmptyPIN`, `ErrHKDFExpansion`, `ErrCipherCreate`, `ErrDecryption` and `ErrSecretSize`.

```go
func (e *Error) Error() string
func (e *Error) Unwrap() error
func (e *Error) Is(target error) bool
func (e *Error) TriesRemaining() uint32
func (e *Error) Status() ResponseStatus

type ResponseStatus int32

func (s ResponseStatus) String() string
```

The values of `ResponseStatus` are `StatusUnset`, `StatusOK`, `StatusInvalidRequest`, `StatusMissing`, `StatusError`, `StatusRestore1Missing`, `StatusVersionMismatch`, `StatusNotRotating`, `StatusAlreadyRotating`, `StatusMerkleFailure` and `StatusDuplicateVersion`, from 0 to 10.
