# Triple ratchet: API

> **Status: NORMATIVE** · Scope: go-libsignal · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

This is the Go API of `pkg/tripleratchet`. The behavior is in [engineering.md](engineering.md).

## Supply an EC cipher

The value passed to a constructor must implement both interfaces. If it does not implement `ECCipherSnapshotable`, the constructor returns `*ErrInvalidInput`.

```go
type ECCipher interface {
    SendKey() (ecHeader []byte, messageKey []byte, err error)
    ReceiveKey(ecHeader []byte) (messageKey []byte, err error)
}

type ECCipherSnapshotable interface {
    TakeECSnapshot() ([]byte, error)
    RestoreECSnapshot(data []byte) error
}
```

## Make a ratchet

The initiator calls `NewAlice` and the responder calls `NewBob`. Both use the same shared secret.

```go
func NewAlice(ecCipher ECCipher, sharedSecret []byte, kemImpl mlkembraid.IncrementalKEM, chunkSize int) (*TripleRatchet, error)
func NewBob(ecCipher ECCipher, sharedSecret []byte, kemImpl mlkembraid.IncrementalKEM, chunkSize int) (*TripleRatchet, error)
```

A nil `ecCipher` or `kemImpl`, an empty `sharedSecret` or a `chunkSize` that is not positive returns `*ErrInvalidInput`. The constructors do not erase `sharedSecret`; the caller erases it.

Pass `mlkembraid.NewMLKEM768IncrementalKEM()` as `kemImpl`. When `Decrypt` fails, it restores the Braid from a snapshot with `mlkembraid.DeserializeBraid`, which always attaches `MLKEM768IncrementalKEM`. With another KEM implementation, such as `IncrementalMLKEM768KEM`, the restore does not bring that implementation back. See [snapshot and restore](engineering.md#snapshot-and-restore).

A `TripleRatchet` is not safe for concurrent use.

## Encrypt and decrypt

```go
func (tr *TripleRatchet) Encrypt(plaintext []byte) ([]byte, error)
func (tr *TripleRatchet) Decrypt(compositeMessage []byte) ([]byte, error)
```

A `TripleRatchet` has no serialized form, and the package stores nothing. Its PQ and Braid state live only in the value, so the caller keeps the same value for the whole session. The EC state lives in the `ECCipher` that the caller supplies. If the caller stores that state, it stores it after `Encrypt` returns and before it sends the message, and after `Decrypt` succeeds and before it uses the plaintext.

`Encrypt` changes the EC state, the Braid and the send counter before it returns, and it takes no snapshot. When it returns an error after `SendKey`, those changes stay. `Decrypt` keeps its changes only when it succeeds; see [decrypt](engineering.md#decrypt).

## Hybrid keys

```go
const (
    HybridKeySize = 80
    HMACSize      = 32
)

type HybridKeys struct {
    CipherKey *secret.Secret // 32 bytes
    MacKey    *secret.Secret // 32 bytes
    IV        *secret.Secret // 16 bytes
}

func KDFHybrid(ecMK, pqMK *secret.Secret) (*HybridKeys, error)
func KDFHybridECOnly(ecMK *secret.Secret) (*HybridKeys, error)
func (h *HybridKeys) Zeroize()
```

A nil or destroyed input returns `*ErrInvalidInput`. The functions do not destroy their inputs. The caller owns the returned `HybridKeys` and calls `Zeroize` when done.

## Composite header

```go
type CompositeHeader struct {
    ECHeader  []byte
    PQCounter uint32
    SCKAMsg   *mlkembraid.Message
}
```

The package has no exported function that takes or returns a `CompositeHeader`. The wire format is in [engineering.md](engineering.md).

The error types are listed in [engineering.md](engineering.md#errors).
