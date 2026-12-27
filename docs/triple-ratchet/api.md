# Triple ratchet: API

> **Status: NORMATIVE** · Scope: go-libsignal · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

This is the Go API of `pkg/tripleratchet`. The behavior is in [engineering.md](engineering.md).

## Supply an EC cipher

The value passed to a constructor must implement both interfaces.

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

Pass `mlkembraid.NewMLKEM768IncrementalKEM()` as `kemImpl`. When `Decrypt` fails, it restores the Braid from a snapshot with `mlkembraid.DeserializeBraid`, which always attaches `MLKEM768IncrementalKEM`. With another KEM implementation, such as `IncrementalMLKEM768KEM`, the restore does not bring that implementation back. See [snapshot and restore](engineering.md#snapshot-and-restore).

## Encrypt and decrypt

```go
func (tr *TripleRatchet) Encrypt(plaintext []byte) ([]byte, error)
func (tr *TripleRatchet) Decrypt(compositeMessage []byte) ([]byte, error)
```

## Hybrid keys

```go
func KDFHybrid(ecMK, pqMK *secret.Secret) (*HybridKeys, error)
func KDFHybridECOnly(ecMK *secret.Secret) (*HybridKeys, error)
func (h *HybridKeys) Zeroize()
```
