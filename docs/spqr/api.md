# SPQR: API

> **Status: NORMATIVE** · Scope: go-libsignal · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

This is the Go API of `pkg/spqr`. The behavior is in [engineering.md](engineering.md).

## Make a state

The initiator uses `DirectionA2B` and the responder uses `DirectionB2A`. Both use the same shared secret. Set `selfSession` when both identity keys are the same.

```go
func InitialState(sharedSecret []byte, direction Direction, selfSession bool) ([]byte, error)
func InitialStateWithParams(params Params) ([]byte, error)
func InitialStateWithBraid(sharedSecret []byte, direction Direction, selfSession bool, braid *mlkembraid.Braid) ([]byte, error)
func InitialStateWithBraidResolved(sharedSecret []byte, direction Direction, selfSession bool, braid *mlkembraid.Braid) ([]byte, error)

type Params struct {
    AuthKey    []byte
    Version    Version
    Direction  Direction
    MinVersion Version
    MaxJump    uint32
    MaxOOOKeys uint32 // has no effect
}
```

The two functions that take a Braid use it up. They wipe it after they write the state, so do not use it again. Make this Braid with `mlkembraid.NewMLKEM768IncrementalKEM()`. The state format does not support the other KEM type.

## Send and receive

```go
type MessageKey = []byte

func Send(serializedState []byte) (newState []byte, pqrMsg []byte, messageKey MessageKey, err error)
func Recv(serializedState []byte, pqrMsg []byte) (newState []byte, messageKey MessageKey, err error)
```

Use the message key as the HKDF salt for the message keys. A nil key means that there is no post-quantum key for this message. Wipe the key after use. Store the new state from `Recv` only after the message is authenticated.

```go
newState, pqrMsg, key, err := spqr.Send(state)
if err != nil {
    return err
}
defer clear(key)
// Derive the message keys with key as the salt, send pqrMsg with the
// message, and store newState.
```

## Read the version

```go
func CurrentVersionOf(serializedState []byte) (CurrentVersion, error)

type CurrentVersion struct {
    Complete   bool
    Version    Version
    MinVersion Version // only while Complete is false
}

const (
    VersionV0 Version = 0 // off
    VersionV1 Version = 1 // on
)
```

## Use the ratchet in memory

These functions work on an `SPQR` value. `Init` makes a state that is resolved to V1. Pass 25000 as `maxJumpLimit` for a normal session.

```go
func Init(sharedSecret []byte, direction Direction, maxJumpLimit uint32) (*SPQR, error)
func InitWithBraid(sharedSecret []byte, direction Direction, maxJumpLimit uint32, braid *mlkembraid.Braid) (*SPQR, error)

func (s *SPQR) Encrypt(epoch uint64) (messageKey *secret.Secret, counter uint32, err error)
func (s *SPQR) Decrypt(epoch uint64, counter uint32) (messageKey *secret.Secret, err error)
func (s *SPQR) ReceiveKey(sckaOutput []byte, newEpoch uint64) error
func (s *SPQR) SendBraid() (pqrMsg []byte, messageKey MessageKey, err error)
func (s *SPQR) RecvBraid(pqrMsg []byte) (messageKey MessageKey, err error)

func (s *SPQR) Epoch() uint64
func (s *SPQR) SkippedKeyCount() int
func (s *SPQR) IsNegotiated() bool
func (s *SPQR) NegotiatedVersion() Version // valid after negotiation
func (s *SPQR) IsDisabled() bool
func (s *SPQR) Braid() *mlkembraid.Braid
func (s *SPQR) SetBraid(braid *mlkembraid.Braid)
func (s *SPQR) Zeroize()
```

`Encrypt` and `Decrypt` return a key, not a ciphertext. The caller destroys it.

## Stored state

```go
func (s *SPQR) Serialize() ([]byte, error)
func Deserialize(data []byte) (*SPQR, error)
func MarshalStateProto(s *SPQR) ([]byte, error)
func UnmarshalStateProto(data []byte) (*SPQR, error)
```

`Serialize` and `Deserialize` call the other two. They return `ErrSerialize` or `ErrDeserialize` with the text of the error.

## Key derivation

```go
func KdfSckaInit(sharedSecret []byte) (rk, cks, ckr *secret.Secret, err error)
func KdfSckaRK(rk *secret.Secret, sckaOutput []byte) (newRK, newCKs, newCKr *secret.Secret, err error)
func KdfSckaCK(ck *secret.Secret, ctr uint32) (mk, nextCK *secret.Secret, err error)
```
