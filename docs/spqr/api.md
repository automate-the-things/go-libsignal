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
    AuthKey    []byte    // the shared secret, must not be empty
    Version    Version   // checked, but not stored: a pending state reads back as V1
    Direction  Direction
    MinVersion Version   // must not be more than Version
    MaxJump    uint32    // 0 means 25000
    MaxOOOKeys uint32    // has no effect
}

type Direction uint8

const (
    DirectionA2B Direction = iota // String returns "A2B"
    DirectionB2A                  // String returns "B2A"
)
```

`InitialState` sets `MinVersion` to V1, and `MaxJump` to 25000, or to the maximum `uint32` for a self session. An empty shared secret, a nil Braid or a wrong version returns `*ErrInvalidInput`. The functions copy the shared secret, so the caller wipes its own copy.

A serialized state holds secret keys. Wipe each copy when you no longer need it.

The two functions that take a Braid use it up. They wipe it after they write the state, so do not use it again. If the shared secret is empty, they return before this step, and the caller wipes the Braid. Make this Braid with `mlkembraid.NewMLKEM768IncrementalKEM()`. The state format does not support the other KEM type.

## Send and receive

```go
type MessageKey = []byte

func Send(serializedState []byte) (newState []byte, pqrMsg []byte, messageKey MessageKey, err error)
func Recv(serializedState []byte, pqrMsg []byte) (newState []byte, messageKey MessageKey, err error)
```

Use the message key as the HKDF salt for the message keys. A nil key means that there is no post-quantum key for this message. On an error, both functions return nil for all other results, and the caller keeps the old state. Wipe the key after use. Store the new state from `Recv` only after the message is authenticated.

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

type Version uint8

const (
    VersionV0 Version = 0 // off
    VersionV1 Version = 1 // on
)
```

`Version` has a `String` method. A state that is not valid returns `*ErrDeserialize`.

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

`Encrypt` and `Decrypt` return a key, not a ciphertext. The caller destroys it. The caller also wipes the `MessageKey` from `SendBraid` and `RecvBraid`, and its own `sckaOutput` and `sharedSecret`.

`ReceiveKey` accepts each epoch that is more than the current one. Use `Epoch() + 1` when you store the state, because the stored format numbers the epochs without gaps.

`SendBraid` and `RecvBraid` return `*ErrNoBraid` when no Braid is attached. `Braid` returns the attached Braid itself, not a copy, and `Zeroize` wipes it. `SetBraid` does not wipe the Braid that it replaces.

The package also exports `EpochChain`, with a `Zeroize` method, and `SkippedKeyID`, with the fields `Epoch` and `Counter`. No exported function takes or returns them.

## Stored state

```go
func (s *SPQR) Serialize() ([]byte, error)
func Deserialize(data []byte) (*SPQR, error)
func MarshalStateProto(s *SPQR) ([]byte, error)
func UnmarshalStateProto(data []byte) (*SPQR, error)
```

`Serialize` and `Deserialize` call the other two. They return `*ErrSerialize` or `*ErrDeserialize` with the text of the error, and do not wrap it. Empty data is a V0 state.

## Key derivation

```go
func KdfSckaInit(sharedSecret []byte) (rk, cks, ckr *secret.Secret, err error)
func KdfSckaRK(rk *secret.Secret, sckaOutput []byte) (newRK, newCKs, newCKr *secret.Secret, err error)
func KdfSckaCK(ck *secret.Secret, ctr uint32) (mk, nextCK *secret.Secret, err error)

const (
    ChainStartInfo    = "Signal PQ Ratchet V1 Chain  Start" // two spaces
    ChainAddEpochInfo = "Signal PQ Ratchet V1 Chain Add Epoch"
    ChainNextInfo     = "Signal PQ Ratchet V1 Chain Next"
)
```

The caller destroys the returned secrets. The functions do not destroy their inputs. An empty or destroyed input returns `*ErrInvalidInput`.

## Errors

All error types are structs, and the functions return pointers to them. Use `errors.As`.

| Error | Meaning |
|---|---|
| `ErrInvalidInput` | A parameter is not valid |
| `ErrVersionNegotiationFailed` | The other party has no SPQR, and `MinVersion` does not permit V0 |
| `ErrPQRMessage` | The SPQR message is not valid |
| `ErrUnknownEpoch` | There is no chain for this epoch |
| `ErrOldEpoch` | The epoch for `ReceiveKey` is not more than the current one |
| `ErrSendEpochDecreased`, `ErrSendKeyDestroyed` | The send epoch is too old |
| `ErrMaxJump` | The counter is too far ahead |
| `ErrKeyAlreadyRequested`, `ErrKeyTrimmed` | The key for this counter is gone |
| `ErrCounterExhausted`, `ErrEpochOverflow` | A counter is at its maximum |
| `ErrNoBraid` | No Braid is attached |
| `ErrBraidSend`, `ErrBraidRecv`, `ErrEpochAdvance` | A step with the Braid failed. These wrap the error |
| `ErrSerialize`, `ErrDeserialize` | `Serialize` or `Deserialize` failed |
| `ErrProtoMarshalUnknownState`, `ErrProtoMissingField`, `ErrProtoEpochOutOfRange`, `ErrProtoInvalidState`, `ErrProtoChainUnderflow`, `ErrInvalidPrevEncoding` | `MarshalStateProto` or `UnmarshalStateProto` failed |

The package also declares `ErrBraidTooLarge`, `ErrChainNotAvailable`, `ErrDecryptionFailed`, `ErrErroneousDataReceived`, `ErrMacVerifyFailed`, `ErrMaxSkippedKeys` and `ErrVersionMismatch`, but no function returns them.
