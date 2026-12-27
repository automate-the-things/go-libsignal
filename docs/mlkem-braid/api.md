# ML-KEM Braid: API

> **Status: NORMATIVE** · Scope: go-libsignal · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

This is the Go API of `pkg/mlkembraid`. The behavior is in [engineering.md](engineering.md).

## Start a Braid

The initiator calls `InitAlice` and the responder calls `InitBob`. Both use the same shared secret and the same kind of KEM. Pass `DefaultChunkSize`.

```go
func InitAlice(sharedSecret []byte, kemImpl IncrementalKEM, chunkSize int) (*Braid, error)
func InitBob(sharedSecret []byte, kemImpl IncrementalKEM, chunkSize int) (*Braid, error)
```

An empty secret or a nil KEM gives `ErrInvalidInput`. A chunk size that is not positive gives `ErrChunkSize`.

## Send and receive

Call `Send` for each outgoing message and `Receive` for each incoming one. When the output key is not nil, use it to advance the ratchet, and then destroy it.

```go
func (b *Braid) Send() (*Message, uint64, *OutputKey, error)
func (b *Braid) Receive(msg *Message) (uint64, *OutputKey, error)

type OutputKey struct {
    Epoch uint64
    Key   *secret.Secret
}
```

`Send` returns the message and the sending epoch, which is the latest epoch that the other side is sure to know when it gets the message. `Receive` returns the receiving epoch.

`OutputKey.Epoch` is the epoch of the authenticator, which a round does not change. In a Braid that stays in memory it is 1 in every round. Do not use it to number the keys. See [authenticator](engineering.md#authenticator).

## Inspect and wipe

```go
func (b *Braid) Epoch() uint64
func (b *Braid) StateKind() StateKind
func (b *Braid) Zeroize()
```

## Messages

```go
type Message struct {
    Epoch uint64
    Type  MessageType
    Data  []byte
}

func (m *Message) SerializeSCKA(chainIndex uint32) []byte
func DeserializeSCKA(data []byte) (*Message, uint32, error)
```

## KEM

```go
type IncrementalKEM interface {
    KeyGen() (dk, ekSeed, ekVector []byte, err error)
    Encaps1(ekSeed, hek []byte) (encapsSecret, ct1, sharedSecret []byte, err error)
    Encaps2(encapsSecret, ekSeed, ekVector []byte) (ct2 []byte, err error)
    Decaps(dk, ct1, ct2 []byte) (sharedSecret []byte, err error)
    EKSize() int
    CT1Size() int
    CT2Size() int
    HeaderSize() int
}

func NewIncrementalMLKEM768KEM() *IncrementalMLKEM768KEM // preferred for a Braid in memory
func NewMLKEM768IncrementalKEM() *MLKEM768IncrementalKEM // needed for a stored SPQR state

func Header(ekSeed, ekVector []byte) []byte // for MLKEM768IncrementalKEM
func IncrementalHeader(pk1 []byte) []byte   // for IncrementalMLKEM768KEM
func IncrementalVerifyEKVector(pk1, pk2 []byte) error
```

Both KEM types also have these methods, which the Braid uses to finish an encapsulation in one step. They return `ct1`, `ct2` and the shared secret.

```go
func (k *MLKEM768IncrementalKEM) FullEncaps(ekSeed, ekVector []byte) ([]byte, []byte, []byte, error)
func (k *MLKEM768IncrementalKEM) CompleteEncaps2(encapsSecret, ekSeed, ekVector []byte) ([]byte, []byte, []byte, error)
```

`IncrementalMLKEM768KEM` has two more: `BuildHeader(ekSeed, _ []byte) []byte` and `EKSeedFromHeader(header []byte) []byte`.

The caller owns every secret these functions return (`dk`, `encapsSecret`, the shared secret) and must erase it.

## Chunks

The second argument of both constructors is ignored. The chunk size is always 32 bytes.

```go
func NewEncoder(data []byte, _ int) (*Encoder, error)
func (e *Encoder) NextChunk() []byte
func (e *Encoder) HasMore() bool
func (e *Encoder) TotalChunks() int
func (e *Encoder) Reset()

func NewDecoder(originalLen, _ int) (*Decoder, error)
func (d *Decoder) AddChunk(chunk []byte) error
func (d *Decoder) HasMessage() bool
func (d *Decoder) Message() ([]byte, error)
func (d *Decoder) ReceivedCount() int
func (d *Decoder) TotalChunks() int
func (d *Decoder) Reset()
```

## Authenticator

```go
func NewAuthenticator(epoch uint64, sharedSecret []byte) (*Authenticator, error)
func (a *Authenticator) Update(epoch uint64, updateKey []byte) error
func (a *Authenticator) MacHdr(epoch uint64, header []byte) ([]byte, error)
func (a *Authenticator) MacCt(epoch uint64, ct []byte) ([]byte, error)
func (a *Authenticator) VfyHdr(epoch uint64, header, mac []byte) (bool, error)
func (a *Authenticator) VfyCt(epoch uint64, ct, mac []byte) (bool, error)
func (a *Authenticator) Clone() (*Authenticator, error)
func (a *Authenticator) Epoch() uint64
func (a *Authenticator) Zeroize()

func KDFOK(sharedSecret []byte, epoch uint64) ([]byte, error)
```

## State formats

`Serialize` and `DeserializeBraid` are deprecated. Store the state with [SPQR](../spqr/api.md#stored-state) instead.

```go
func (b *Braid) Serialize() ([]byte, error)
func DeserializeBraid(data []byte) (*Braid, error)
```

`Braid.State`, `BraidFromState`, `NewEncoderFromInner`, `NewDecoderFromInner`, `Encoder.InnerEncoder`, `Decoder.InnerDecoder`, `NumPolyChannels` and the names that start with `Proto` are exported for the SPQR state codec. Other callers do not need them.

## Constants

| Name | Value |
|------|-------|
| `HeaderSize` | 64 (`ek_seed` and `hek`) |
| `MacSize` | 32 |
| `DefaultChunkSize` | 32 |
| `ChunkDataSize` | 32, the payload of one chunk |
| `MaxChunkIndex` | 65535 |
| `EKSeedSize` | 32 |
| `MLKEM768EKSize` | 1152, the `ek_vector` |
| `MLKEM768FullEKSize` | 1184 |
| `MLKEM768CT1Size` | 960 |
| `MLKEM768CT2Size` | 128 |
| `MLKEM768FullCTSize` | 1088 |
| `MLKEM768EncapStateSize` | 2080 |
| `SPQRVersion` | 1, the first byte of a wire message |
| `ProtocolInfo` | `"Signal_PQCKA_V1_MLKEM768"` |

`MessageType` has the values `MessageTypeNone`, `MessageTypeHdr`, `MessageTypeEk`, `MessageTypeEkCt1Ack`, `MessageTypeCt1Ack`, `MessageTypeCt1` and `MessageTypeCt2`. `StateKind` has one value for each state in [engineering.md](engineering.md); both types have a `String` method.

## Errors

The package's own errors are pointers to these types: `ErrInvalidState`, `ErrInvalidEpoch`, `ErrInvalidMessageType`, `ErrMACVerification`, `ErrDecoderIncomplete`, `ErrKEMOperation` (which unwraps to its cause), `ErrInvalidInput`, `ErrChunkSize`, `ErrHeaderFormat`, `ErrChunkFormat`, `ErrChunkIndex`, `ErrChunkCount`, `ErrEpochOverflow`, `ErrEpochOutOfRange`, `ErrSCKADecode` (from `DeserializeSCKA`), and `ErrSerialize` and `ErrDeserialize` (from the deprecated state format).
