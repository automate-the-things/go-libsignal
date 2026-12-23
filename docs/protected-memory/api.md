# Protected memory: API

> **Status: NORMATIVE** · Scope: go-libsignal · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

This is the Go API of `pkg/util/crypto` and `pkg/util/crypto/secret`. The behavior is in [engineering.md](engineering.md).

## Wiping

```go
func Zeroize(b []byte)
func ZeroizeArray32(b *[32]byte)
func ZeroizeArray64(b *[64]byte)
```

## Secret

`New` wipes its input.

```go
func New(data []byte) (*Secret, error)
func NewRandom(size int) (*Secret, error)
func NewEmpty(size int) (*Secret, error)

func (s *Secret) WithBytes(fn func([]byte) error) error
func (s *Secret) Size() int
func (s *Secret) Destroy()
func (s *Secret) IsDestroyed() bool
func (s *Secret) Clone() (*Secret, error)
func (s *Secret) EqualTo(other []byte) bool
```

## Values and JSON

```go
func NewValue(data []byte) (Secret, error)
func NewOptional(data []byte) (*Secret, error)
func FromSecret(s *Secret) Secret

func (s Secret) IsZero() bool
func (s Secret) MarshalJSON() ([]byte, error)
func (s *Secret) UnmarshalJSON(data []byte) error
```

## Secret32

`NewSecret32FromSlice` wipes its input. `NewSecret32` takes the array by value.

```go
func NewSecret32(data [32]byte) (*Secret32, error)
func NewSecret32FromSlice(data []byte) (*Secret32, error)
func NewSecret32Random() (*Secret32, error)

func (s *Secret32) WithBytes(fn func([]byte) error) error
func (s *Secret32) WithArray(fn func(*[32]byte) error) error
func (s *Secret32) Destroy()
func (s *Secret32) IsDestroyed() bool
func (s *Secret32) Clone() (*Secret32, error)
func (s *Secret32) EqualTo(other [32]byte) bool
```

## Budget

```go
func SetAllocator(maxBytes int64) error
```
