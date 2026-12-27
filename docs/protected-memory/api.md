# Protected memory: API

> **Status: NORMATIVE** · Scope: go-libsignal · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

This is the Go API of `pkg/util/crypto` and `pkg/util/crypto/secret`. The behavior is in [engineering.md](engineering.md).

## Wiping

```go
func Zeroize(b []byte)
func ZeroizeArray32(b *[32]byte)
func ZeroizeArray64(b *[64]byte)
```

## Secret

`New` wipes its input. The caller owns each secret that a constructor or `Clone` returns, and calls `Destroy()` on it.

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

`NewValue` and `NewOptional` wipe their input. `FromSecret` takes ownership of the secret that it gets.

```go
func NewValue(data []byte) (Secret, error)
func NewOptional(data []byte) (*Secret, error)
func FromSecret(s *Secret) Secret

func (s Secret) IsZero() bool
func (s Secret) MarshalJSON() ([]byte, error)
func (s *Secret) UnmarshalJSON(data []byte) error
```

## Secret32

`NewSecret32FromSlice` wipes its input. `NewSecret32` takes the array by value, so the caller wipes its own array.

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

## Errors

```go
var ErrSecretDestroyed, ErrNilInput, ErrInvalidBudget, ErrAllocatorAlreadySet, ErrAllocatorAfterAllocation *Error

func (e *Error) Is(target error) bool
func (e *Error) Unwrap() error
```

[Engineering](engineering.md) gives the condition for each error.

## Test helpers

`pkg/util/crypto/secret/secrettest` is for tests only. Its functions take a `Borrower`, which is any type with `WithBytes`. No helper returns the secret bytes.

```go
type Borrower interface {
    WithBytes(fn func([]byte) error) error
}

func With(t testing.TB, s Borrower, fn func(b []byte))
func Len(t testing.TB, s Borrower) int
func Empty(s Borrower) bool
func Digest(t testing.TB, s Borrower) [sha256.Size]byte
func Matches(t testing.TB, s Borrower, want []byte) bool
func Same(t testing.TB, a, b Borrower) bool
func IsZero(t testing.TB, s Borrower) bool

func Equal(t testing.TB, s Borrower, want []byte)
func NotEqual(t testing.TB, s Borrower, other []byte)
func SameAs(t testing.TB, a, b Borrower)
func Differ(t testing.TB, a, b Borrower)
func Zeroed(t testing.TB, s Borrower)
```

The last five functions fail the test if the condition is not met. Every function that takes `t` also fails the test if it cannot read the secret.
