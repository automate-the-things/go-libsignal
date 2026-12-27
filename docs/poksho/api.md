# Poksho: API

> **Status: NORMATIVE** · Scope: go-libsignal · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

This is the Go API of `pkg/poksho`. The behavior is in [engineering.md](engineering.md).

## Stateful hash object

```go
func NewShoHmacSha256(label string) *SHO
func NewShoSha256(label string) *SHO

func (s *SHO) Absorb(data []byte)
func (s *SHO) Ratchet()
func (s *SHO) AbsorbAndRatchet(data []byte)
func (s *SHO) SqueezeAndRatchet(length int) []byte
func (s *SHO) Squeeze(length int) []byte
func (s *SHO) Clone() *SHO
func (s *SHO) Zeroize()

func ShoHash(newSho func(string) *SHO, label string, input []byte, outLen int) []byte
```

`ShoHash` makes a new SHO, absorbs the input and squeezes the output in one call:

```go
output := poksho.ShoHash(poksho.NewShoHmacSha256, "label", input, 32)
```

## Statements

```go
func NewStatement() *Statement
func (s *Statement) Add(lhs string, rhsPairs [][2]string)
```

Each pair is a scalar name and a point name. This declares `C_W = w * G_w + wprime * G_wprime`:

```go
st := poksho.NewStatement()
st.Add("C_W", [][2]string{{"w", "G_w"}, {"wprime", "G_wprime"}})
```

## Arguments

```go
func NewScalarArgs() *ScalarArgs
func (sa *ScalarArgs) Add(name string, val *ristretto255.Scalar)

func NewPointArgs() *PointArgs
func (pa *PointArgs) Add(name string, val *ristretto255.Element)
```

`ScalarArgs` holds the secret values. `PointArgs` holds the public points. Do not add the base point `"G"`: it is always included.

```go
scalars := poksho.NewScalarArgs()
scalars.Add("w", w)
scalars.Add("wprime", wprime)

points := poksho.NewPointArgs()
points.Add("G_w", gw)
points.Add("G_wprime", gwprime)
points.Add("C_W", cw)
```

## Prove and verify

```go
func (s *Statement) Prove(scalarArgs *ScalarArgs, pointArgs *PointArgs, message []byte, randomness []byte) ([]byte, error)
func (s *Statement) VerifyProof(proofBytes []byte, pointArgs *PointArgs, message []byte) error
```

`message` is any byte string. The proof is bound to it. `randomness` must be exactly 32 bytes.

## Signatures

```go
func Sign(privateKey *ristretto255.Scalar, publicKey *ristretto255.Element, message, randomness []byte) ([]byte, error)
func Verify(signature []byte, publicKey *ristretto255.Element, message []byte) error
```

A signature is 64 bytes. `randomness` must be exactly 32 bytes.

## Errors

```go
type ProofError struct {
	Kind    error
	Context string
}

type InvalidInputError struct {
	Context string
}

type ScalarSizeError struct {
	Expected int
	Actual   int
}

type ScalarNotCanonicalError struct{}
```

`Prove`, `VerifyProof`, `Sign` and `Verify` return a `*ProofError`. Its `Kind` is one of the `Err...` variables of the package, for example `ErrVerificationFailure`. Each variable points to a type with a longer name, for example `ErrPokshoVerificationFailure`. The full list is in [engineering.md](engineering.md#errors).

## Scalar helpers

```go
func ScalarFromSliceWide(input []byte) ([32]byte, error)
func ScalarFromSliceCanonical(input []byte) ([32]byte, error)
```

Both are deprecated. Use the scalar functions of the `ristretto255` package instead.
