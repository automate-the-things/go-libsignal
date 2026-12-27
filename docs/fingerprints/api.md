# Safety numbers: API

> **Status: NORMATIVE** · Scope: go-libsignal · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

This is the Go API of `pkg/fingerprint`. The behavior is in [engineering.md](engineering.md).

## Create a fingerprint

```go
const DefaultIterations = 5200

func NewNumericFingerprintGenerator(iterations uint32) (*NumericFingerprintGenerator, error)

type FingerprintGenerator interface {
    CreateFor(
        version uint32,
        localStableID []byte, localKey *identity.Key,
        remoteStableID []byte, remoteKey *identity.Key,
    ) (*Fingerprint, error)

    CreateForMultiple(
        version uint32,
        localStableID []byte, localKeys []*identity.Key,
        remoteStableID []byte, remoteKeys []*identity.Key,
    ) (*Fingerprint, error)
}
```

`*NumericFingerprintGenerator` implements `FingerprintGenerator`. Make it with the constructor. Its zero value has no iteration count and returns an `*InvalidIterationCountError`.

```go
gen, err := fingerprint.NewNumericFingerprintGenerator(fingerprint.DefaultIterations)
if err != nil {
    return err
}
aliceStableID := aliceID.FixedWidthBinary() // [17]byte
bobStableID := bobID.FixedWidthBinary()
fp, err := gen.CreateFor(2, aliceStableID[:], aliceKey, bobStableID[:], bobKey)
if err != nil {
    return err
}
```

Here `aliceID` and `bobID` are `protocol.ServiceId` values. Their constructors and parsers are in [message types](../message-types/api.md#service-ids-and-addresses). Both parties must use the [same encoding](engineering.md#serviceid) of the stable identifier.

## Show the digits

```go
func (f *Fingerprint) Display() *Display
func (d *Display) DisplayText() string
```

`DisplayText` returns 60 digits without spaces. Both parties get the same text.

## Compare a QR code

```go
func (f *Fingerprint) Scannable() *Scannable

func (s *Scannable) Serialize() ([]byte, error)
func (s *Scannable) Compare(scannedData []byte) (bool, error)
```

Put the bytes from `Serialize` in your QR code. Pass the bytes from the QR code of the other party to `Compare`.

```go
match, err := fp.Scannable().Compare(scannedData)
if err != nil {
    return err // not readable, or a different version
}
if !match {
    // The safety numbers are different.
}
```

A mismatch is `false` with a nil error. Check both results.

## Read a payload

```go
func DeserializeScannable(data []byte) (*Scannable, error)

func (s *Scannable) Version() uint32
func (s *Scannable) LocalFingerprint() [scannableFingerprintSize]byte
func (s *Scannable) RemoteFingerprint() [scannableFingerprintSize]byte
```

`scannableFingerprintSize` is not exported. Its value is 32, so the accessors return a `[32]byte`. To verify another party, use `Compare` and not these accessors.

## Build from parts

```go
func NewFingerprint(displayFingerprint *Display, scannableFingerprint *Scannable) *Fingerprint
func NewDisplay(localFingerprint, remoteFingerprint []byte) (*Display, error)
```

A generator calls these for you. `NewDisplay` needs at least 30 bytes in each input.

## Errors

```go
type FingerprintTooShortError struct {
    Length int
}

type InvalidIterationCountError struct {
    Count uint32
}

type ParsingError struct {
    Detail string
}

type VersionMismatchError struct {
    Theirs uint32
    Ours   uint32
}
```

There are no sentinels. The functions return pointers to these types, so match them with `errors.As`:

```go
var versionErr *fingerprint.VersionMismatchError
if errors.As(err, &versionErr) {
    // versionErr.Theirs is the version in the scanned code.
}
```

The conditions are in [engineering.md](engineering.md#errors).
