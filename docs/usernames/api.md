# Usernames: API

> **Status: NORMATIVE** · Scope: go-libsignal · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

This is the Go API of `pkg/usernames`. The behavior is in [engineering.md](engineering.md), and the design is in [architecture.md](architecture.md).

## Create a username

```go
type Username struct {
    // no exported fields
}

func New(s string) (*Username, error)
func FromParts(nickname, discriminator string, limits NicknameLimits) (*Username, error)
func (u *Username) String() string
```

`New` takes the full text, for example `alice.42`, and splits it at the last `.`. It checks the length of the nickname only against `MaxNicknameLength`. `FromParts` also checks the nickname against `limits`. `String` keeps the case of the nickname and writes the discriminator with at least two digits.

## Nickname limits

```go
const MaxNicknameLength = 48

type NicknameLimits struct {
    // no exported fields
}

func NewNicknameLimits(minLen, maxLen int) NicknameLimits
func DefaultNicknameLimits() NicknameLimits
```

`DefaultNicknameLimits` allows 3 to 32 characters. `NewNicknameLimits` panics if `maxLen` is larger than `MaxNicknameLength`, or if `minLen` is not smaller than `maxLen`.

## Candidates

```go
func CandidatesFrom(nickname string, limits NicknameLimits) ([]string, error)
```

The result has 20 usernames with random discriminators. The function does not check if a username is free.

## Hash and proof

```go
func (u *Username) Hash() [32]byte
func (u *Username) Proof(randomness [32]byte) ([]byte, error)
func VerifyProof(proof []byte, hash [32]byte) error
```

Use new random bytes for each proof. `VerifyProof` returns nil if the proof is valid.

```go
u, err := usernames.New("alice.42")
if err != nil {
    return err
}
var randomness [32]byte
if _, err := rand.Read(randomness[:]); err != nil {
    return err
}
proof, err := u.Proof(randomness)
if err != nil {
    return err
}
err = usernames.VerifyProof(proof, u.Hash())
```

`rand` is `crypto/rand`.

## Username link

```go
const UsernameLinkEntropySize = 32

func CreateForUsername(username string, entropy []byte) ([UsernameLinkEntropySize]byte, []byte, error)
func DecryptUsername(entropy [UsernameLinkEntropySize]byte, encryptedUsername []byte) (string, error)
```

`CreateForUsername` returns the entropy and the encrypted username. Give nil as `entropy` to get new random entropy. Other values must have 32 bytes. The entropy is the key of the link: the caller owns the returned array and must erase it when it no longer needs it.

These functions do not check the format of the username. Give the result of `DecryptUsername` to `New` to check it.

## Errors

`UsernameError` and `UsernameLinkError` are integer types. Their values are constants, so compare them with `errors.Is`.

```go
type UsernameError int
func (e UsernameError) Error() string

type UsernameLinkError int
func (e UsernameLinkError) Error() string
```

| `UsernameError` | Condition |
|---|---|
| `ErrMissingSeparator` | the text has no `.` |
| `ErrNicknameCannotBeEmpty` | the nickname is empty |
| `ErrNicknameCannotStartWithDigit` | the nickname starts with a digit |
| `ErrBadNicknameCharacter` | the nickname has a character that is not allowed |
| `ErrNicknameTooShort` | the nickname is shorter than the limit |
| `ErrNicknameTooLong` | the nickname is longer than the limit |
| `ErrDiscriminatorCannotBeEmpty` | the discriminator is empty |
| `ErrDiscriminatorCannotBeZero` | the discriminator is zero |
| `ErrDiscriminatorCannotBeSingleDigit` | the discriminator has one digit |
| `ErrDiscriminatorCannotHaveLeadingZeros` | the discriminator has more than two digits and starts with zero |
| `ErrBadDiscriminatorCharacter` | the discriminator has a character that is not a digit |
| `ErrDiscriminatorTooLarge` | the discriminator does not fit in 64 bits |

| `UsernameLinkError` | Condition |
|---|---|
| `ErrInputDataTooLong` | the username has more than 61 bytes |
| `ErrInvalidEntropyDataLength` | the entropy does not have 32 bytes |
| `ErrUsernameLinkDataTooShort` | the encrypted username has 48 bytes or fewer |
| `ErrHmacMismatch` | the HMAC is wrong |
| `ErrBadCiphertext` | the decryption failed |
| `ErrInvalidDecryptedDataStructure` | the decrypted data cannot be parsed |

The other errors are structs. Match them with `errors.As`.

```go
type ProofVerificationFailure struct{}
func (e ProofVerificationFailure) Error() string

type CryptoError struct {
    Operation string
    Err       error
}
func (e *CryptoError) Error() string
func (e *CryptoError) Unwrap() error
```

`VerifyProof` returns `ProofVerificationFailure` as a value, not as a pointer. `CryptoError` is returned as a pointer when the random generator fails in `CandidatesFrom` or the creation of a proof fails. `CreateForUsername` returns an error of the random generator unchanged.

`CBCDecryptError`, `PKCS7Error` and `ProtobufError` are also exported, each with a `Detail` string. The functions on this page return a `UsernameLinkError` in their place.
