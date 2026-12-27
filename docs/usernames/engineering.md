# Usernames: engineering

> **Status: NORMATIVE** · Scope: exported surface, validation rules, constants and errors of `pkg/usernames` · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

Design and boundaries are in [architecture.md](architecture.md).

## Create a username

```go
u, err := usernames.New("alice.42")

limits := usernames.NewNicknameLimits(3, 32)
u, err = usernames.FromParts("alice", "42", limits)
```

`New` splits at the last dot, checks the characters of the nickname and the format of the discriminator, and computes the scalars. It does not apply length limits other than the 48-byte maximum. `FromParts` also applies the limits, after the other checks. `String()` keeps the case of the nickname.

`NewNicknameLimits` panics if the maximum is more than `MaxNicknameLength` or the minimum is not below the maximum. `DefaultNicknameLimits()` returns 3 to 32. Lengths count bytes.

## Candidates

```go
candidates, err := usernames.CandidatesFrom("alice", usernames.DefaultNicknameLimits())
```

`CandidatesFrom` returns 20 candidates with random discriminators. Within one range the discriminators are distinct.

| Range | Candidates |
|---|---|
| 1 to 99 | 4 |
| 100 to 999 | 3 |
| 1000 to 9999 | 3 |
| each further power of ten, up to 999999999 | 2 |

The values are in `discriminatorRanges` and `candidatesPerRange`.

## Hash and proof

```go
hash := u.Hash() // [32]byte

var randomness [32]byte // filled from crypto/rand by the caller
proof, err := u.Proof(randomness)

err = usernames.VerifyProof(proof, hash)
```

`usernameProofStatement()` builds the statement with `poksho.NewStatement()`. Its scalar names are `username_sha_scalar`, `nickname_scalar` and `discriminator_scalar`. Its point names are `G1`, `G2`, `G3` and `username_hash`. The names are not part of the proof transcript. The transcript holds the index of each scalar and point, in the order of first use in the statement. Point index 0 is the generator `G`, which every statement contains.

The base points come from `compressedBasePointsRaw` and are decompressed when the package loads. `VerifyProof` returns `ProofVerificationFailure{}` for every failure, which includes a hash that is not a valid point.

## Link

```go
entropy, encrypted, err := usernames.CreateForUsername("alice.42", nil)
username, err := usernames.DecryptUsername(entropy, encrypted)
```

With nil entropy, `CreateForUsername` makes 32 random bytes. Neither function validates the username.

| Key | HKDF-SHA-256 info label, no salt |
|---|---|
| encryption, 32 bytes | `Signal Username Link Encryption Key` |
| authentication, 32 bytes | `Signal Username Link Authentication Key` |

The plaintext is a protobuf message with the username and zero-byte padding that together fill 48 bytes. A username of 48 to 61 bytes gets no zero-byte padding. With PKCS#7 padding the ciphertext has 64 bytes, and the whole buffer has 112 bytes. The HMAC comparison and the PKCS#7 check run in constant time.

## Validation rules

| Rule | Error |
|---|---|
| The username contains a dot | `ErrMissingSeparator` |
| The nickname is not empty | `ErrNicknameCannotBeEmpty` |
| The nickname does not start with a digit | `ErrNicknameCannotStartWithDigit` |
| The nickname contains only `a-z`, `A-Z`, `0-9` and `_` | `ErrBadNicknameCharacter` |
| The nickname is not shorter than the minimum | `ErrNicknameTooShort` |
| The nickname is not longer than the maximum | `ErrNicknameTooLong` |
| The discriminator is not empty | `ErrDiscriminatorCannotBeEmpty` |
| The discriminator is not zero | `ErrDiscriminatorCannotBeZero` |
| The discriminator has more than one digit | `ErrDiscriminatorCannotBeSingleDigit` |
| A discriminator of more than two digits has no leading zero | `ErrDiscriminatorCannotHaveLeadingZeros` |
| The discriminator contains only digits | `ErrBadDiscriminatorCharacter` |
| The discriminator fits the integer type | `ErrDiscriminatorTooLarge` |

## Link errors

| Error | Condition |
|---|---|
| `ErrInputDataTooLong` | the username has more than 61 bytes |
| `ErrInvalidEntropyDataLength` | the entropy does not have 32 bytes |
| `ErrUsernameLinkDataTooShort` | the encrypted buffer has 48 bytes or fewer |
| `ErrHmacMismatch` | the HMAC is wrong |
| `ErrBadCiphertext` | decryption or padding failed |
| `ErrInvalidDecryptedDataStructure` | the plaintext does not decode |

## Error types

| Type | Used for |
|---|---|
| `UsernameError` | the validation rules |
| `UsernameLinkError` | the link errors |
| `ProofVerificationFailure` | `VerifyProof` |
| `CryptoError` | a failed random source or cryptographic operation in `CandidatesFrom` and `Proof` |

`CBCDecryptError`, `PKCS7Error` and `ProtobufError` are internal causes. The link functions turn them into the link errors above. `CreateForUsername` returns an error of the random source unchanged.

## Constants

| Constant | Value | Description |
|---|---|---|
| `MaxNicknameLength` | 48 | limit of the base-37 scalar |
| `UsernameLinkEntropySize` | 32 | entropy of a link |
| `usernameLinkKeySize` | 32 | AES-256 key |
| `usernameLinkIVSize` | 16 | AES-CBC IV |
| `usernameLinkHMACLen` | 32 | HMAC-SHA-256 output |
