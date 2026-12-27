# ZK credentials: engineering

> **Status: NORMATIVE** · Scope: go-libsignal · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

The exported functions are in [api.md](api.md). Section numbers refer to the paper of Chase, Perrin and Zaverucha.

## System parameters

`SystemParams` has the shared generator points `G_w`, `G_wprime`, `G_x0`, `G_x1`, `G_V`, `G_z` and `G_y[0..6]`. They are derived from the label `Signal_ZKCredential_ConstantSystemParams_generate_20230410` with the `ShoExt` that `NewShoSha256Ext` returns. `GetSystemParams` computes them once, with `sync.Once`.

Older credential types use **legacy system parameters**: auth, profile key, receipt, PNI, expiring profile key and auth-with-PNI. These are hard-coded in a 544-byte blob (`legacyCredentialSystemHardcoded`), which has 17 Ristretto255 points in the field order of the bincode struct. `GetLegacySystemParams` returns them.

Legacy credentials have `LegacyNumSupportedAttrs` (6) attribute slots. Modern credentials have `NumSupportedAttrs` (7).

## Attributes

Public attributes are hashed into the SHO state. They are not hidden from the server.

| Type | Hashed form |
|---|---|
| `PublicAttributeBytes` | The bytes |
| `PublicAttributeU32` | 4 bytes, big-endian |
| `PublicAttributeU64` | 8 bytes, big-endian |

A hidden attribute is a pair of points `(M1, M2)`. Encryption hides it from the verifying server. The issuing server sees it unless issuance is blind. `PointPairAttribute` is the basic implementation. A credential holds at most `NumSupportedAttrs - 1` = 6 hidden points, which is three hidden attributes.

A revealed attribute is one point. Blind issuance hides it from the issuing server, and the verifying server sees it. `PointAttribute` is the basic implementation. `RoomId` is an example: it hashes the bytes of a room ID to a point with the label `RoomId_20231011`.

## Encryption domains

A `Domain` has an ID string and two generator points `Ga = (G_a1, G_a2)`. `DeriveDefaultGeneratorPoints` derives them from the domain ID with the label `Signal_ZKCredential_Domain_20231011`.

A `KeyPair` encrypts an attribute within a domain:

```
E_A1 = a1 * M1
E_A2 = a2 * E_A1 + M2
```

- `DecryptToSecondPoint` recovers `M2 = E_A2 - a2 * E_A1`. It returns `ErrVerification` if `E_A1` equals the generator point, because then `a1` does not encrypt.
- `InverseKeyPair` returns a key pair whose encryption undoes that of the other: it turns the ciphertext back into `(M1, M2)`. The new domain must have a different ID, otherwise it returns `*ErrMissingInverseDomain`.

## Credential keys

`CredentialPrivateKey` (section 3.1) has the scalars `W`, `Wprime`, `X0`, `X1`, `Y[0..6]` and the point `Wpoint = W * G_w`.

`CredentialPublicKey` has `CW = Wpoint + Wprime * G_wprime` and an array `I`. `I[n]` is `G_V - x0*G_x0 - x1*G_x1 - sum(y_i * G_y_i)`, where the sum runs from `i = 0` to `n + 1`.

There are three ways to generate a key pair:

| Function | Use |
|---|---|
| `GenerateCredentialKeyPair` | From randomness |
| `GenerateCredentialKeyPairFromSHO` | From an SHO that the caller can share between several key pairs. All 7 attribute slots |
| `GenerateCredentialKeyPairFromSHOWithStorage` | As above, for legacy types with fewer attributes. `pkg/zkgroup` uses it to match `ServerSecretParams::generate` in Rust |

In the last one, `storageLen` is the number of y scalars taken from the SHO, which changes how far the state advances. `numAttrs` is the number of `G_y` points used for `I`. If `numAttrs <= LegacyNumSupportedAttrs`, the legacy system parameters are used.

`CredentialCore` computes the MAC, where `t` and `U` come from the SHO:

```
V = Wpoint + (x0 + x1*t) * U + sum(y_i * M_i)
```

## Issuance

`IssuanceProofBuilder` makes a credential and a zero-knowledge proof that it was issued correctly. The statement (section 3.2) has three equations:

1. `C_W = w * G_w + wprime * G_wprime`
2. `G_V - I = x0 * G_x0 + x1 * G_x1 + sum(y_i * G_y_i)`
3. `V = w * G_w + x0 * U + x1 * tU + sum(y_i * M_i)`

Rules:

- At least one hidden attribute is needed. Without one, `Issue` returns `*ErrMissingHiddenAttributes`.
- `AddAttribute` returns `*ErrTooManyHiddenAttributes` above 6 hidden points.
- Each issuance needs fresh randomness. Reusing randomness reveals the private key of the server.
- The client adds the same attributes with the same label. `Verify` returns `ErrVerification` if the proof does not verify.

## Blind issuance

The client blinds an attribute with a `BlindingKeyPair`. The server issues a `BlindedCredential`, and the client unblinds it.

A `BlindedPoint` has `D1 = r * G` and `D2 = r * Y + M`, where `r` is a random nonce and `Y` is the blinding public key. The client calls `StripNonce` and sends only the result: a `BlindedAttributeWithoutNonce`, or a `BlindedPointWithoutNonce` for a revealed attribute.

The blinded credential has the values `(T, U, S1, S2)`:

- `S1 = rprime * G + sum(y_i * D1_i)`
- `S2 = rprime * Y + V + sum(y_i * D2_i)`

Here `V` is the MAC over the attributes that are not blinded. The sums run over the blinded points.

The client computes `S2 - y * S1`, where `y` is the blinding private key. This is the MAC over all attributes, and the `V` of a normal `Credential`.

## Presentation

`PresentationProofBuilder` proves that the client has a credential, without revealing the hidden attributes.

- The client passes the plaintext attribute and its encryption key pair. `Present` computes the ciphertext that the proof refers to.
- The client does not add public attributes. Only the verifier hashes them in, together with the label. The builder takes a label but does not use it.
- The commitment to a hidden point is `C_y_i = z * G_y_i + M_i`, where `z` is a random blinding scalar. For public and revealed attributes it is `C_y_i = z * G_y_i`.
- The proof shows knowledge of `z`, the `t` of the credential, and the encryption key scalars.

| Method | Meaning |
|---|---|
| `AddAttribute` | Hidden attribute. The proof also covers the encryption key |
| `AddAttributeWithoutVerifiedKey` | Hidden attribute. The proof does not show which key was used |
| `AddRevealedAttribute` | Attribute that the verifier sees |

These methods return no error, on the builder and on the verifier. They panic above 6 points.

`PresentationProofVerifier` gets the ciphertext that the client sent. Its `AddAttributeWithoutVerifiedKey` takes the ID of the encryption domain instead of a public key. It computes

```
Z = C_V - Wpoint - x0*C_x0 - x1*C_x1 - sum(y_i * C_y_i) - y0*M0
```

then subtracts `y_i * M_i` for each revealed attribute, and verifies the poksho proof.

## Endorsements

`ServerRootKeyPair` has a scalar `sk` and the public point `PK = sk * G`. `DeriveKey` computes `sk' = (sk + t)^{-1}`, where `t` comes from the tag info SHO. The tag info is a `*ShoExt` that has absorbed the values that the key is bound to. Group send endorsements in `pkg/zkgroup` absorb the expiration. `ServerRootPublicKey.DeriveKey` computes the matching public key `PK' = PK + t * G`.

**Issue.** For each hidden point `E_i` the endorsement is `R_i = sk' * E_i`. Without a hidden point, `IssueEndorsements` returns `*ErrMissingHiddenPoints`. One proof covers all of them:

```
weighted_sum(R) = sk_prime * weighted_sum(E)
G = sk_prime * PK_prime
```

The weights come from a deterministic SHO. They reduce the equations of all points to one.

**Receive.** `Receive` decompresses the points, computes the weights again and verifies the proof. It returns a `*ReceivedEndorsements` with the slices `Compressed` and `Decompressed`, or `ErrVerification`.

**Token.** `ToToken` unblinds the endorsement, `P = aInv * R`, and returns `SHA-256(P.Bytes())[:16]`. The client key comes from `NewClientDecryptionKeyForFirstPoint` for points encrypted with a `KeyPair`, or from `NewClientDecryptionKeyFromBlinding` for points blinded by a scalar.

**Verify.** The server computes `P = sk' * point`, hashes it, and compares it with the token in constant time.

## Wire formats

| Functions | Format |
|---|---|
| `EncodeCredential`, `DecodeCredential` | 96 bytes: scalar T, point U, point V |
| `EncodeCiphertext`, `DecodeCiphertext` | 64 bytes: point EA1, point EA2 |
| `EncodeBlindingPublicKey`, `DecodeBlindingPublicKey` | 32 bytes: point Y |
| `EncodeBlindedPoint`, `DecodeBlindedPoint` | 64 bytes: point D1, point D2 |
| `EncodeBlindedCredential`, `DecodeBlindedCredential` | 128 bytes: scalar T, points U, S1, S2 |
| `EncodeBlindedIssuanceProof`, `DecodeBlindedIssuanceProof` | Blinded credential (128), poksho proof |
| `EncodeBlindedIssuanceProofBincode`, `DecodeBlindedIssuanceProofBincode` | Blinded credential (128), proof length (8, little-endian), poksho proof |
| `EncodeIssuanceProof` | Credential, poksho proof. Encode only |
| `EncodePresentationProof` | Cx0, Cx1, CV (32 each), number of Cy (4, big-endian), Cy values (32 each), proof. Encode only |
| `EncodePresentationProofBincode`, `DecodePresentationProofBincode` | Cx0, Cx1, CV (32 each), number of Cy (8, little-endian), Cy values (32 each), proof length (8, little-endian), proof |
| `SerializeEndorsementResponse`, `DeserializeEndorsementResponse` | Number of points (8, little-endian), points (32 each), proof length (8, little-endian), proof. No reserved byte |

`EncodeBlindedPoint` never writes the nonce, so `R` is nil in a decoded `BlindedPoint`.

`ReadBincodeU64Len` checks every bincode length prefix. The value must fit in an `int`, and the number of elements it gives must fit in the remaining input.

## ShoExt

`ShoExt` wraps `poksho.SHO` and derives group elements:

| Method | Output | Bytes squeezed |
|---|---|---|
| `GetPoint` | `*ristretto255.Element` | 64, mapped with `SetUniformBytes` |
| `GetScalar` | `*ristretto255.Scalar` | 64, reduced modulo the group order |
| `GetPointSingleElligator` | `*ristretto255.Element` | 32, one Elligator map |

Each method also returns an error. `MustGetPoint`, `MustGetScalar` and `MustGetPointSingleElligator` panic instead.

`PointFromSingleElligator` maps 32 bytes with `SetUniformBytes(input || zeros)`. This is `MAP(input) + MAP(zeros)`. `MAP(zeros)` is the identity, so the result is `MAP(input)`.

## Constants

| Constant | Value | Meaning |
|---|---|---|
| `NumSupportedAttrs` | 7 | Maximum attribute points, modern |
| `LegacyNumSupportedAttrs` | 6 | Maximum attribute points, legacy |
| `RandomnessLen` | 32 | Randomness for each call |
| `TokenLen` | 16 | Endorsement token |

## Secrets in memory

- `CredentialPrivateKey` and `BlindingPrivateKey` have a `Zeroize` method that sets their scalars to zero and drops the references.
- `CredentialKeyPair` and `BlindingKeyPair` have a `Zeroize` method that does this for their private key and drops both keys. The key pair must not be used afterwards.
- The caller owns the keys and the randomness, and clears them.

## Errors

`ErrVerification` is a sentinel for a proof, token or decryption that does not verify. `CompressedEndorsement.Decompress` and the decoders of blinded values and blinding public keys also return it, for input that they cannot decode. Check it with `errors.Is`. Its type is `ErrVerificationType`.

The other errors are struct types in `pkg/zkcredential/errors.go`. Check them with `errors.As`. The types that wrap a cause unwrap to it.

| Group | Types |
|---|---|
| Attributes | `ErrMissingHiddenAttributes`, `ErrTooManyHiddenAttributes`, `ErrTooManyAttributes`, `ErrMissingInverseDomain`, `ErrMissingHiddenPoints` |
| Decoding | `ErrCredentialSize`, `ErrCiphertextSize`, `ErrInvalidEncoding`, `ErrSizeConstraint`, `ErrTruncated`, `ErrTruncatedNeed`, `ErrTrailingBytes`, `ErrLengthOverflow`, `ErrLengthExceedsInput`, `ErrEndorsementResponseTruncated`, `ErrEndorsementResponsePointLength`, `ErrEndorsementResponseTrailingBytes` |
| Computation | `ErrProofCreation`, `ErrComputingCredential`, `ErrComputingBaseCredential`, `ErrGeneratingBlindingKey`, `ErrGeneratingBlindingNonce`, `ErrGeneratingRootKey`, `ErrDerivingTagScalar`, `ErrDerivingScalar`, `ErrDerivingPoint`, `ErrSHODerivePoint`, `ErrSHODeriveScalar`, `ErrSingleElligatorInputSize`, `ErrSingleElligatorMap`, `ErrKeyPairTypeAssertion` |

No function in this package returns `ErrEndorsementResponsePointLength` or `ErrTrailingBytes`.

## Tests

The tests are next to the code in `pkg/zkcredential/*_test.go`. `pkg/zkcredential/fuzz_test.go` has the fuzz tests.
