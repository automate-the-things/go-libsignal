# Poksho: engineering

> **Status: NORMATIVE** · Scope: go-libsignal · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

The exported functions are in [api.md](api.md).

## Stateful hash object

An SHO holds a 32-byte chaining value (`cv`) and is in one of two modes:

- **ABSORBING**: data goes into an internal hasher.
- **RATCHETED**: the chaining value is final. The SHO is ready to squeeze or to absorb again.

```
[RATCHETED] --Absorb--> [ABSORBING] --Ratchet--> [RATCHETED] --Squeeze--> [RATCHETED]
```

Both constructors absorb the label and ratchet as their first step. This separates the domains of different uses.

| Method | Behavior |
|---|---|
| `Absorb(data)` | Adds data. In RATCHETED mode it first starts a new hasher from the chaining value. Several calls add to the same hasher |
| `Ratchet()` | Ends the absorb phase and updates the chaining value. Does nothing in RATCHETED mode |
| `AbsorbAndRatchet(data)` | Absorbs, then ratchets |
| `SqueezeAndRatchet(length)` | Ratchets first if absorbing. Returns output and updates the chaining value |
| `Squeeze(length)` | Does the same as `SqueezeAndRatchet`. Kept for older callers |
| `Clone()` | Returns a deep copy |
| `Zeroize()` | Clears the state. The SHO must not be used afterwards |

A squeeze with a length of 0 or less returns nil. It still updates the chaining value, as for length 0.

### Variants

The two variants give different output for the same input. They are not interchangeable.

| Step | HMAC-SHA-256 | SHA-256 |
|---|---|---|
| `initHasher(cv)` | HMAC-SHA-256 with `cv` as the key | SHA-256 over 64 zero bytes, then `cv` |
| `ratchetFinalize(h)` | Appends `0x00`, then `cv` is the HMAC | `cv` is `SHA-256(SHA-256(accumulated))` |
| `squeezeBlock(cv, counter)` | `HMAC(cv, counter_be64 \|\| 0x01)` | `SHA-256(pad63 \|\| 0x01 \|\| cv \|\| counter_be64)` |
| `squeezeStateUpdate(cv, outLen)` | `HMAC(cv, outlen_be64 \|\| 0x02)` | `SHA-256(pad63 \|\| 0x02 \|\| cv \|\| outlen_be64)` |

`pad63` is 63 zero bytes.

### Cloning

The SHO does not clone the hasher itself. It keeps the absorbed data until the next ratchet. `Clone` in ABSORBING mode replays that data into a new hasher, which gives the same state.

## Statements

A `Statement` is a system of linear equations. Each equation says that a sum of points, weighted by secret scalars, equals a target point.

Scalars and points have string names. Internally each name maps to a `uint8` index. The Ristretto255 base point is always point 0, with the name `"G"`.

`Add` panics when:

- the left side is empty, or a scalar or point name is empty;
- the equation has no terms, or more than 255;
- the statement would have more than 255 equations;
- the statement would have more than 256 scalars or 256 points.

### Encoding

The statement is encoded to bytes and absorbed into the transcript:

```
[1 byte: num_equations]
  for each equation:
    [1 byte: left side point index]
    [1 byte: num_terms]
      for each term:
        [1 byte: scalar index]
        [1 byte: point index]
```

## Proof generation

`Prove` runs these steps:

1. Start an HMAC-SHA-256 SHO with the label `POKSHO_Ristretto_SHOHMACSHA256`.
2. Absorb the encoded statement and all point values. Ratchet.
3. Clone the SHO. The clone absorbs the randomness and the secret scalars, and ratchets.
4. The clone absorbs the message, ratchets, and squeezes 64 bytes for each scalar. `SetUniformBytes` reduces each block to a nonce scalar.
5. Compute the commitment `R_i = sum(nonce_j * point_j)` for each equation.
6. The original SHO absorbs all `R_i` and the message, ratchets, and squeezes 64 bytes for the challenge scalar.
7. Compute `response_j = nonce_j + witness_j * challenge` for each scalar.
8. Verify the new proof. Return it only if it verifies.

The proof is `32 * (1 + num_scalars)` bytes:

```
[32 bytes: challenge scalar] [32 bytes: response_0] [32 bytes: response_1] ...
```

## Proof verification

`VerifyProof` runs these steps:

1. Check the length. It must be `32 * (1 + num_scalars)`, at least 64 bytes, with at most 256 responses.
2. Parse the challenge (first 32 bytes) and the responses. Every scalar must be canonical.
3. Build the transcript again from the same label, statement and points.
4. Recompute the commitments: `R_i = sum(response_j * point_j) - challenge * left_i`.
5. Absorb them and the message, and squeeze 64 bytes for the challenge.
6. Compare it with the challenge in the proof, using `crypto/subtle.ConstantTimeCompare`.

## Signatures

`Sign` proves the statement `public_key = private_key * G` over the message. `Verify` checks that proof. The signature has one response scalar, so it is 64 bytes.

## Scalar helpers

The scalar field has the order `L = 2^252 + 27742317777372353535851937790883648493`. Ristretto255 and Ed25519 share this value.

- `ScalarFromSliceWide` takes 64 bytes as a little-endian integer and reduces it modulo `L`. It returns 32 little-endian bytes.
- `ScalarFromSliceCanonical` takes 32 bytes and requires a value below `L`.

## Constants

| Constant | Value | Meaning |
|---|---|---|
| `hashLen` | 32 | SHA-256 output length |
| `blockLen` | 64 | Block length of SHA-256 and HMAC-SHA-256 |

## Secrets in memory

- `Zeroize` clears the chaining value and the stored absorbed data, and drops the hasher.
- `Ratchet` clears the stored absorbed data.
- `Clone` copies the secret state. The clone needs its own `Zeroize`.
- The caller owns the secret scalars, the randomness and the output of a squeeze, and clears them.

## Errors

`Prove`, `VerifyProof`, `Sign` and `Verify` return a `*ProofError`. It has a `Kind` and an optional `Context`, and unwraps to its kind. Check the kind with `errors.Is`.

| Kind | Cause |
|---|---|
| `ErrBadArgs` | Bad argument, for example randomness that is not 32 bytes |
| `ErrBadArgsWrongNumberOfScalarArgs` | The number of scalars does not match the statement |
| `ErrBadArgsWrongNumberOfPointArgs` | The number of points does not match the statement |
| `ErrBadArgsMissingScalarArg` | The number of scalars is correct, but a named scalar is missing |
| `ErrBadArgsMissingPointArg` | The number of points is correct, but a named point is missing |
| `ErrVerificationFailure` | The proof is malformed or does not verify |
| `ErrProofCreationVerificationFailure` | A new proof did not verify, for example because the secrets do not fit the points, or the statement has no equations |

The scalar helpers return their own types, which do not unwrap to a kind:

| Type | Cause |
|---|---|
| `ScalarSizeError` | The input is not 64 bytes (wide) or 32 bytes (canonical) |
| `ScalarNotCanonicalError` | The value is `L` or more |

`InvalidInputError` unwraps to `ErrInvalidInput`. It is for general input checks. No function in this package returns it.

## Tests

The tests are next to the code in `pkg/poksho/*_test.go`.
