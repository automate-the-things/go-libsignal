# Elliptic curves: engineering

> **Status: NORMATIVE** · Scope: go-libsignal · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

The exported functions are in [api.md](api.md). This page holds the key formats, algorithms and errors.

| Constant | Value | Meaning |
|---|---|---|
| `KeySize` | 33 | Serialized public key: 1 type byte and 32 key bytes |
| `DjbType` | `0x05` | The type byte of a Curve25519 key |
| `VXEdDSASignatureSize` | 96 | VXEdDSA signature |
| `VRFOutputSize` | 32 | VRF output |

## Public keys

`DjbECPublicKey` implements `ECPublicKeyable`. It serializes as `0x05 || 32-byte Montgomery x-coordinate`.

`DecodePoint(bytes, offset)` reads the type byte at the offset and the 32 bytes after it. It returns `ErrInputTooShort` if there is no type byte at the offset, `ErrBadKeyType` for an unknown type and `ErrBadKeyLength` if the key is cut short.

### Canonical check

`IsCanonical` makes the same two checks as the Rust `PublicKey::is_canonical()`:

1. **Torsion-free** (`isTorsionFree`). The code converts the Montgomery x-coordinate to an Edwards y-coordinate with `y = (u-1)/(u+1)`. It rebuilds the Edwards point with sign bit 0, as Rust's `to_edwards(0)` does, and rejects the identity point. It then checks that the point has prime order: `[8]([8^{-1} mod l] * P) == P`. The constant `cofactorInvBytes` holds `8^{-1} mod l` in little-endian order.
2. **In range** (`scalarIsInRange`). The 32 bytes must be a number in `[0, 2^255 - 19)`. A value with bit 255 set is rejected. A value from `p = 2^255 - 19` to `2^255 - 1` is found by this test: byte 0 is at least 237, bytes 1 to 30 are all `0xFF`, and byte 31 is `0x7F`.

`ScalarIsInRange` gives the second check alone.

## Private keys

| Type | Storage | Use |
|---|---|---|
| `GuardedECPrivateKey` | `secret.Secret32` in locked memory | Production. The pairs from `GenerateKeyPair`, `GenerateGuardedKeyPair` and `KeyPairFromBytes` hold it |
| `DjbECPrivateKey` | A plain `[32]byte` | Test vectors only |

`GuardedECPrivateKey` implements `ECPrivateKeyable` and the `keyops` interfaces `Signer`, `VRFSigner`, `KeyAgreement` and `PrivateKey`.

After `Destroy`, `Sign`, `VRFSign`, `Agreement` and `Clone` return `ErrGuardedKeyDestroyed`. Two methods read the key but have no error result: `Serialize` panics and `PublicKey` returns zeros.

`Serialize` returns a plain copy of the key. The caller must wipe it. Constructors that take a `[32]byte` get a copy, so the caller also wipes its own array. `NewGuardedECPrivateKeyFromSecret` takes ownership of the `Secret32`.

### Clamping

Key generation and the constructors `NewDjbECPrivateKey` and `NewGuardedECPrivateKey` clamp the private key:

```go
private[0] &= 248    // clear low 3 bits
private[31] &= 127   // clear bit 255
private[31] |= 64    // set bit 254
```

`NewGuardedECPrivateKeyFromSecret` stores the bytes as they are. Signing and agreement clamp the key again when they use it.

`curve25519.ScalarBaseMult` gives the public key.

### Key pairs

`ECKeyPair` holds an `ECPublicKeyable` and an `ECPrivateKeyable`. `ZeroizePrivateKey` wipes either private key type.

`GuardedECKeyPair` is the recommended type. `KeyOps` gives the `keyops.PrivateKey` interface, which has no method that shows the key bytes.

`KeyPairFromBytes` builds a pair from stored bytes. It does not check that the public key matches the private key.

## XEdDSA

**File:** `pkg/ecc/SignCurve25519.go`

### Sign

1. Compute the Edwards key pair with `SetBytesWithClamping` and `ScalarBaseMult`. Keep the sign bit of the Edwards public key.
2. Compute the nonce `r = hash_1(a || M || Z) mod q`. `hash_1` is SHA-512 with a 32-byte prefix: `0xFE`, then 31 bytes of `0xFF`. `a` is the raw clamped private key, not the reduced scalar. This matches the Rust test vectors.
3. Compute `R = r * B` and `h = SHA-512(R || A || M) mod L`.
4. Compute `s = (r + h*a) mod L`.
5. Put the sign bit into the top bit of `signature[63]`. That bit is always 0 in a scalar below L, so it is free. The verifier uses it to pick the correct Edwards point.

`Z` is 64 random bytes. `CalculateSignature` reads `Z` from `crypto/rand`. `GuardedECPrivateKey.Sign` reads it from its `rand` argument, which must be a cryptographic random source. Both wipe their array with `defer crypto.Zeroize()`. The copy of the key is wiped in the same way. A leaked nonce would let an attacker recover the private key, as with Ed25519. `CalculateSignatureWithRandomness` takes `Z` from the caller, for test vectors and for callers that must control it.

### Verify

1. Reject a public key that is not a canonical field element, which means a value at or above `p = 2^255 - 19`. A key with bit 255 set is rejected too. The Rust library is less strict here and ignores that bit.
2. Take the Edwards sign bit from `signature[63] >> 7`.
3. Convert the Montgomery x-coordinate to an Edwards y-coordinate with `(mont_x - 1) / (mont_x + 1)`, and set the sign bit.
4. Parse R with `edwards25519.Point.SetBytes`, which rejects a point off the curve.
5. Clear the sign bit of s. Reject s if `s[31] & 0xE0 != 0`.
6. Check `[S]B - [h]A == R` with `VarTimeDoubleScalarBaseMult`. This check does not multiply by the cofactor.

## VXEdDSA

**File:** `pkg/ecc/vxeddsa.go`

### Hash functions

The specification defines `hash_i(X) = SHA-512(prefix_i || X)`. Each prefix is 32 bytes.

| Function | First prefix byte | Use |
|---|---|---|
| `hash_1` | `0xFE` | XEdDSA nonce |
| `hash_2` | `0xFD` | Hash to point |
| `hash_3` | `0xFC` | VXEdDSA nonce |
| `hash_4` | `0xFB` | VXEdDSA challenge |
| `hash_5` | `0xFA` | VRF output |

### Sign

1. Compute the Edwards key pair with the sign bit set to 0 (`calculateEdwardsKeyPair`). The code selects the negated scalar with `subtle.ConstantTimeCopy`.
2. `B_v = hashToPoint(A || M)`.
3. `V = a * B_v`. This is the VRF point.
4. `r = hash_3(a || V || Z) mod q`.
5. `R = r * B` and `R_v = r * B_v`.
6. `h = hash_4(A || V || R || R_v || M) mod q`.
7. `s = (r + h*a) mod q`.
8. The VRF output is the first 32 bytes of `hash_5(cV)`, with the cofactor `c = 8`.
9. The signature is `V || h || s`, 96 bytes.

### Verify

1. Clear bit 255 of the Montgomery public key and reject a value that is not canonical. Convert it to Edwards form with sign bit 0.
2. Split the signature into `V (32) || h (32) || s (32)`. Reject it if `V` is not on the curve, or if `h` or `s` is not a canonical scalar.
3. Compute `B_v = hashToPoint(A || M)`.
4. Reject small-order points: `cA == I`, `cV == I` or `B_v == I`.
5. Compute `R = s*B - h*A` and `R_v = s*B_v - h*V`.
6. Compute `h_check = hash_4(A || V || R || R_v || M) mod q`.
7. Compare `h` and `h_check` in constant time.
8. If they match, return the VRF output `hash_5(cV)`, cut to 32 bytes.

For a signature that it rejects, `VXEdDSAVerify` returns `false`, no VRF output and no error. It returns an error only for a nil key or a signature of the wrong length.

### Hash to point

`hashToPoint` works as follows:

1. Hash the input with `hash_2`.
2. Keep bit 255 of the digest as the sign bit, then clear it. The first 32 bytes are now a field element `r`.
3. Apply `elligator2(r)` to get a Montgomery u-coordinate.
4. Convert it to an Edwards y-coordinate with `(u-1)/(u+1)` and rebuild the point with the sign bit.
5. Multiply by the cofactor 8. The result is in the prime-order subgroup.

`elligator2` maps `r` to a u-coordinate, with `A = 486662`:

1. `d = 1 + 2*r^2`. If `d` is 0, use 1.
2. `u1 = -A / d`.
3. `w1 = u1*(u1^2 + A*u1 + 1)`.
4. If `w1` is not a square, use `u2 = -A - u1`.

Every choice uses `field.Element.Select`. The control flow does not depend on the data.

## X25519 agreement

| Function | Input and output |
|---|---|
| `GuardedECPrivateKey.Agreement` | The key is stored in locked memory. The result is a `secret.Secret32` that the caller destroys |
| `kdf.CalculateSharedSecret` | Plain `[32]byte` arrays |

Both functions reject a low-order peer key in two steps. `curve25519.X25519` returns an error for it first. Then the code compares the result with all zeros in constant time (`subtle.ConstantTimeCompare`).

| Step | `Agreement` | `CalculateSharedSecret` |
|---|---|---|
| `curve25519.X25519` fails | `ErrX25519Agreement` | `ErrLowOrderPoint` |
| The result is all zeros | `ErrInvalidKeyAgreement` | `ErrAllZeroSharedSecret` |

`CalculateSharedSecret` gets its arrays by value. It wipes its own copies and the intermediate result. The caller wipes the arrays that it passed and the array that it gets back.

## Interfaces for external keys

**Package:** `pkg/crypto/keyops`

| Interface | Operation | Implemented here by |
|---|---|---|
| `Signer` | XEdDSA signature | `ecc.GuardedECPrivateKey` |
| `VRFSigner` | `Signer` and VXEdDSA signature | `ecc.GuardedECPrivateKey` |
| `KeyAgreement` | X25519 | `ecc.GuardedECPrivateKey` |
| `PrivateKey` | `Signer` and `KeyAgreement` | `ecc.GuardedECPrivateKey` |
| `Decapsulator` | KEM decapsulation | `kem.GuardedSecretKey`. See [KEM](../kem/architecture.md) |
| `Encapsulator` | KEM encapsulation | None |
| `RSASigner` | RSA signature, based on `crypto.Signer` | `SoftwareRSASigner`. See [device transfer](../device-transfer/architecture.md) |

`Destroy` can be called more than once. For a hardware key it does nothing, because the hardware manages the key.

`CalculateSignature` and `VXEdDSASign` take an `ECPrivateKeyable` and read the key bytes. A key that cannot export its bytes cannot go through them. Call its own `Sign` or `VRFSign` method.

## Errors

### `pkg/ecc`

`ErrBadKeyType`, `ErrGuardedKeyAllocation`, `ErrGuardedKeyClone`, `ErrAllocatingSharedSecret`, `ErrReadingRandomness`, `ErrGeneratingKeyMaterial` and `ErrX25519Agreement` are struct types: match a pointer to them with `errors.As`. The others are values for `errors.Is`.

| Error | Condition |
|---|---|
| `ErrInputTooShort`, `ErrBadKeyType`, `ErrBadKeyLength` | `DecodePoint` got a short buffer or an unknown type |
| `ErrSignFailed` | XEdDSA signing gave no result because of an invalid scalar |
| `ErrGuardedKeyDestroyed` | The private key was already destroyed |
| `ErrGuardedKeyAllocation`, `ErrGuardedKeyClone`, `ErrAllocatingSharedSecret` | Locked memory for a key, a clone or a shared secret was refused |
| `ErrReadingRandomness`, `ErrGeneratingKeyMaterial` | `GuardedECPrivateKey.Sign` or `VRFSign` could not read random bytes, or `GenerateGuardedKeyPair` could not. The other functions return the error of the random source unchanged |
| `ErrX25519Agreement`, `ErrInvalidKeyAgreement` | Key agreement failed. See [X25519 agreement](#x25519-agreement) |
| `ErrInvalidVXEdDSASignatureLength` | The VXEdDSA signature is not 96 bytes |
| `ErrHashToPointFailed` | The hash-to-point step failed during signing |
| `ErrInvalidVRFPoint` | Exported, but no function returns it. `VXEdDSAVerify` returns `false` for such a signature |
| `ErrNilPrivateKey`, `ErrNilPublicKey` | `CalculateSignature`, `CalculateSignatureWithRandomness` or `VXEdDSASign` got a nil private key, or `VXEdDSAVerify` got a nil public key |

### `pkg/crypto/keyops`

The type is `*keyops.Error`. An external implementation makes these errors with the `New...Error` constructors. `ErrHardwareKeyExport` has no constructor, so the implementation returns the value itself. `errors.Is` matches an error to its sentinel by kind and ignores the cause text.

| Sentinel | Condition |
|---|---|
| `ErrKeyDestroyed` | The key was already destroyed |
| `ErrUnsupportedOperation` | The key cannot do this operation |
| `ErrHardwareKeyExport` | The caller asked a hardware key for its bytes |
| `ErrSignatureFailed`, `ErrDHFailed`, `ErrDecapsulationFailed` | The operation failed |

## Tests

The tests are next to the code in `pkg/ecc/*_test.go`, `pkg/crypto/keyops/*_test.go` and `pkg/crypto/elligator/*_test.go`. `pkg/ecc/xeddsa_kat_test.go` holds known-answer vectors from the Rust library. `pkg/ecc/vxeddsa_vectors_test.go` holds regression vectors that this implementation generated.
