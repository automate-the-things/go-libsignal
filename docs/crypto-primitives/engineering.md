# Crypto primitives: engineering

> **Status: NORMATIVE** · Scope: go-libsignal · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

The exported functions are in [api.md](api.md). This page holds the algorithms, formats, limits and errors.

## AES-256-GCM-SIV

**Files:** `pkg/cipher/aesgcmsiv.go`, `pkg/cipher/polyval.go`

The code follows RFC 8452 section 4 for AES-256.

| Constant | Value | Meaning |
|---|---|---|
| `AESGCMSIVKeySize` | 32 | AES-256 key |
| `AESGCMSIVNonceSize` | 12 | 96-bit nonce |
| `AESGCMSIVTagSize` | 16 | 128-bit tag |

1. **Per-message keys** (`derivePolyvalKey`). Six AES blocks are computed from `le32(counter) || nonce` under the master key. The first 8 bytes of each block are joined. Blocks 0 and 1 give the 16-byte POLYVAL key. Blocks 2 to 5 give the 32-byte AES-256 encryption key.
2. **Tag** (`computeTag`). POLYVAL runs over `pad(AAD) || pad(plaintext) || le64(len(AAD)*8) || le64(len(plaintext)*8)`. The result is XORed with the nonce, bit 127 is cleared, and AES encrypts it to give the 16-byte tag. The tag is also the synthetic IV.
3. **Encryption** (`aesGCMSIVCTR`). AES-CTR starts from the tag with bit 127 set. Only the low 32 bits of the counter increment, in little-endian order.
4. **Decryption.** The code decrypts first, computes the tag again from the recovered plaintext, and compares with `subtle.ConstantTimeCompare`. If the tags differ, it wipes the plaintext buffer and returns `ErrAESGCMSIVAuthFailed`.

A plaintext can hold at most `2^36 - 32` bytes. `AESGCMSIVEncrypt` returns `ErrAESGCMSIVPlaintextTooLong` for a longer plaintext.

### Life of the key

`NewAESGCMSIV` keeps the key in locked memory with `secret.New`. The returned value is a `crypto/cipher.AEAD`. Its concrete type is not exported, so reach `Zeroize` through an interface:

```go
aead, err := cipher.NewAESGCMSIV(key)
if err != nil {
    return err
}
defer aead.(interface{ Zeroize() }).Zeroize()
```

As the `cipher.AEAD` contract has it, `Seal` panics on a wrong nonce length or a plaintext that is too long. It also panics after `Zeroize`. `Open` returns an error in every case.

## POLYVAL

**File:** `pkg/cipher/polyval.go`

POLYVAL is the hash function of AES-GCM-SIV (RFC 8452 section 3). It is GHASH with byte-order conversions:

```
POLYVAL(H, X_1, ..., X_s) =
    ByteReverse(GHASH(mulX_GHASH(ByteReverse(H)), ByteReverse(X_1), ..., ByteReverse(X_s)))
```

**Multiplication.** `ghashMul` multiplies in GF(2^128) one bit at a time. No branch depends on secret data. A mask replaces the conditional XOR:

```go
bit := (word >> uint(j)) & 1
mask := uint32(-int32(bit))  // 0xFFFFFFFF when bit=1, 0x00000000 when bit=0
z[0] ^= v[0] & mask
```

The reduction constant is `0xe1000000`, which is `x^7 + x^2 + x + 1` in big-endian `uint32` form. The same mask method applies it when a bit is carried out.

**Key conversion.** `toGHASHKey` computes `mulX_GHASH(ByteReverse(H))`. The multiplication by x is a right shift by one bit. If the lowest bit was set, `0xe1` is XORed into byte 0, again through a mask.

**Speed.** The pure Go multiplication is not tuned for throughput. A deployment with a high volume can replace `ghashMul` with assembly (PCLMULQDQ on x86-64, PMULL on ARM64).

## AES-256-CTR

**File:** `pkg/cipher/aesctr.go`

The counter block holds a 12-byte nonce and a 32-bit big-endian counter:

```
Byte:  [ 0  1  2  3  4  5  6  7  8  9 10 11 | 12 13 14 15 ]
       [              nonce                 | BE counter  ]
```

| Interface | Nonce | First counter | Limit |
|---|---|---|---|
| `AESCTREncrypt`, `AESCTRDecrypt` | 12 zero bytes | 0 | `2^32 * 16` bytes (64 GiB) |
| `AES256CTR` | Set by the caller | `initCtr` | `(2^32 - initCtr) * 16` bytes |

The one-shot functions increment bytes 12 to 15 themselves. `AES256CTR` uses the standard library's CTR and stops the caller before the 32-bit counter would wrap. Both match Rust's `ctr::Ctr32BE<Aes256>` within the limit. Rust wraps without an error past it. The Go code returns `ErrAESCTRInputTooLong`.

The nonce of the one-shot functions is fixed, so a key must encrypt one message only. Sealed sender v1 derives a new key for each use.

## AES-256-GCM

**File:** `pkg/cipher/aesgcm.go`

| Constant | Value | Meaning |
|---|---|---|
| `AESGCMNonceSize` | 12 | 96-bit nonce |
| `AESGCMTagSize` | 16 | 128-bit tag |

`AESGCMEncrypt` returns the ciphertext with the tag at the end. The nonce is not part of the output.

`AES256GCMEncryption` and `AES256GCMDecryption` accept the data in parts. They hold all of it in memory and do the AES-GCM work once, in `ComputeTag` or `VerifyTag`. They do not lower the memory use of a large message. `VerifyTag` returns the plaintext only if the tag is correct.

## AES-256-CBC

**Files:** `pkg/cipher/Cipher.go`, `pkg/cipher/aescbc.go`

Two pairs of functions give the same result. `Encrypt` and `Decrypt` call `AESCBCEncrypt` and `AESCBCDecrypt`. All four accept a 32-byte key only.

| Functions | Parameter order | Used by |
|---|---|---|
| `Encrypt`, `Decrypt` | `(iv, key, data)` | `pkg/session/SessionCipher.go`, `pkg/groups/GroupCipher.go` |
| `AESCBCEncrypt`, `AESCBCDecrypt` | `(key, iv, data)` | `pkg/tripleratchet/triple_ratchet.go`, `pkg/backup/export.go` |

Take care with the parameter order. The compiler cannot see a swap, because both parameters are byte slices.

**Padding.** PKCS#7 always adds padding. An empty plaintext gives one full block. The `Unpad` function of `pkg/internal/pkcs7` checks the padding in constant time. It reads the whole last block whatever the padding length is:

```go
for i := 0; i < blocksize; i++ {
    isPad := subtle.ConstantTimeLessOrEq(i+1, padLen)
    match := subtle.ConstantTimeByteEq(b[len(b)-1-i], padByte)
    good &= (isPad & match) | (1 - isPad)
}
```

**Error rule.** The decrypt functions return distinct errors for a bad length and bad padding. A caller that answers a network peer must turn all of them into one opaque failure.

## HPKE

**File:** `pkg/cipher/hpke.go`

The scheme is RFC 9180 Base mode with X25519, HKDF-SHA256 and AES-256-GCM. The code uses the standard library's `crypto/hpke`.

`Seal` and `Open` use the Signal wire format, which puts a type byte in front:

```
[type_byte | enc (32 bytes) | AEAD ciphertext]
```

One type exists: `0x01`, Base mode with X25519, HKDF-SHA256 and AES-256-GCM. `Open` returns `ErrHPKEUnknownType` for another type. It returns `ErrHPKEInvalidCiphertext` for an input shorter than 49 bytes (type byte, `enc` and tag).

`HPKESeal` and `HPKEOpen` handle `enc` and the ciphertext as separate values, with no type byte.

**Private key.** `NewHPKEReceiver` copies the private key. `Zeroize` wipes that copy and drops the parsed key. `HPKEOpen` wipes its own copy when it returns. The standard library holds a parsed form of the key that code outside it cannot wipe. The garbage collector frees it. The caller must wipe the private key that `HPKEGenerateKeyPair` returns.

## HKDF

**File:** `pkg/kdf/HKDF.go`

HKDF uses SHA-256. `Expand` and `DeriveSecrets` call `golang.org/x/crypto/hkdf`, and `Extract` calls `crypto/hmac`.

| Function | Step | Limits |
|---|---|---|
| `Extract` | Input key material and salt to a 32-byte key | An empty salt means 32 zero bytes |
| `Expand` | A key of at least 32 bytes to the output | At most 8160 bytes (`255 * 32`) |
| `DeriveSecrets` | Both steps | At most 8160 bytes |

`DeriveSecrets` reads the exact output length with `io.ReadFull`. The protocol derives its root keys, message keys and sealed sender keys through it.

`KeyMaterial` holds derived bytes as a cipher key, a MAC key and an IV. The caller fills it from the output of `DeriveSecrets`, and calls `Zeroize` when done.

## Incremental MAC

**File:** `pkg/incrementalmac/incrementalmac.go`

The data is split into chunks of a fixed size. Each chunk boundary gives a MAC over all data from the start to that point:

```
MAC_0 = HMAC(key, chunk_0)
MAC_1 = HMAC(key, chunk_0 || chunk_1)
MAC_2 = HMAC(key, chunk_0 || chunk_1 || chunk_2)
...
MAC_final = HMAC(key, all_data)
```

One HMAC state takes all the input. At a boundary the code copies the inner hash state through `encoding.BinaryMarshaler` and finishes the copy. The running state continues.

`crypto/hmac` does not give access to its inner hash, so `clonableHMAC` builds HMAC (RFC 2104) from an inner hash `H(ipad || data)` and an outer key `K XOR opad`.

| Constant | Value | Meaning |
|---|---|---|
| `DigestLength` | 32 | SHA-256 output |
| `MinChunkSize` | 65536 | 64 KiB, the smallest size that the calculation returns |
| `MaxChunkSize` | 2097152 | 2 MiB, the largest accepted size |

**Hash.** `New` and `NewValidating` use SHA-256. The `WithHash` forms accept SHA-256 or SHA-512.

**Chunk size.** The constructors accept a size from 1 to `MaxChunkSize`. A size below `MinChunkSize` is allowed but makes many MACs. `CalculateChunkSizeForHash` follows the Rust library and aims for 8 KiB of MACs in total. That is 256 chunks for SHA-256 and 128 for SHA-512:

| Data length, with `n` target chunks | Result |
|---|---|
| Less than `n * 64 KiB` | `MinChunkSize` |
| Less than `n * 2 MiB` | `ceil(length / n)` |
| Otherwise | `MaxChunkSize` |

The function panics on a hash that it does not support.

**Validation.** `Validating` compares each MAC with `subtle.ConstantTimeCompare`. After a mismatch it still processes the rest of the data in that call, then returns the error. This avoids a timing difference that shows where the mismatch was. If a chunk ends and no expected MAC is left, it returns `ErrTooFewMACs` at once. `FinalizeValidated` checks the last MAC and requires that exactly one expected MAC is left.

Use `UpdateValidated` and `FinalizeValidated`. `Validating.Update` and `Validating.Finalize` are older forms that return only the error.

## Errors

The errors in these tables are typed structs. Match with `errors.As`, or with `errors.Is` where a sentinel exists. Three errors come from other packages without a change: a wrong tag in `AESGCMDecrypt`, a failure in `HPKEGenerateKeyPair`, and `Open` on an AES-GCM-SIV value after `Zeroize`.

### `pkg/cipher`

| Error | Condition |
|---|---|
| `ErrCipherInvalidKeySize` | The AES-CBC key passed to `Encrypt` or `Decrypt` is not 32 bytes |
| `ErrCipherCiphertextTooShort` | The ciphertext passed to `Decrypt` or `AESGCMDecrypt` is shorter than 16 bytes |
| `ErrCipherInvalidBlockSize`, `ErrCipherInvalidPKCS7Data`, `ErrCipherInvalidPKCS7Padding` | The padding step was given a bad size, bad data or bad padding |
| `ErrAESCBCInvalidKey`, `ErrAESCBCInvalidIVSize` | The key passed to `AESCBCEncrypt` or `AESCBCDecrypt` is not 32 bytes, or the IV of any AES-CBC function is not 16 |
| `ErrAESCBCCiphertextEmpty`, `ErrAESCBCCiphertextNotAligned` | The ciphertext passed to `AESCBCDecrypt` is empty, or the length is not a multiple of 16 bytes. `Decrypt` returns the second one only for a ciphertext longer than 16 bytes |
| `ErrAESCTRKeySize`, `ErrAESCTRInputTooLong` | The key passed to `AESCTREncrypt` or `AESCTRDecrypt` is not 32 bytes, or the input passes the counter limit |
| `ErrInvalidKeyLength`, `ErrInvalidNonceLength` | A key or nonce passed to `NewAES256CTR` or to an AES-GCM function has the wrong length. A tag of the wrong length gives `ErrInvalidNonceLength` |
| `ErrAESGCMAuthFailed` | `VerifyTag` found a wrong tag. `AESGCMDecrypt` returns the standard library's error for a wrong tag |
| `ErrAESGCMSIVKeySize`, `ErrAESGCMSIVNonceSize`, `ErrAESGCMSIVIncorrectNonce` | A key or nonce has the wrong length |
| `ErrAESGCMSIVProtectKey` | The key could not be placed in locked memory |
| `ErrAESGCMSIVPlaintextTooLong`, `ErrAESGCMSIVCiphertextTooShort` | The input length is outside the limits |
| `ErrAESGCMSIVKeyDerivation`, `ErrAESGCMSIVTagComputation` | An internal step failed |
| `ErrAESGCMSIVAuthFailed` | The tag is wrong |

HPKE errors have the type `*ErrHPKE`. `errors.Is` matches them by kind:

| Sentinel | Condition |
|---|---|
| `ErrHPKEInvalidPublicKey`, `ErrHPKEInvalidPrivateKey` | The key is not 32 bytes |
| `ErrHPKESealFailed`, `ErrHPKEOpenFailed` | The operation failed. A low-order public key gives `ErrHPKESealFailed`. A wrong key or changed data gives `ErrHPKEOpenFailed` |
| `ErrHPKEInvalidCiphertext` | The input to `HPKEReceiver.Open` is shorter than 49 bytes. `HPKEOpen` returns `ErrHPKEOpenFailed` for a short input |
| `ErrHPKEUnknownType` | The type byte is not known |
| `ErrHPKEReceiverZeroized` | `Open` was called after `Zeroize` |

### `pkg/kdf`

| Error | Condition |
|---|---|
| `ErrHKDFReadFull`, `ErrShortRead` | `DeriveSecrets` could not read the requested number of bytes. An output above 8160 bytes gives `ErrHKDFReadFull` |
| `ErrHKDFExpand` | `Expand` failed, for example because the output is above 8160 bytes |
| `ErrHKDFInvalidPRK` | The key passed to `Expand` is shorter than 32 bytes |

`ErrLowOrderPoint` and `ErrAllZeroSharedSecret` belong to [X25519 agreement](../elliptic-curves/engineering.md#x25519-agreement).

### `pkg/incrementalmac`

| Error | Condition |
|---|---|
| `ErrChunkSizeTooSmall` | The chunk size is zero or negative |
| `ErrChunkSizeTooLarge` | The chunk size is above `MaxChunkSize` |
| `ErrUnsupportedHash` | The hash is not SHA-256 or SHA-512 |
| `ErrAlreadyFinalized` | `Update` or `Finalize` on an `Incremental` came after `Finalize` |
| `ErrMACMismatch` | A MAC did not match |
| `ErrTooFewMACs` | No expected MAC is left for a chunk, or for the final MAC |
| `ErrUnconsumedMACs` | `FinalizeValidated` found more than one expected MAC left |

## Tests

The tests are next to the code in `pkg/cipher/*_test.go`, `pkg/kdf/*_test.go` and `pkg/incrementalmac/*_test.go`. `pkg/incrementalmac/rust_vectors_test.go` compares the incremental MAC with values from the Rust library's tests. `tests/interop/incremental_mac_test.go` compares it with `crypto/hmac`.
