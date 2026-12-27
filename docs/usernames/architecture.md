# Usernames

> **Status: NORMATIVE** · Scope: username format, hash, proof and encrypted link · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

A username lets a user be found without a phone number. The server stores only a hash of the username. A client proves that it knows the username behind a hash without sending the username, and can share the username as an encrypted link. The API, the validation rules and the errors are in [engineering.md](engineering.md).

## Format

A username is a nickname, a dot and a numeric discriminator, for example `alice.42`. The nickname is not case-sensitive for the hash. The discriminator has at least two digits, is not zero, and has no leading zero, except the two-digit values `01` to `09`.

## Hash

The hash is a compressed Ristretto255 point of 32 bytes:

```
username_hash = username_sha_scalar * G1 + nickname_scalar * G2 + discriminator_scalar * G3
```

| Scalar | Value |
|---|---|
| `username_sha_scalar` | SHA-512 of the lowercase nickname, a zero byte and the discriminator as 8 big-endian bytes, reduced to a scalar |
| `nickname_scalar` | the nickname as a base-37 number |
| `discriminator_scalar` | the discriminator |

In the base-37 number, `_` is 1, `a` to `z` are 2 to 27, and `0` to `9` are 28 to 37. The characters after the first are combined in base 37. The result is multiplied by 27, not 37, before the first character is added, because the first character cannot be a digit. The number fits in a scalar for at most 48 characters.

`G1`, `G2` and `G3` are fixed points in the code.

## Proof

The proof is a zero-knowledge proof of the three scalars in the equation above. It is bound to the 32-byte hash as its message. The verifier learns that the prover knows the scalars, and nothing about their values.

## Link

A username link is an encrypted copy of the username plus 32 bytes of entropy. A server can hold the encrypted part. Only a person who has the entropy can read it.

```
[16-byte IV] [AES-256-CBC ciphertext] [32-byte HMAC-SHA-256]
```

The encryption key and the authentication key come from the entropy through HKDF-SHA-256. The HMAC covers the IV and the ciphertext, and is checked before decryption. The username is padded before encryption, and the ciphertext has 64 bytes for every username that a link accepts, so its size does not show the length of the username.

## What it does not do

- It does not reserve a username or contact a server.
- It does not hide a username from a person who guesses it: the hash is deterministic, so a guess can be tested.
- Decryption of a link does not validate the username inside it. The caller parses it.
