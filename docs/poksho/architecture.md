# Poksho: architecture

> **Status: NORMATIVE** · Scope: go-libsignal · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

## Problem

Anonymous credentials need proofs such as "I know the secret numbers behind these public points", without showing the numbers. Each credential type needs a different statement. Writing a new proof protocol by hand for each one is slow and easy to get wrong.

## Shape

The name means "proof of knowledge using a stateful hash object (SHO)". `pkg/poksho` has three parts:

- **SHO**: a hash object that absorbs input and squeezes deterministic output. It is similar to a sponge.
- **Statement**: a list of linear equations over Ristretto255 points. From a statement, the package makes and checks a Schnorr-style zero-knowledge proof.
- **Signatures**: a signature is a proof of the one-equation statement `public_key = private_key * G`, bound to a message.

The caller describes what to prove. The package does the protocol.

## Components

| Path | Responsibility |
|---|---|
| `pkg/poksho/sho.go` | SHO, with its HMAC-SHA-256 and SHA-256 variants |
| `pkg/poksho/sho_sha256.go` | Compile-time check of the SHA-256 variant |
| `pkg/poksho/proof.go` | Statements, arguments, prove and verify |
| `pkg/poksho/sign.go` | Sign and verify |
| `pkg/poksho/scalar.go` | Scalar parsing helpers |
| `pkg/poksho/errors.go` | Error types and sentinel errors |

These packages build on it: `pkg/zkcredential` ([zk-credentials](../zk-credentials/architecture.md)), `pkg/zkgroup` ([zkgroup](../zkgroup/architecture.md)) and `pkg/usernames`.

## Data flow

1. The caller builds a `Statement` from named scalars and points.
2. The prover passes the secret scalars, the public points, a message and 32 bytes of randomness. It gets the proof bytes.
3. The verifier builds the same `Statement`. It passes the proof, the public points and the message.

The structure of the statement is part of the hashed transcript, but the names are not. Statements with a different structure give different challenges, even for the same inputs.

## Trust boundaries

- The proof bytes are untrusted. `VerifyProof` checks their length and rejects a scalar that is not canonical.
- The statement comes from the code of the caller, not from the network. `Add` panics on a malformed equation. It does not return an error.
- The caller supplies the randomness. It must be secret, from a cryptographically secure source, and new for each proof.

## What it does not do

- It proves only linear equations over Ristretto255 points. It has no range proofs and no general circuits.
- It does not serialize a statement for transport. Both sides build it in code.
- It does not know what the points mean. The credential packages decide that.
