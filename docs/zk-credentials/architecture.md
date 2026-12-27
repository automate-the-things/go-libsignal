# ZK credentials: architecture

> **Status: NORMATIVE** · Scope: go-libsignal · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

## Problem

A server must check that it once approved a user for something. It must not learn which user is asking now. A normal signed certificate shows the same bytes each time, so it can be traced.

## Shape

`pkg/zkcredential` implements the anonymous credential scheme from "The Signal Private Group System and Anonymous Credentials Supporting Efficient Verifiable Encryption" by Chase, Perrin and Zaverucha. All operations use the Ristretto255 group over Curve25519.

A credential is a MAC over a set of attribute points. A server issues it. A client presents it without revealing the hidden attributes to the verifying server. The verifying server does see the public and revealed attributes. The MAC key both issues and verifies, so both servers hold the same key.

The package offers three tools:

- **Issuance and presentation** of a credential.
- **Blind issuance**, where the issuing server also does not see some attributes.
- **Endorsements**: light credentials for group send authorization. They give fixed tokens of 16 bytes instead of full credentials.

## Attributes

| Kind | Issuing server | Verifying server | Form |
|---|---|---|---|
| Public (`PublicAttribute`) | sees it | sees it | All hashed, with the label, into one point |
| Hidden (`Attribute`) | sees it, unless issuance is blind | sees only a ciphertext | Two points `(M1, M2)` |
| Revealed (`RevealedAttribute`) | does not see it, because issuance is blind | sees it | One point |

An **encryption domain** (`Domain`) separates the uses of hidden attributes. Each domain has an ID and two generator points.

## Components

| Path | Responsibility |
|---|---|
| `pkg/zkcredential/attributes.go` | Attributes, domains, encryption key pairs |
| `pkg/zkcredential/credentials.go` | System parameters, credential keys, the MAC |
| `pkg/zkcredential/issuance.go` | Issuance proofs |
| `pkg/zkcredential/issuance_blind.go` | Blind issuance |
| `pkg/zkcredential/presentation.go` | Presentation proofs |
| `pkg/zkcredential/endorsements.go` | Endorsements and tokens |
| `pkg/zkcredential/endorsement_serialization.go`, `pkg/zkcredential/bincode.go` | Wire format of endorsements, and the check of length prefixes. The other encoders are next to their types |
| `pkg/zkcredential/room_credential.go` | Example attribute and label for a chat room ID |
| `pkg/zkcredential/sho.go` | Points and scalars from a stateful hash object |
| `pkg/zkcredential/errors.go`, `pkg/zkcredential/zkcredential.go` | Errors, and the randomness length |

The proofs come from [poksho](../poksho/architecture.md). The application credentials are in [zkgroup](../zkgroup/architecture.md).

## Data flow

1. The server makes a credential key pair and publishes the public key.
2. The server issues a credential with a proof that it used that key.
3. The client verifies the proof. It then has a `Credential`.
4. The client makes a presentation proof. Each presentation uses fresh randomness.
5. The verifying server checks the proof with the key pair and the ciphertexts that the client sent.

For blind issuance, the client first blinds the attributes and sends them. After step 2 it unblinds the result.

## Trust boundaries

- The credential private key is secret to the server. Fresh randomness is critical for each issuance: reusing randomness reveals this key.
- The client does not trust the server to use the right key. The issuance proof shows that it did.
- The server does not trust the client. The presentation proof shows that the client has a credential for the values it claims.
- Decoded bytes are untrusted. The decoders check lengths, points and scalars. The points of an endorsement response are checked later, by `Receive`.

## What it does not do

- It does not define the application credentials or their labels. The chat room attribute is only an example.
- It does not check times. An expiration is only an attribute here.
- It does not prevent a second presentation of the same credential.
