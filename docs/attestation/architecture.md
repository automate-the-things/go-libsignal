# Enclave attestation

> **Status: NORMATIVE** · Scope: proof that a server runs expected code in a secure enclave, and the encrypted session with it · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

Some Signal services run inside a hardware enclave, so that the operator cannot read what they process. Before a client sends data to such a service, it checks the proof that the enclave gives, and it opens an encrypted session with a key that only this enclave holds. The package `pkg/attest` does both.

| Service | Hardware | Entry point | Used by |
|---|---|---|---|
| Contact discovery (CDS2) | Intel SGX | `CDS2NewHandshake` | `pkg/net` |
| Secure value recovery (SVR2, SVRB) | Intel SGX | `SVR2NewHandshake` | `pkg/net` ([secure value recovery](../svr/architecture.md)) |
| HSM enclave | hardware security module | `NewHSMClientConnectionEstablishment` | callers of the library |

The API and the error types are in [api.md](api.md). The constants and the details of the checks are in [engineering.md](engineering.md).

## Flow for SGX

```
server message (evidence, endorsements)
  -> DCAP verification
  -> comparison with the expected MRENCLAVE
  -> public key and Raft configuration from the custom claims
  -> comparison with the expected Raft configuration (SVR2, SVRB)
  -> Noise handshake with the attested public key
  -> ClientConnection
```

The evidence contains the quote: a signed statement about the code that runs in the enclave. The endorsements contain the material from Intel that the client needs to check the quote: certificates, revocation lists and the security level of the platform.

## DCAP verification

The checks run in this order. The first failure stops the verification.

1. **Parse.** The evidence must hold an SGX quote of version 3 with ECDSA-P256 and the custom claims. The endorsements must hold the certificate chains, the revocation lists, the TCB information and the identity of the quoting enclave. The JSON of the TCB information and of the enclave identity is signed. The signatures are checked with the first certificate of the related issuer chain.
2. **Time.** The certificates and the revocation lists must be valid at the given time. The signed JSON documents must not be past their `nextUpdate`, when they have one. The client adds 24 hours to its clock to allow for clock skew.
3. **Certificates.** The root certificate must be self-signed, and its public key must be the Intel root key that is compiled into the library. The PCK chain, the TCB issuer chain and the chain for the quoting enclave identity must lead to this root. The certificates are checked against the revocation lists in the endorsements. The table in [engineering.md](engineering.md#verification-details) shows which list applies to which chain.
4. **Quoting enclave.** Its vendor must be Intel. Its signer, product number, `miscselect` and attributes must match the endorsements. A matching security level with a status other than `UpToDate` is rejected.
5. **Signatures.** The PCK certificate signs the report of the quoting enclave. That report contains the hash of the attestation key. The attestation key signs the quote.
6. **Platform status.** The security level of the platform must be `UpToDate` or `SWHardeningNeeded`. The second value is accepted only when the caller accepts every advisory that Intel lists for it. The advisories are compared after step 8.
7. **Claims.** The hash of the custom claims must be in the quote. This binds the public key of the enclave to the quote.
8. **Debug.** An enclave in debug mode is rejected.

After these checks the client compares the MRENCLAVE value, the measurement of the enclave code, with the value that the caller expects.

## Raft configuration

The SVR enclaves are replicated with Raft. The attested claims contain the Raft configuration, such as the numbers of replicas and the group, and the client requires that every field equals the expected value. CDS2 does not use Raft, so this check is skipped.

The type `UnvalidatedHandshake` makes the step explicit: the caller must call `Validate` or `SkipRaftValidation` before it gets a `Handshake`.

## Noise handshake

The client knows the static key of the server from the attestation, so it uses the Noise NK pattern. The client itself stays anonymous.

| Handshake | Used for | Key agreement |
|---|---|---|
| Post-quantum (`Noise_NKhfs_25519+Kyber1024_ChaChaPoly_SHA256`) | CDS2, SVR2, SVRB | X25519 and ML-KEM-1024 |
| Pre-quantum (`Noise_NK_25519_ChaChaPoly_SHA256`) | HSM enclaves, and callers of `ForSGX` that select it | X25519 |

The post-quantum handshake keeps the session secret as long as one of the two key agreements is secure. The authentication of the server depends only on X25519 and on the attestation. There is no fallback from post-quantum to pre-quantum.

The hash of the handshake identifies the session. The restore step of secure value recovery uses it as channel binding, so that a proof made for one session is not valid in another.

## HSM enclaves

An HSM enclave does not use DCAP. The caller gives a trusted public key and a list of trusted code hashes. The client sends the list in the first message. The server answers with the hash of the code that it runs, and the client requires that this hash is in the list.

## Server side

The package also contains the server side of the post-quantum handshake (`NewNKhfsResponder`), and `NewNKhfsInitiator` for a client that verified the server key in another way. These functions do no attestation.

## Trust boundaries

| Party | Trust |
|---|---|
| Intel | Trusted for the root key, the certificates and the platform status |
| Enclave code | Trusted when its MRENCLAVE value is the expected one |
| Operator of the server, network | Not trusted |
| Caller | Must supply the correct MRENCLAVE value, Raft configuration, advisories and time |

## What it does not do

- It does not create quotes or endorsements.
- It does not download certificates or revocation lists. The server sends them.
- It does not open network connections. That is the task of the [network client](../network-client/architecture.md).
- It does not select the enclave. The known measurements are compiled into the library, and the environment configuration in `pkg/net` selects from them.
