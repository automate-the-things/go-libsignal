# Enclave attestation: engineering

> **Status: NORMATIVE** · Scope: API, constants, formats and errors of `pkg/attest` · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

Design and boundaries are in [architecture.md](architecture.md).

## Files

| File | Content |
|---|---|
| `sgx_session.go` | `ForSGX` |
| `dcap.go`, `dcap_evidence.go`, `dcap_endorsements.go` | DCAP verification and parsers |
| `enclave.go` | `Claims`, `RaftConfig`, `UnvalidatedHandshake`, `Handshake` |
| `cds2.go`, `svr2.go` | service entry points |
| `hsm_enclave.go` | HSM enclaves |
| `noise_nkhfs.go`, `noise_nkhfs_server.go` | post-quantum Noise handshake, client and server |
| `client_connection.go` | encrypted transport |
| `constants.go` | known enclaves, Raft configurations, advisories |
| `errors.go` | error types |

## SGX entry points

```go
func ForSGX(
    mrenclave []byte,
    evidence []byte,
    endorsements []byte,
    acceptableSWAdvisories []string,
    currentTime time.Time,
    handshakeType HandshakeType,
) (*UnvalidatedHandshake, error)
```

`ForSGX` rejects empty evidence, empty endorsements and an `mrenclave` that is not `MREnclaveSize` (32) bytes. It adds `skewAdjustment` (24 hours) to `currentTime`, calls `VerifyRemoteAttestation`, reads the claims and starts the handshake.

| Function | Result |
|---|---|
| `VerifyRemoteAttestation(evidenceBytes, endorsementBytes, expectedMREnclave, acceptableSWAdvisories, currentTime)` | the verified custom claims; no skew adjustment |
| `AttestationMetrics(evidenceBytes, endorsementBytes)` | `qe_isvsvn` and `qe_isvprodid` from the evidence, without verification; an empty map without error when the evidence does not parse |
| `CDS2NewHandshake(mrenclave, attestationMsg, currentTime)` | `*Handshake` |
| `CDS2ExtractMetrics(attestationMsg)` | the metrics from a CDS2 message, without a handshake |
| `SVR2NewHandshake(mrenclave, attestationMsg, currentTime, expectedRaftConfig)` | `*Handshake` after the Raft check |
| `SVR2NewHandshakeWithRaftConfigLookup(mrenclave, attestationMsg, currentTime)` | the same, with the Raft configuration from a table |
| `SVR2LookupGroupID(mrenclave)` | the Raft group ID, and whether the enclave is known |
| `GetSWAdvisories(mrenclave)` | the accepted advisories for an enclave |

The two lookup functions know only the SVR2 enclaves. For SVRB, use `SVR2NewHandshake` with the matching `RaftConfigSVRB_*` value. `EnclaveIDSVRB_2026Q1Staging` has the same value as `EnclaveIDSVR2_2026Q1Staging`, so for it the lookup gives the SVR2 configuration.

CDS2 and SVR2 read a protobuf `ClientHandshakeStart` with `evidence` in field 2 and `endorsement` in field 3. Field 1 is the public key in CDS2 and reserved in SVR2. The client uses the key from the attested claims, not field 1. Both services always use `PostQuantum`.

## Evidence

| Item | Requirement |
|---|---|
| Quote version | 3 |
| Attestation key algorithm | 2 (ECDSA-P256) |
| Quote body, report body | 432 bytes, 384 bytes |
| Certification data type | 5 (PCK certificate chain in PEM) |
| Custom claims version | 1 |
| Custom claims | at most 256; name at most 1024 bytes; value at most 1 MiB; no duplicate names |
| Data after the end | rejected (`TrailingDataError`) |

## Endorsements

| Item | Requirement |
|---|---|
| Header version, enclave type | 1, 2 |
| Fields | at least 9, offsets strictly increasing, field version 1 |
| TCB information, enclave identity | ECDSA-P256 with SHA-256; signature as raw `r \|\| s` or DER |
| `tcbType` | 0 when present |
| Enclave identity version | 2 |
| Revocation lists | both present, with the extensions Authority Key Identifier and CRL Number |

## Verification details

**Time.** The check covers the certificate chains, `ThisUpdate` and `NextUpdate` of both revocation lists, and `nextUpdate` of the TCB information and the enclave identity when present.

**Certificates.** The root is the last certificate of the TCB issuer chain. It must be self-signed with the P-256 key `IntelRootPubKey`. The PCK, TCB issuer and enclave identity issuer chains are verified to it.

**Revocation.**

| List | Signature checked against | Chains checked for revoked certificates |
|---|---|---|
| Root CRL | the Intel root key, and the PCK CRL issuer chain | PCK, PCK CRL issuer, TCB issuer, enclave identity issuer |
| PCK certificate CRL | the PCK CRL issuer chain | PCK |

For the check against the Intel root key, `verifyRootCRLAgainstIntelKey` builds an `x509.Certificate` from the key with `IsCA` true and `KeyUsageCRLSign`, because `CheckSignatureFrom` needs a certificate.

**Quoting enclave.**

| Field | Rule |
|---|---|
| Identity type | `QE` |
| Vendor ID | `939a7233f79c4ca9940a0db3957f0607` |
| `mrsigner`, `isvprodid` | equal |
| `miscselect`, `attributes` | equal after the mask from the endorsements |
| Security status | the first level whose ISVSVN is not above that of the enclave must be `UpToDate` |

**Signatures.** Both are ECDSA-P256 with SHA-256, stored as 64 bytes `r || s`.

1. The key of the PCK leaf certificate verifies the report of the quoting enclave.
2. The first 32 bytes of the report data are `SHA-256(attestation public key || authentication data)`. The other 32 bytes are zero.
3. The attestation key verifies the quote body. The key is 64 bytes, a P-256 point without the `0x04` prefix.

**Platform status.**

1. The PCK leaf certificate has the extension `1.2.840.113741.1.13.1` with FMSPC (6 bytes), PCEID (2 bytes), 16 component SVNs and PCESVN.
2. FMSPC and PCEID must equal the values in the TCB information.
3. The levels use the v2 format (`sgxtcbcompXXsvn`) or the v3 format (`sgxtcbcomponents`), but not both in one document.
4. The first level counts where all 16 component SVNs and PCESVN of the platform are at least the values of the level. Without a match the result is `TCBUnsupportedError`.
5. `UpToDate` passes. `SWHardeningNeeded` passes when every advisory is in `acceptableSWAdvisories`. All other values fail.

**Claims.** The first 32 bytes of the report data in the quote are `SHA-256` of the raw custom claims. The other 32 bytes are zero. A hash of only zeros is rejected.

**Debug.** The flag `0x02` in the attributes of the quote must not be set.

## Claims and Raft configuration

`Claims` has `PublicKey`, `RaftGroupConfig` and `Custom`. `ClaimsFromCustomClaims` requires `pk`, decodes `config` when it is present, and removes both from the map. `ClaimsFromAttestationData(publicKey, groupConfig)` requires a non-nil configuration.

```go
type RaftConfig struct {
    MinVotingReplicas  uint32
    MaxVotingReplicas  uint32
    SuperMajority      uint32
    GroupID            uint64
    DBVersion          int32
    AttestationTimeout uint32
    Simulated          bool
}
```

`UnvalidatedHandshake.Validate(expected)` compares all seven fields and returns a `*Handshake`. `SkipRaftValidation()` returns it without the check.

## Handshake

`Handshake.InitialRequest()` returns the message for the server. `Handshake.Complete(initialReceived)` reads the answer and returns a `*ClientConnection`.

| `HandshakeType` | Pattern constant | Implementation |
|---|---|---|
| `PreQuantum` | `NoisePattern` | `github.com/flynn/noise` |
| `PostQuantum` | `NoisePatternHFS` | this package, with ML-KEM-1024 from `crypto/mlkem` |

The post-quantum handshake has two messages:

```
client -> server: e, es, e1
server -> client: e, ee, ekem1
```

Each message has 1632 bytes with an empty payload (`NoiseHandshakeOverheadHFS`): 32 for the X25519 key, 1568 for the KEM key or ciphertext, and two tags of 16.

- A peer key that gives an X25519 result of only zeros is rejected. The error comes from the Go cryptography library, not from `NKhfsDHError`.
- The KEM ciphertext is decrypted before the KEM secret is mixed into the key.
- `NKhfsCipherState` uses a 64-bit counter as nonce, little-endian in bytes 4 to 11. At the maximum value it returns `NKhfsNonceExhaustedError`. A failed decryption does not advance the counter.

`NewNKhfsInitiator(serverStaticPub)` starts a client handshake without attestation. The caller must have verified the key.

`NewNKhfsResponder(staticPriv, staticPub)` creates the server side. `ProcessMessage1(msg1)` returns the answer, the send cipher, the receive cipher and the handshake hash. The ciphers are named from the view of the server. Use a responder only once.

## HSM enclaves

`NewHSMClientConnectionEstablishment(trustedPublicKey, trustedCodeHashes)` takes a key of `PubKeySize` (32) bytes and at least one hash of `CodeHashSize` (32) bytes. The payload of the first message is all hashes in order. `Complete` requires a payload of exactly 32 bytes and compares it with the trusted hashes in order, until one is equal. Each comparison is in constant time.

## ClientConnection

| Member | Behaviour |
|---|---|
| `HandshakeHash` | the channel binding, used in the [SVR restore proof](../svr/engineering.md) |
| `Send(plaintext)` | splits into parts of `NoiseTransportPerPayloadMax` (65519) bytes, encrypts each, returns them joined |
| `Recv(ciphertext)` | splits into parts of `NoiseTransportPerPacketMax` (65535) bytes, decrypts each, returns them joined |
| `Destroy()` | overwrites the keys of a post-quantum session; it has no effect on the keys of a pre-quantum session |

Empty input gives empty output.

## Known enclaves

| Service | Measurement | Raft configuration |
|---|---|---|
| SVR2 | `EnclaveIDSVR2_2025Q3Prod`, `EnclaveIDSVR2_2026Q1Staging`, `EnclaveIDSVR2_2026Q1Prod` | `RaftConfigSVR2_` with the same suffix |
| SVRB | `EnclaveIDSVRB_2025Q3Prod`, `EnclaveIDSVRB_2026Q1Staging`, `EnclaveIDSVRB_2026Q1Prod` | `RaftConfigSVRB_` with the same suffix |
| CDS2 | `EnclaveIDCDSIStaging`, `EnclaveIDCDSIProd` | none |

The library accepts the advisories `INTEL-SA-00615` and `INTEL-SA-00657` for these enclaves. For an unknown enclave it accepts none (`DefaultSWAdvisories`).

## Errors

`VerifyRemoteAttestation` returns an `*AttestationError` with the text of the failure. `ForSGX` wraps it in an `*EnclaveError` of kind `ErrAttestationFailure`. The typed errors of the single checks are only in the text, so `errors.As` does not find them.

| Error | Condition |
|---|---|
| `*EnclaveError`, `ErrAttestationFailure` | the attestation is not valid |
| `*EnclaveError`, `ErrAttestationData` | a service message does not parse, an argument has the wrong length or is empty, the claim `pk` is missing, the enclave is not in the lookup table, or the Raft configuration is missing or not the expected one |
| `*RaftConfigDecodeError` | the Raft configuration in the claims does not decode |
| `*EnclaveError`, `ErrNoiseHandshake` | the Noise handshake failed |
| `*HSMError`, `ErrHSMHandshake` | the HSM handshake failed |
| `*HSMError`, `ErrInvalidCodeHash` | no trusted code hash was given |
| `*HSMError`, `ErrTrustedCode` | the code hash of the server is not in the list, or the payload of the answer is not 32 bytes |
| `*ClientConnectionError` | encryption or decryption of transport data failed |
| `HandshakeIncompleteError` | the handshake gave no cipher states |

These exported values are never returned: `ErrNoiseCommunication`, `ErrInvalidBridgeState`, `ErrHSMCommunication`, `ErrInvalidPublicKey`, `ErrHSMInvalidBridgeState`, `PostQuantumUnsupportedError`, `DcapError` and `NKhfsDHError`.

The checks inside the DCAP verification use these types, and their text appears in the message, except for `Uint16OverflowError` and `SignatureFormatError`:

| Check | Error types |
|---|---|
| Step wrapper | `DcapOperationError`, `DcapValidationError` |
| Certificates and revocation | `CertChainError`, `CRLMissingError`, `CRLParseError`, `CRLSignatureError`, `RootCRLVerificationError`, `CRLVerificationError` (serial number and issuer of the revoked certificate) |
| Endorsements | `EndorsementParseError`, `EndorsementValidationError`, `EndorsementSignatureError`, `TCBTypeError`, `EnclaveIdentityParseError`, `EnclaveIdentityVersionError` |
| Evidence and claims | `EvidenceParseError`, `TrailingDataError`, `ClaimsError`, `ClaimsParseError`, `AttestKeyError`, `SignatureFormatError` |
| Quoting enclave | `EnclaveIdentityTypeError`, `QEVendorIDMismatchError`, `MRSignerMismatchError`, `ISVProdIDMismatchError`, `MiscselectMismatchError`, `QEAttributesMismatchError`, `QETCBStatusError`, `QETCBLevelNotFoundError` |
| Parsing | `PEMParseError`, `ASN1ParseError`, `HexDecodeError`, `JSONFieldError`, `Uint16OverflowError` |
| Platform status | `PCKExtensionParseError`, `FMSPCMismatchError`, `PCEIDMismatchError`, `TCBLevelVersionInconsistencyError`, `TCBUnsupportedError`, `TCBStatusUnacceptableError` |

The handshake code also uses `ProtobufDecodeError` and `ProtobufWireTypeError` for messages, `RaftConfigDecodeError` for the Raft configuration, and `NKhfsDecryptError` and `NKhfsMsgTooShortError` for the post-quantum Noise handshake.
