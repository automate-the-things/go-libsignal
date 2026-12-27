# Security Model

> **Status: REFERENCE** · Last verified: 2026-12-23
> As-built description of go-libsignal code owned by this repository.

This document describes the security properties, threat model, key management, and side-channel protections in go-libsignal.

## Security Properties

### Forward Secrecy

Each message is encrypted with a unique message key derived from a chain key. After use, message keys are deleted and chain keys are ratcheted forward via HMAC. Compromising the current chain key does not reveal past message keys, since HMAC is a one-way function.

The Double Ratchet provides per-message forward secrecy through the symmetric ratchet, and periodic forward secrecy through the DH ratchet (new ephemeral EC key pairs on each send turn).

SPQR adds a second symmetric ratchet, seeded from the PQXDH secret. Each message uses one SPQR key, and the SPQR chain keys are ratcheted forward in the same way.

A ratchet with an ML-KEM Braid also changes epochs. When a Braid round completes, SPQR advances to a new epoch with fresh chain keys derived from the ML-KEM output. The old root key is destroyed at that point. The chain keys of earlier epochs are destroyed once the ratchet no longer needs them for late messages. The sessions of `pkg/session` have no Braid and stay in their first epoch.

### Post-Compromise Security

If an attacker compromises a session's current keys, the DH ratchet restores security after the next interactive message exchange. Each ratchet step generates a fresh ephemeral key pair, making the attacker's knowledge of old keys useless.

SPQR provides post-compromise security against quantum adversaries only when the ratchet has an ML-KEM Braid. In each Braid round, one party generates a fresh ML-KEM-768 key pair and the other encapsulates to it. The new epoch's keys are derived from the previous root key and that fresh KEM output, so knowledge of the old state alone is not enough to compute them.

The sessions that `session.Builder` sets up have no Braid. Both set-up paths call `spqr.InitialState`, which makes a chain-only state. After setup, SPQR adds no new post-quantum secret to these sessions, so they have no post-quantum post-compromise security. The recovery through the DH ratchet still applies, and it relies on X25519. A caller that needs post-quantum recovery must use a ratchet with a Braid: [`pkg/tripleratchet`](../triple-ratchet/architecture.md), or `pkg/spqr` with `InitialStateWithBraid`. See [with and without a Braid](../spqr/architecture.md#with-and-without-a-braid).

### Sender Authentication

Signal messages authenticate the sender through the session's identity key binding. The receiver verifies that the message was encrypted under a session established with a known identity.

Sealed Sender v1 and v2 provide sender anonymity to the server while still authenticating the sender to the recipient. The sender's identity is encrypted inside the message payload and verified during decryption using sender certificates.

### Deniability

Signal Protocol messages are deniable. The symmetric keys used for encryption are derived from shared secrets that both parties can compute. A message cannot be cryptographically attributed to a specific sender by a third party, because either party could have produced it.

## Threat Model

### What the library protects against

- **Passive network observers**: All messages use authenticated encryption: AES-CBC + HMAC-SHA256 for Signal messages, AES-CTR + HMAC-SHA256 for sealed sender v1, and AES-256-GCM-SIV for sealed sender v2 and SVR.
- **Server compromise**: The server does not receive message plaintext or session keys. Sealed Sender hides the sender identity from the server.
- **Key compromise (limited)**: Forward secrecy protects past messages whose keys were used and deleted. Keys that are kept for messages not yet received stay in the state. Post-compromise security restores confidentiality after the next interactive exchange.
- **Quantum adversaries (future)**: PQXDH uses Kyber-1024 for quantum resistance in session establishment. The SPQR chains carry that secret into the message keys. New ML-KEM-768 secrets in ongoing messaging come only from a ratchet with a Braid, which the sessions of `pkg/session` do not have; see [Post-Compromise Security](#post-compromise-security).
- **Memory forensics**: Private keys are stored in mlock'd memory with guard pages. Destruction zeroizes the memory. Copies in ordinary memory are kept short-lived and are wiped on a best-effort basis; see [Known Limitations](#known-limitations).

### What the library does not protect against

- **Endpoint compromise**: If the device is fully compromised (root access, debugger attached), the attacker can read keys from process memory regardless of mlock.
- **Side-channel attacks on the host**: The library uses constant-time comparisons and avoids secret-dependent branches where feasible, but does not defend against hardware-level side channels (cache timing, power analysis).
- **Store implementation bugs**: The library defines store interfaces but does not implement persistence. Bugs in the caller's store implementation (unencrypted database, missing access controls) are out of scope.
- **Application-level metadata**: The library encrypts message content but does not hide message timing or communication patterns.

## Key Zeroization Strategy

Key material passes through three zones during its lifecycle, each with a different zeroization mechanism:

### Zone 1: Guarded Heap Memory (go-enclave)

Long-lived private keys and shared secrets are stored in `secret.Secret` or `secret.Secret32`, backed by the locked-memory buffer from `github.com/jeremyhahn/go-enclave`. Protections:

- **mlock**: Memory is locked into RAM and cannot be paged to swap.
- **Guard pages**: Pages that cannot be accessed surround the buffer. Overflows or underflows trigger a segfault.
- **Canary values**: go-enclave places a canary ahead of the buffer and verifies it when the region is released; detected corruption causes a panic.
- **Secure zeroization**: `Destroy()` overwrites the memory with zeros on destruction (not optimizable away by the compiler).
- **Read-only**: secrets created via `New` and `NewRandom` are frozen read-only, so any write attempt segfaults; `NewEmpty` returns a writable buffer to be filled in place.

There is no at-rest encryption in this layer: go-enclave holds material as plaintext in locked memory, protected by the guard pages and canary above.

Packages under `pkg/` that use these types directly: `accountkeys`, `backup`, `cipher`, `crypto/keyops`, `ecc`, `groups/ratchet`, `groups/state/record`, `kem`, `keys/chain`, `keys/message`, `keys/root`, `keys/session`, `mlkembraid`, `net`, `protocol`, `sealed`, `serialize`, `spqr`, `state/record`, `svr`, `tripleratchet`. The `ratchet` and `session` packages work with guarded keys from these packages. The `zkcredential` and `zkgroup` packages do not use guarded memory.

### Zone 2: Stack-Local Copies

Cryptographic operations sometimes need stack-local copies of key material (for passing to functions that expect arrays or slices). The usual pattern wipes them with `defer`:

```go
var dhSecret [32]byte
defer crypto.ZeroizeArray32(&dhSecret)
// ... use dhSecret ...
```

The compiler keeps the writes of `crypto.Zeroize` because the memory is reachable from outside the function. `runtime.KeepAlive` keeps the buffer reachable until the writes are complete. There are three variants:

- `Zeroize([]byte)` -- variable-length slices
- `ZeroizeArray32(*[32]byte)` -- 32-byte arrays (EC keys, chain keys, shared secrets)
- `ZeroizeArray64(*[64]byte)` -- 64-byte arrays (XEdDSA randomness)

### Zone 3: Intermediate Buffers

When key material passes through non-guarded buffers (e.g., HKDF output, KEM decapsulation result), the usual pattern is to move the data into guarded memory with a constructor that wipes its source:

```go
result, err := curve25519.X25519(privateBytes, peerPublic[:])
// ... handle err and reject an all-zero result ...
shared, allocErr := secret.NewSecret32FromSlice(result) // zeroizes result
if allocErr != nil {
    crypto.Zeroize(result) // manual zeroize on allocation failure
}
```

### Known Limitations

- **Keys inside other libraries**: The Go standard library's `crypto/hpke` and the `cloudflare/circl` Kyber implementation hold their own copy of a parsed private key and have no API to wipe it. `HPKEReceiver.Zeroize` wipes the library's own copy of the key bytes and drops the reference to the parsed key.
- **Copies in ordinary memory**: Key material that passes through Go arrays, slices or big integers is wiped on a best-effort basis. Passing an array by value makes a copy, and the Go runtime copies a goroutine's stack when it grows, so a wipe does not always reach every copy. mlock'd buffers (go-enclave) are outside the Go heap and are not affected.
- **Serialized state**: When session state is serialized for storage (via `State.Serialize()`), the serialized bytes contain key material. The caller's store implementation is responsible for encrypting this data at rest.

## Side-Channel Protections

### Constant-Time Comparisons

The library compares MACs, authentication tags, fingerprints and keys with `subtle.ConstantTimeCompare` or `hmac.Equal`. The main places, with paths under `pkg/`, are:

| Location | What is compared |
|---|---|
| `state/record`, `Session.HasSessionState` | Sender base keys |
| `protocol/SignalMessage.go` | Message MAC and address binding |
| `sealed/sealed_sender.go` | HMAC tags and the sender's static key |
| `ecc`, `GuardedECPrivateKey.Agreement` | All-zero shared secret rejection |
| `ecc/DjbECPublicKey.go` | Public keys |
| `cipher/aesgcmsiv.go` | Authentication tags |
| `cipher/Cipher.go` | CBC padding validation |
| `incrementalmac` | Chunk MACs |
| `tripleratchet`, `mlkembraid` | Message and header MACs |
| `fingerprint/scannable.go` | Fingerprint comparison |
| `zkcredential` | Public keys, ciphertexts and endorsement tokens |
| `poksho/proof.go` | Proof challenge |
| `keytrans/vrf.go` | VRF proof challenge |
| `backup/frame.go` | Backup HMAC and padding validation |
| `usernames/username_links.go` | Username link HMAC and padding validation |
| `util/crypto/secret`, `Secret.EqualTo` | Guarded secret comparison (delegates to go-enclave) |

Verification of XEdDSA and VXEdDSA signatures and of VRF proofs uses variable-time curve arithmetic. Its inputs are public.

### Constant-Time Elligator

The Elligator inverse map (`pkg/crypto/elligator`) uses `field.Element.Select` (constant-time conditional select) instead of branching on secret-dependent values. The map itself has no early return. The step before it, point decoding, returns early for an invalid encoding.

### All-Zero Shared Secret Rejection

`ecc.GuardedECPrivateKey.Agreement` rejects all-zero X25519 shared secrets in constant time. An all-zero result indicates a low-order peer public key (a small-subgroup attack), which would produce a predictable shared secret regardless of the private key. The rejection uses `subtle.ConstantTimeCompare` against a zero buffer.

### HMAC Verification

MAC verification throughout the library (Signal messages, Sealed Sender, backup frames, incremental MAC) follows the pattern:

1. Compute the expected MAC
2. Compare with the received MAC in constant time, using `hmac.Equal` or `subtle.ConstantTimeCompare`
3. Zeroize intermediate key material

The incremental MAC validator (`pkg/incrementalmac`) checks each complete chunk during the update call, and reports a mismatch after it has processed all data of that call. The last chunk is checked when the validator is finalized.

## Authentication Tag Truncation

Sealed Sender v1 truncates HMAC-SHA256 tags to 10 bytes (`macTruncateLen`), matching the Rust reference. Signal messages truncate their HMAC-SHA256 tag to 8 bytes (`macLength`), as the protocol defines. A forger cannot test guesses offline: only the recipient can check a tag. Backups and the incremental MAC use the full 32-byte tag.

## Bounded Resource Consumption

Hard limits prevent denial-of-service through resource exhaustion:

| Component | Limit | Value |
|---|---|---|
| Session message keys | Per receiver chain | 2000 |
| Session receiver chains | Per-session | 5 |
| Archived session states | Per-record | 40 |
| Forward message jumps | Per-decrypt | 25000 (not applied to a session with yourself) |
| SenderKey states | Per-record | 5 |
| SenderKey message keys | Per-state | 2000 |
| SenderKey forward jumps | Per-decrypt | 25000 |
| SPQR skipped keys | Per-ratchet | 2000 |
| SPQR max jump | Per-decrypt | 25000 (not applied to a session with yourself) |
| SPQR epoch links (deserialization) | Per-state | 2000 |
| SPQR skipped keys (deserialization) | Per-state | Trimmed to 2000 |
| Backup frame size | Per-frame | 2^32 - 1 bytes |
| Backup size | Per-backup | 100 GiB |

Memory for a backup frame grows with the data that arrives, not with the declared size.

## Attestation and Enclave Verification

The `pkg/attest` package verifies SGX/DCAP attestation evidence before the library sets up an encrypted channel to a server-side enclave (CDSI, SVR2, SVR-B). Verification steps:

1. Parse the DCAP evidence (SGX quote and QE report) and the endorsements
2. Check the validity periods of the evidence, TCB info, QE identity and certificate revocation lists (CRLs)
3. Verify the certificate chains against Intel's pinned root key
4. Verify the CRL signatures and check for revoked certificates; both CRLs are required
5. Verify the quoting enclave's identity, the quote signatures and the platform's TCB status
6. Verify that the custom claims match the hash in the quote, and that the enclave is not in debug mode
7. Compare the enclave measurement (MRENCLAVE) with the expected value
8. Run a Noise handshake (NK, or NKhfs with a post-quantum KEM) with the attested enclave public key

For SVR2, the raft configuration is checked as well. Only enclave identity version 2 is accepted.

Successful attestation shows that the enclave runs the expected binary. The privacy of the data sent to it then rests on that code and on the security of SGX itself.

The package also has a verification path for HSM enclaves (`hsm_enclave.go`).

## Key Transparency

The `pkg/keytrans` package verifies that the entries published to the key directory are consistent and append-only:

- **VRF (Verifiable Random Function)**: Maps search keys (ACI, E.164 number, username hash) to deterministic, verifiable directory positions with ECVRF-EDWARDS25519-SHA512-TAI (RFC 9381)
- **Merkle tree verification**: Proves inclusion of identity keys in the global tree
- **Tree heads**: Checks the signatures, timestamps and auditor heads of the tree, and the consistency proofs between tree sizes
- **Monitoring**: Detects unauthorized key changes by verifying later states of the tree against the stored monitoring data

VRF verification rejects a public key of small order. The VRF output hashes the proof point after cofactor multiplication (`MultByCofactor`), so a small-order component does not change the output.
