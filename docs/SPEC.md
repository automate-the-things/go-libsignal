# go-libsignal specification

> **Status: NORMATIVE** · Scope: the exported Go packages, wire formats and release gates of go-libsignal · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

## Purpose

go-libsignal is a pure-Go library that implements the Signal Protocol and the cryptography around it.
It is a port of Rust libsignal at the commit pinned in [`RUST_REV`](../RUST_REV).
Its post-quantum ratchet is a port of `sparsepostquantumratchet` v1.5.1.
Go programs that need Signal sessions, groups, credentials or backups import it. It ships no server and no command-line program.

## Boundaries

- Owns: the protocol state machines, message formats and cryptographic operations under `pkg/`.
- Owns: the interfaces that a caller implements for storage, external keys and network connections.
- Never writes state to disk. The caller supplies the persistent stores.
- Never opens a network connection. The caller supplies the connector.
- Never implements the server side of Signal.
- Never accepts X3DH (version 3) sessions in the default build. They exist only under the `legacy_x3dh` build tag.
- Never claims FIPS 140-3 validation. See [FIPS](FIPS.md).

## Features

| Feature | Status | Requirements | Detail |
|---|---|---|---|
| session-setup | shipped | Start a session from a pre-key bundle with PQXDH and Kyber1024. Reject a bundle with no Kyber pre-key or an invalid pre-key signature. Reject version 3 pre-key messages. Consume pre-keys only after the first message decrypts. | [double-ratchet](sessions/double-ratchet.md) |
| session-cipher | shipped | Encrypt and decrypt with the Double Ratchet. Accept out-of-order messages up to 25,000 ahead. Reject duplicate messages. Leave the stored session unchanged when decryption fails. | [cipher](sessions/cipher.md) |
| session-facade | shipped | Encrypt and decrypt session messages through `pkg/sessionmanagement`. Select the decryption path from the message type. Bind both addresses to the message when both are canonical service IDs. | none |
| sesame | shipped | Send to and receive from every device of a user. Update the device list and retry when the server reports a mismatch. Keep inactive sessions and promote one when a message arrives on it. | [sesame](sessions/sesame.md) |
| sender-key-groups | shipped | Create and process sender key distribution messages. Encrypt a group message once for all members. Verify the sender's signature before decryption. Reject duplicates and messages more than 25,000 ahead. | [senderkey](groups/senderkey.md) |
| sealed-sender | shipped | Issue and validate server and sender certificates. Encrypt and decrypt version 1 messages. Encrypt version 2 messages to many recipients, and parse and decrypt them. Reject messages that the user sent to itself. | [sealed-sender](protocol/sealed-sender.md) |
| spqr | shipped | Run the sparse post-quantum ratchet as state, send and receive operations. Negotiate the ratchet version and enforce a minimum version. Let a caller attach an ML-KEM Braid with `InitialStateWithBraid`. | [spqr](post-quantum/spqr.md) |
| mlkem-braid | shipped | Exchange ML-KEM-768 keys in chunks across ordinary messages. Rebuild a value from chunks that arrive in any order. Serialize the state of both roles. | [mlkem-braid](post-quantum/mlkem-braid.md) |
| triple-ratchet | shipped | Combine a caller-supplied elliptic-curve cipher with the post-quantum ratchet. Derive each message key from both. Reject a message whose authentication code is wrong. | [triple-ratchet](post-quantum/triple-ratchet.md) |
| message-types | shipped | Encode and decode Signal, pre-key, sender key, sender key distribution, decryption error and plaintext messages. Encode and decode service IDs and addresses. | [message-types](protocol/message-types.md) |
| state-and-stores | shipped | Define store interfaces for identities, pre-keys, signed pre-keys, Kyber pre-keys, sessions and sender keys. Hold session and pre-key state in records. Keep at most 40 archived session states and 5 receiver chains. | [state-management](sessions/state-management.md) |
| serialization | shipped | Serialize sessions, pre-key records, signed pre-key records, sender key records and messages as protobuf or JSON. Reject protobuf session state with too many receiver chains. | [serialization](protocol/serialization.md) |
| crypto-primitives | shipped | Provide AES-CBC, AES-CTR, AES-GCM, AES-GCM-SIV, HPKE and HKDF. Provide an incremental MAC that checks a stream in chunks. | [primitives](crypto/primitives.md) |
| kem | shipped | Provide Kyber1024, ML-KEM-1024 and ML-KEM-768 key encapsulation. Provide guarded types for KEM secret keys and shared secrets. | [kem](crypto/kem.md) |
| elliptic-curves | shipped | Generate X25519 keys and agree on shared secrets. Sign and verify with XEdDSA and VXEdDSA. Accept external signers and key agreement through `pkg/crypto/keyops`. | [ecc](crypto/ecc.md) |
| protected-memory | shipped | Hold secrets in locked memory from go-enclave. Expose secret bytes only inside a callback. Erase a secret on `Destroy`. Let a caller set one budget for all locked memory before first use. | [key-management](crypto/key-management.md) |
| fingerprints | shipped | Generate the numeric safety number for a pair of identities. Produce and compare the scannable form. Reject a scannable form with a different version. | [fingerprints](identity/fingerprints.md) |
| usernames | shipped | Parse and hash usernames. Generate candidate usernames. Create and verify a zero-knowledge proof of a username hash. Encrypt and decrypt username links. | [usernames](identity/usernames.md) |
| key-transparency | shipped | Verify search, distinguished and monitor responses from a key transparency log. Verify log consistency and VRF proofs. Work as a client only. | [key-transparency](identity/key-transparency.md) |
| poksho | shipped | Prove and verify statements about discrete logarithms on Ristretto255. Sign and verify messages with the same proof system. | [poksho](credentials/poksho.md) |
| zk-credentials | shipped | Issue, present and verify attribute-based credentials. Issue credentials over blinded attributes. Issue and verify endorsements. | [zk-credentials](credentials/zk-credentials.md) |
| zkgroup | shipped | Provide the group, auth, profile key, receipt, backup and call link credentials. Provide group send endorsements. Use the presentation version bytes of Rust libsignal. | [zkgroup](credentials/zkgroup.md) |
| message-backup | shipped | Encrypt, decrypt and validate message backups. Read the legacy format and the format with forward-secrecy metadata. Verify the backup authentication code. Scramble a backup for use as test data. | [message-backup](backup/message-backup.md) |
| account-keys | shipped | Generate account entropy pools. Derive backup and recovery keys from them. Hash and verify account PINs. | [account-keys](backup/account-keys.md) |
| svr | shipped | Back up, restore, query, remove and rotate a secret with the SVR4 protocol. Derive the storage key from the master key. | [svr](backup/svr.md) |
| device-transfer | shipped | Create an RSA key and a self-signed certificate for device transfer. Accept an external RSA signer. | [device-transfer](backup/device-transfer.md) |
| media-sanitization | shipped | Validate and sanitize MP4 and WebP files. Sanitize JPEG and PNG files and validate GIF files as Go-only extensions. Limit input to 100 MiB. | [media](backup/media.md) |
| attestation | shipped | Verify SGX evidence for CDSI and SVR2 enclaves. Open encrypted channels to enclaves and HSMs over a caller-supplied transport. Provide the hybrid post-quantum Noise NKhfs handshake. | [attestation](network/attestation.md) |
| network-client | shipped | Provide endpoint configurations for production and staging. Provide certificate pinners that trust no certificate when no pinned root is configured. Define interfaces for chat, contact discovery and value recovery services. Provide an SVR-B client over a caller-supplied connector. | [transport](network/transport.md) |
| docs-match-main | planned | The SPEC statuses, every docs/<feature>/ folder, the README, the API and SDK reference and the operator guides describe what main does today (#30). | none |
| sbom | planned | Each released artifact has a signed CycloneDX SBOM (#27). Each pull request has a licence check against an allowlist (#27). | none |
| tls-13-audit | planned | An audit confirms that the network transport uses TLS 1.3 only (#28). | [transport](network/transport.md) |

## Interfaces

- Go packages: import paths under `github.com/jeremyhahn/go-libsignal/pkg/`. See the [documentation index](README.md).
- Wire formats: the byte formats of the commit in [`RUST_REV`](../RUST_REV). See [message types](protocol/message-types.md) and [serialization](protocol/serialization.md).
- Store interfaces: `pkg/state/store` and `pkg/groups/state/store`. See [state management](sessions/state-management.md).
- External keys: `pkg/crypto/keyops`. See [elliptic curves](crypto/ecc.md).
- Secret memory: `pkg/util/crypto/secret`. See [key management](crypto/key-management.md).
- Network services: the connector and service interfaces in `pkg/net`. See [transport](network/transport.md).
- Compatibility: a v0.x release can change the API. See the [security policy](../SECURITY.md).

## Release criteria

- The CI gate passes: build, unit tests with the race detector, property tests, integration tests and example builds.
- The interoperability fixtures match their recorded checksums.
- Total test coverage is at least 90%.
- The build and the tests pass with `GODEBUG=fips140=only`.
- The lint, static analysis, vulnerability and secret scans in the CI gate pass.
- After a change to `RUST_REV`, the fixtures are regenerated and the live tests against Rust libsignal pass.
- The release tag is a semantic version and equals [`VERSION`](../VERSION).
- The [changelog](../CHANGELOG.md) has a section for the released version.
