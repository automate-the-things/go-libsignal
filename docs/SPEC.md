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
- Never runs a Signal server. The server-side credential, certificate and handshake operations are library calls only.
- Never sets up X3DH (version 3) sessions. The `legacy_x3dh` build tag adds only key derivation functions.
- Never claims FIPS 140-3 validation. See [FIPS](FIPS.md).

## Features

| Feature | Status | Requirements | Detail |
|---|---|---|---|
| session-setup | shipped | Start a session from a pre-key bundle with PQXDH and Kyber1024. Reject a bundle with no Kyber pre-key or an invalid pre-key signature. Reject version 3 pre-key messages. Consume pre-keys only after the first message decrypts. | [session-setup](session-setup/architecture.md) |
| session-cipher | shipped | Encrypt and decrypt with the Double Ratchet. Accept out-of-order messages, and keep at most 2,000 skipped message keys for each chain. Reject duplicate messages. Reject a message more than 25,000 ahead, except in a session with the same user. Leave the stored session unchanged when decryption fails. | [session-cipher](session-cipher/architecture.md) |
| session-facade | shipped | Encrypt and decrypt session messages through `pkg/sessionmanagement`. Select the decryption path from the message type. Bind both addresses to the message when both are canonical service IDs. | [session-facade](session-facade/architecture.md) |
| sesame | shipped | Send to and receive from every device of a user. Retry the send when the server reports new devices. Mark devices that the server removed as stale. Keep inactive sessions and promote one when a message arrives on it. | [sesame](sesame/architecture.md) |
| sender-key-groups | shipped | Create and process sender key distribution messages. Encrypt a group message once for all members. Verify the sender's signature before decryption. Reject duplicates and messages more than 25,000 ahead. | [sender-key-groups](sender-key-groups/architecture.md) |
| sealed-sender | shipped | Issue and validate server and sender certificates. Encrypt and decrypt version 1 messages. Encrypt version 2 messages to many recipients, and parse and decrypt them. Reject a version 1 message that came from the same device. | [sealed-sender](sealed-sender/architecture.md) |
| spqr | shipped | Run the sparse post-quantum ratchet as state, send and receive operations. Negotiate the ratchet version and enforce a minimum version. Let a caller attach an ML-KEM Braid with `InitialStateWithBraid`. | [spqr](spqr/architecture.md) |
| mlkem-braid | shipped | Exchange ML-KEM-768 keys in chunks across ordinary messages. Rebuild a value from chunks that arrive in any order. Serialize the state of both roles. | [mlkem-braid](mlkem-braid/architecture.md) |
| triple-ratchet | shipped | Combine a caller-supplied elliptic-curve cipher with the post-quantum ratchet. Derive each message key from both. Reject a message whose authentication code is wrong. | [triple-ratchet](triple-ratchet/architecture.md) |
| message-types | shipped | Encode and decode Signal, pre-key, sender key, sender key distribution, decryption error and plaintext messages. Encode and decode service IDs. Encode the sender and recipient addresses of a message. | [message-types](message-types/architecture.md) |
| state-and-stores | shipped | Define store interfaces for identities, pre-keys, signed pre-keys, Kyber pre-keys, sessions and sender keys. Hold session and pre-key state in records. Keep at most 40 archived session states and 5 receiver chains. | [state-and-stores](state-and-stores/architecture.md) |
| serialization | shipped | Serialize sessions, pre-key records, signed pre-key records and sender key records as protobuf or JSON. Serialize Signal, pre-key, sender key and sender key distribution messages in the same two formats. Reject protobuf session state with too many receiver chains. | [serialization](serialization/architecture.md) |
| crypto-primitives | shipped | Provide AES-CBC, AES-CTR, AES-GCM, AES-GCM-SIV, HPKE and HKDF. Provide an incremental MAC that checks a stream in chunks. | [crypto-primitives](crypto-primitives/architecture.md) |
| kem | shipped | Provide Kyber1024, ML-KEM-1024 and ML-KEM-768 key encapsulation. Provide guarded types for KEM secret keys and shared secrets. | [kem](kem/architecture.md) |
| elliptic-curves | shipped | Generate X25519 keys and agree on shared secrets. Sign and verify with XEdDSA and VXEdDSA. Define interfaces for external signing and key agreement in `pkg/crypto/keyops`. | [elliptic-curves](elliptic-curves/architecture.md) |
| protected-memory | shipped | Hold secrets in locked memory from go-enclave. Expose secret bytes only inside a callback. Erase a secret on `Destroy`. Let a caller set one budget for this locked memory before first use. | [protected-memory](protected-memory/architecture.md) |
| fingerprints | shipped | Generate the numeric safety number for a pair of identities. Produce and compare the scannable form. Reject a scannable form with a different version. | [fingerprints](fingerprints/architecture.md) |
| usernames | shipped | Parse and hash usernames. Generate candidate usernames. Create and verify a zero-knowledge proof of a username hash. Encrypt and decrypt username links. | [usernames](usernames/architecture.md) |
| key-transparency | shipped | Verify search, distinguished and monitor responses from a key transparency log. Verify log consistency and VRF proofs. Work as a client only. | [key-transparency](key-transparency/architecture.md) |
| poksho | shipped | Prove and verify statements about discrete logarithms on Ristretto255. Sign and verify messages with the same proof system. | [poksho](poksho/architecture.md) |
| zk-credentials | shipped | Issue, present and verify attribute-based credentials. Issue credentials over blinded attributes. Issue and verify endorsements. | [zk-credentials](zk-credentials/architecture.md) |
| zkgroup | shipped | Provide the group, auth, profile key, receipt, backup and call link credentials. Provide group send endorsements. Use the presentation version bytes of Rust libsignal. | [zkgroup](zkgroup/architecture.md) |
| message-backup | shipped | Encrypt and decrypt message backups. Read the legacy format and the format with forward-secrecy metadata. Verify the backup authentication code. Check the backup information and the top-level structure of each frame. Scramble backup frames for use as test data. | [message-backup](message-backup/architecture.md) |
| account-keys | shipped | Generate account entropy pools. Derive backup and recovery keys from them. Hash and verify account PINs. | [account-keys](account-keys/architecture.md) |
| svr | shipped | Build the SVR4 requests that back up, restore, query, remove and rotate a secret. Recover the secret from the restore responses. Derive the storage key from the master key. | [svr](svr/architecture.md) |
| device-transfer | shipped | Create an RSA key and a self-signed certificate for device transfer. Accept an external RSA signer. | [device-transfer](device-transfer/architecture.md) |
| media-sanitization | shipped | Validate the structure of MP4 and WebP files. Rewrite an MP4 file so that its metadata comes before its media data. As Go-only extensions, remove the JFIF, EXIF, XMP, ICC, IPTC and comment segments from JPEG files, remove the text, EXIF, ICC and time chunks from PNG files, and check the header of GIF files. Limit input read from an `io.Reader` to 100 MiB. | [media-sanitization](media-sanitization/architecture.md) |
| attestation | shipped | Verify SGX evidence for CDSI and SVR2 enclaves. Set up encrypted channels to enclaves and HSMs. The caller carries the messages. Provide the hybrid post-quantum Noise NKhfs handshake. | [attestation](attestation/architecture.md) |
| network-client | shipped | Provide endpoint configurations for production and staging. Provide certificate pinners that trust no certificate when no pinned root is configured. Define interfaces for chat, contact discovery and value recovery services. Provide an SVR-B client over a caller-supplied connector. | [network-client](network-client/architecture.md) |
| docs-match-main | planned | The SPEC statuses, every `docs/<feature>/` folder, the README, the API and SDK reference and the operator guides describe what main does today (#30). | none |
| sbom | planned | Each released artifact has a signed CycloneDX SBOM (#27). Each pull request has a licence check against an allowlist (#27). | none |
| tls-13-audit | planned | An audit confirms that the network transport uses TLS 1.3 only (#28). | [network-client](network-client/architecture.md) |

## Interfaces

- Go packages: import paths under `github.com/jeremyhahn/go-libsignal/pkg/`. See the [documentation index](README.md).
- Wire formats: the byte formats of the commit in [`RUST_REV`](../RUST_REV). See [message types](message-types/architecture.md) and [serialization](serialization/architecture.md).
- Store interfaces: `pkg/state/store` and `pkg/groups/state/store`. See [state and stores](state-and-stores/architecture.md).
- External keys: `pkg/crypto/keyops`. See [elliptic curves](elliptic-curves/architecture.md).
- Secret memory: `pkg/util/crypto/secret`. See [protected memory](protected-memory/architecture.md).
- Network services: the connector and service interfaces in `pkg/net`. See [network client](network-client/architecture.md).
- Compatibility: a v0.x release can change the API. See the [security policy](../SECURITY.md).

## Release criteria

- The CI gate passes: build, unit tests with the race detector, property tests, integration tests and example builds.
- The interoperability fixtures match their recorded checksums.
- Total test coverage is at least 90%.
- The build passes with `GODEBUG=fips140=only`. The tests pass in that mode, except the exemptions listed in [FIPS](FIPS.md).
- The lint, static analysis, vulnerability and secret scans in the CI gate pass.
- After a change to `RUST_REV`, the fixtures are regenerated and the live tests against Rust libsignal pass.
- The release tag is a semantic version and equals [`VERSION`](../VERSION).
- The [changelog](../CHANGELOG.md) has a section for the released version.
