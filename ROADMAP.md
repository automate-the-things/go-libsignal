# go-libsignal roadmap

> **Status: REFERENCE** · Last verified: 2026-12-27

The [specification](docs/SPEC.md) defines each feature.

## Mission

Provide the Signal Protocol and its supporting cryptography as a pure-Go library.
Match the wire formats of Rust libsignal at the commit pinned in [`RUST_REV`](RUST_REV).
Leave storage and network connections to the caller.

## Milestones

- **Dev complete** — the one milestone. Each open feature under Later is on it.

## Complete

- **session-setup** — start a PQXDH session from a pre-key bundle — [v0.2.0-alpha](../../releases/tag/v0.2.0-alpha) — done
- **session-cipher** — encrypt and decrypt with the Double Ratchet — [v0.2.0-alpha](../../releases/tag/v0.2.0-alpha) — done
- **session-facade** — one entry point for session messages — [v0.2.0-alpha](../../releases/tag/v0.2.0-alpha) — done
- **sesame** — manage sessions across the devices of a user — [v0.2.0-alpha](../../releases/tag/v0.2.0-alpha) — done
- **sender-key-groups** — encrypt a group message once for all members — [v0.2.0-alpha](../../releases/tag/v0.2.0-alpha) — done
- **sealed-sender** — hide the sender in version 1 and version 2 messages — [v0.2.0-alpha](../../releases/tag/v0.2.0-alpha) — done
- **spqr** — run the sparse post-quantum ratchet — [v0.2.0-alpha](../../releases/tag/v0.2.0-alpha) — done
- **mlkem-braid** — exchange ML-KEM-768 keys in chunks — [v0.2.0-alpha](../../releases/tag/v0.2.0-alpha) — done
- **triple-ratchet** — combine a caller-supplied cipher with the post-quantum ratchet — [v0.2.0-alpha](../../releases/tag/v0.2.0-alpha) — done
- **message-types** — encode and decode the protocol messages — [v0.2.0-alpha](../../releases/tag/v0.2.0-alpha) — done
- **state-and-stores** — define session records and store interfaces — [v0.2.0-alpha](../../releases/tag/v0.2.0-alpha) — done
- **serialization** — serialize state as protobuf or JSON — [v0.2.0-alpha](../../releases/tag/v0.2.0-alpha) — done
- **crypto-primitives** — provide AES, HPKE, HKDF and an incremental MAC — [v0.2.0-alpha](../../releases/tag/v0.2.0-alpha) — done
- **kem** — provide Kyber1024, ML-KEM-1024 and ML-KEM-768 — [v0.2.0-alpha](../../releases/tag/v0.2.0-alpha) — done
- **elliptic-curves** — provide X25519, XEdDSA and VXEdDSA — [v0.2.0-alpha](../../releases/tag/v0.2.0-alpha) — done
- **protected-memory** — hold secrets in locked memory — [v0.3.2-alpha](../../releases/tag/v0.3.2-alpha) — done
- **fingerprints** — generate and compare safety numbers — [v0.2.0-alpha](../../releases/tag/v0.2.0-alpha) — done
- **usernames** — hash usernames and prove the hash — [v0.2.0-alpha](../../releases/tag/v0.2.0-alpha) — done
- **key-transparency** — verify key transparency log responses — [v0.2.0-alpha](../../releases/tag/v0.2.0-alpha) — done
- **poksho** — prove and verify discrete logarithm statements — [v0.2.0-alpha](../../releases/tag/v0.2.0-alpha) — done
- **zk-credentials** — issue, present and verify credentials — [v0.2.0-alpha](../../releases/tag/v0.2.0-alpha) — done
- **zkgroup** — provide the Signal group credentials — [v0.2.0-alpha](../../releases/tag/v0.2.0-alpha) — done
- **message-backup** — encrypt, decrypt and scramble backups — [v0.2.0-alpha](../../releases/tag/v0.2.0-alpha) — done
- **account-keys** — derive backup keys and hash PINs — [v0.2.0-alpha](../../releases/tag/v0.2.0-alpha) — done
- **svr** — build SVR4 requests and recover a secret — [v0.2.0-alpha](../../releases/tag/v0.2.0-alpha) — done
- **device-transfer** — create device transfer keys and certificates — [v0.2.0-alpha](../../releases/tag/v0.2.0-alpha) — done
- **media-sanitization** — validate and sanitize media files — [v0.2.0-alpha](../../releases/tag/v0.2.0-alpha) — done
- **attestation** — verify enclave evidence and set up encrypted channels — [v0.2.0-alpha](../../releases/tag/v0.2.0-alpha) — done
- **network-client** — provide endpoints, pinners and service interfaces — [v0.2.0-alpha](../../releases/tag/v0.2.0-alpha) — done

## Now

- None.

## Next

- None.

## Later

- **docs-match-main** — the documentation describes what main does today — [#30](../../issues/30) — open
- **sbom** — signed SBOM per released artifact and a licence check per pull request — [#27](../../issues/27) — open
- **tls-13-audit** — confirm that the network transport uses TLS 1.3 only — [#28](../../issues/28) — open

## Future

- None.

## Dependencies

- Upstream: Rust libsignal v0.92.2, pinned by commit in [`RUST_REV`](RUST_REV).
- Upstream: `sparsepostquantumratchet` v1.5.1, the reference for `pkg/spqr` and `pkg/mlkembraid`.
- Upstream: go-enclave, pinned and needed at v0.11.1-alpha. It provides locked memory.
- Downstream: none recorded.
- Standards watch: none. The code pins no draft standard.
