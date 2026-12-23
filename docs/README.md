# go-libsignal Documentation

> **Status: REFERENCE** · Last verified: 2026-12-23
> Index of the documents under `docs/`; each describes go-libsignal code owned by this repository.

Each feature has its own folder. `architecture.md` gives the problem, the design and the boundaries.
`engineering.md` gives the algorithms, formats, limits and errors. `api.md`, where there is one, gives the Go API.

## Architecture

- [Overview](architecture/overview.md)
- [Security model](architecture/security-model.md)
- [Design patterns](architecture/design-patterns.md)

## Protocol

- Message types: [architecture](message-types/architecture.md), [engineering](message-types/engineering.md), [API](message-types/api.md)
- Serialization: [architecture](serialization/architecture.md), [engineering](serialization/engineering.md), [API](serialization/api.md)
- Sealed sender: [architecture](sealed-sender/architecture.md), [engineering](sealed-sender/engineering.md), [API](sealed-sender/api.md)

## Sessions

- Session setup (PQXDH): [architecture](session-setup/architecture.md), [engineering](session-setup/engineering.md), [API](session-setup/api.md)
- Session cipher (Double Ratchet): [architecture](session-cipher/architecture.md), [engineering](session-cipher/engineering.md), [API](session-cipher/api.md)
- Session facade: [architecture](session-facade/architecture.md), [engineering](session-facade/engineering.md), [API](session-facade/api.md)
- State and stores: [architecture](state-and-stores/architecture.md), [engineering](state-and-stores/engineering.md), [API](state-and-stores/api.md)
- Sesame: [architecture](sesame/architecture.md), [engineering](sesame/engineering.md), [API](sesame/api.md)

## Groups

- Sender key groups: [architecture](sender-key-groups/architecture.md), [engineering](sender-key-groups/engineering.md), [API](sender-key-groups/api.md)

## Post-quantum

- Triple ratchet: [architecture](triple-ratchet/architecture.md), [engineering](triple-ratchet/engineering.md), [API](triple-ratchet/api.md)
- SPQR: [architecture](spqr/architecture.md), [engineering](spqr/engineering.md), [API](spqr/api.md)
- ML-KEM Braid: [architecture](mlkem-braid/architecture.md), [engineering](mlkem-braid/engineering.md), [API](mlkem-braid/api.md)

## Crypto

- Crypto primitives: [architecture](crypto-primitives/architecture.md), [engineering](crypto-primitives/engineering.md), [API](crypto-primitives/api.md)
- KEM: [architecture](kem/architecture.md), [engineering](kem/engineering.md), [API](kem/api.md)
- Elliptic curves: [architecture](elliptic-curves/architecture.md), [engineering](elliptic-curves/engineering.md), [API](elliptic-curves/api.md)
- Protected memory: [architecture](protected-memory/architecture.md), [engineering](protected-memory/engineering.md), [API](protected-memory/api.md)
- [FIPS 140-3 posture](FIPS.md)

## Identity

- Key transparency: [architecture](key-transparency/architecture.md), [engineering](key-transparency/engineering.md), [API](key-transparency/api.md)
- Safety numbers: [architecture](fingerprints/architecture.md), [engineering](fingerprints/engineering.md), [API](fingerprints/api.md)
- Usernames: [architecture](usernames/architecture.md), [engineering](usernames/engineering.md), [API](usernames/api.md)

## Credentials

- Poksho: [architecture](poksho/architecture.md), [engineering](poksho/engineering.md), [API](poksho/api.md)
- ZK credentials: [architecture](zk-credentials/architecture.md), [engineering](zk-credentials/engineering.md), [API](zk-credentials/api.md)
- zkgroup: [architecture](zkgroup/architecture.md), [engineering](zkgroup/engineering.md), [API](zkgroup/api.md)

## Backup and recovery

- Message backup: [architecture](message-backup/architecture.md), [engineering](message-backup/engineering.md), [API](message-backup/api.md)
- Account keys: [architecture](account-keys/architecture.md), [engineering](account-keys/engineering.md), [API](account-keys/api.md)
- Secure value recovery: [architecture](svr/architecture.md), [engineering](svr/engineering.md), [API](svr/api.md)
- Device transfer: [architecture](device-transfer/architecture.md), [engineering](device-transfer/engineering.md), [API](device-transfer/api.md)
- Media sanitization: [architecture](media-sanitization/architecture.md), [engineering](media-sanitization/engineering.md), [API](media-sanitization/api.md)

## Network

- Enclave attestation: [architecture](attestation/architecture.md), [engineering](attestation/engineering.md), [API](attestation/api.md)
- Network client: [architecture](network-client/architecture.md), [engineering](network-client/engineering.md), [API](network-client/api.md)

## Maintainer

- [Bumping the pinned Rust libsignal commit](maintainer/bumping-rust-rev.md)

## Reference papers

The [paper index](references/README.md) gives the revision of each paper and the packages that implement it.

- [X3DH](references/x3dh.pdf)
- [PQXDH](references/pqxdh.pdf)
- [Double Ratchet](references/doubleratchet.pdf)
- [XEdDSA](references/xeddsa.pdf)
- [Sesame](references/sesame.pdf)
- [ML-KEM Braid](references/mlkembraid.pdf)
