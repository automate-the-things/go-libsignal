# Reference papers

> **Status: REFERENCE** · Last verified: 2026-12-23
> Index of the Signal protocol specifications in this directory and the go-libsignal packages that implement them.

Revisions and dates are as printed on each document's first page. Packages are relative to the repository root.

| Title | Revision and date | File | Implemented by |
|---|---|---|---|
| The Double Ratchet Algorithm | Revision 4, 2025-11-04 | [doubleratchet.pdf](doubleratchet.pdf) | `pkg/session`, `pkg/ratchet`, `pkg/keys/root`, `pkg/keys/chain`; Sparse Post-Quantum Ratchet (section 5): `pkg/spqr`; Triple Ratchet (section 6): `pkg/tripleratchet` |
| The ML-KEM Braid Protocol | Revision 1, 2025-02-21; last updated 2025-09-26 | [mlkembraid.pdf](mlkembraid.pdf) | `pkg/mlkembraid` |
| The PQXDH Key Agreement Protocol | Revision 3, 2023-05-24; last updated 2024-01-23 | [pqxdh.pdf](pqxdh.pdf) | `pkg/ratchet`, `pkg/session` |
| The Sesame Algorithm: Session Management for Asynchronous Message Encryption | Revision 2, 2017-04-14 | [sesame.pdf](sesame.pdf) | `pkg/sesame` |
| The X3DH Key Agreement Protocol | Revision 1, 2016-11-04 | [x3dh.pdf](x3dh.pdf) | `pkg/ratchet`, only with the `legacy_x3dh` build tag; default builds use PQXDH |
| The XEdDSA and VXEdDSA Signature Schemes | Revision 1, 2016-10-20 | [xeddsa.pdf](xeddsa.pdf) | `pkg/ecc` |
