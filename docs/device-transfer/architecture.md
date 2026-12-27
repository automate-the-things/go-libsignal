# Device transfer

> **Status: NORMATIVE** · Scope: key and certificate creation for a device-to-device transfer · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

Two devices that transfer an account need an RSA key and a self-signed certificate for their connection. `pkg/devicetransfer` creates both. The exported surface, the certificate fields and the errors are in [engineering.md](engineering.md).

## Design

- The package is stateless. The caller stores the key and the certificate, and opens the connection.
- The key is an RSA key of 4096 bits unless the caller asks for another size.
- The certificate is self-signed. It proves possession of the key and nothing else. The two devices must compare or pin the certificate through a channel of their own.
- The subject layout matches the Rust reference implementation, so a peer that runs the reference implementation sees the same names.
- The key can stay behind a signer interface. A caller with a hardware key passes a signer instead of key bytes.

## Differences from the Rust reference implementation

| Point | go-libsignal | Rust libsignal |
|---|---|---|
| Key size of zero or less | uses 4096 bits | returns an error |
| Smallest key size | 2048 bits | no minimum |
| Private key input for the certificate | PKCS#8, then PKCS#1 | PKCS#8 |

## What it does not do

- It opens no connection and moves no account data.
- It does not verify the certificate of the peer.
- It sets no key usage, extended key usage or basic constraints on the certificate, which matches the Rust reference implementation.
