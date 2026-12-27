# Sealed sender: architecture

> **Status: NORMATIVE** · Scope: go-libsignal · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

## Problem

A server that delivers messages can record who writes to whom. Sealed sender hides the sender from the server. The server sees the recipient, but not the sender. The recipient still needs proof of who sent the message.

## Shape

The sender wraps the inner Signal message and its own certificate in an `UnidentifiedSenderMessageContent` (USMC), and encrypts the USMC to the recipient. The recipient decrypts it, checks the certificate, and then decrypts the inner message.

There are two versions. Both encrypt a USMC:

- **v1** (`0x11`) encrypts to one recipient.
- **v2** (`0x22`, `0x23`) encrypts to many recipients. One encrypted payload is shared, and each recipient gets a small piece of key material that opens it.

## Certificates

Two levels of certificate prove who the sender is:

1. The trust root signs a **server certificate**, which holds a public key of the server.
2. The server signs a **sender certificate**, which binds the sender's identity key to a UUID, a device ID, an optional phone number and an expiration time.

The recipient needs only the public key of the trust root. A sender certificate can contain its server certificate, or name it by key ID. `pkg/sealed` has a table of known server certificates to resolve such an ID.

## Components

| Path | Responsibility |
|---|---|
| `pkg/sealed/certificate.go` | Server and sender certificates |
| `pkg/sealed/known_server_certificates.go` | Table of known server certificates |
| `pkg/sealed/message.go` | USMC |
| `pkg/sealed/contenthint.go` | Content hints |
| `pkg/sealed/sealed_sender.go` | v1, the version dispatcher and the full decrypt functions |
| `pkg/sealed/sealed_sender_v2.go` | v2 encrypt, decrypt and message parser |
| `pkg/sealed/sealed_sender_v2_mrm.go` | Server fan-out of a v2 message |
| `pkg/sealed/secretaccess.go` | Access to key material in locked memory |
| `pkg/sealed/errors.go` | Error types and most sentinel errors |
| `pkg/proto/sealed_sender.proto` | Protobuf schema |

## Data flow for v2

1. The sender encrypts once for all recipients. The result is the *sent* format.
2. The server parses it and builds one message for each recipient, in the *received* format.
3. The recipient decrypts the received format. It needs no Service ID, because its key material is already extracted.

## Trust boundaries

- The trust root public key comes from the caller and is trusted.
- The server is not trusted with the sender's identity. It learns the recipients, their device IDs and registration IDs, and the size of the message.
- The ciphertext is untrusted. A USMC from `SealedSenderDecryptToUSMC` has been decrypted, and its sender key matches the certificate inside. The certificate itself has not been validated. The caller must validate it, or use `SealedSenderDecrypt`, which does. That validation checks the expiry of the certificate against the `timestamp` argument, so the caller must pass the current time.

## What it does not do

- It does not issue certificates for a deployment or fetch them from a server.
- It does not hide the recipient, the message size or the time of delivery.
- `SealedSenderDecrypt` does not decrypt group messages. Use `SealedSenderDecryptToUSMC` and pass the content to the [group cipher](../sender-key-groups/architecture.md).
