# zkgroup: architecture

> **Status: NORMATIVE** · Scope: go-libsignal · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

## Problem

In a private group system, the server must decide whether a user may act without learning who the user is. The server must also store group members and profile keys that it cannot read. [zk-credentials](../zk-credentials/architecture.md) gives the general credential system. An application still needs fixed credential types, with the exact attributes and wire bytes that Signal uses.

## Shape

`pkg/zkgroup` is the higher-level API for Signal's Private Group System. It wraps `pkg/zkcredential` with one set of types for each use:

| Credential | What it binds | Who learns what |
|---|---|---|
| Auth | ACI, PNI, redemption time | The verifier sees the ACI and PNI only encrypted under the group key |
| Expiring profile key | ACI, profile key, expiration time | The issuer sees the profile key only blinded. The verifier sees the ACI and profile key only encrypted |
| Receipt | Serial, expiration time, receipt level | The issuer sees the serial only blinded. The verifier sees it |
| Backup auth | Backup ID, redemption time, level, type | The issuer sees the backup ID only blinded. The verifier sees it |
| Call link auth | ACI, redemption time | The verifier sees the ACI only encrypted under the call link key |
| Create call link | ACI, timestamp, room ID | The issuer sees the room ID only blinded. The verifier sees it, and sees the ACI only encrypted |

**Group send endorsements** are a different tool. The server endorses all members of a group at once. A member combines the endorsements of some members into one token, which permits sending to those members.

## Life of a credential

1. **Request**: for blind issuance, the client makes a request context, keeps it, and sends the request.
2. **Issue**: the server answers with a response that has a proof. For an expiring profile key credential, it first checks the proof in the request. The other requests have no proof.
3. **Receive**: the client checks the proof and gets the credential.
4. **Present**: the client makes a presentation from the credential.
5. **Verify**: the server that holds the secret parameters checks the presentation.

Auth and call link auth credentials have no blinded attribute, so they skip step 1.

## Components

| Path | Responsibility |
|---|---|
| `pkg/zkgroup/server_params.go` | Server parameters, server signatures, redemption time window |
| `pkg/zkgroup/groups.go` | Group parameters, encryption of blobs, service IDs and profile keys |
| `pkg/zkgroup/auth.go` | Auth credentials |
| `pkg/zkgroup/profiles.go` | Profile keys, commitments and versions |
| `pkg/zkgroup/profile_credentials.go` | Expiring profile key credentials |
| `pkg/zkgroup/profile_key_credential_presentation.go` | Profile key presentation versions |
| `pkg/zkgroup/receipts.go` | Receipt credentials |
| `pkg/zkgroup/group_send_endorsement.go` | Group send endorsements and tokens |
| `pkg/zkgroup/backups.go` | Backup auth credentials |
| `pkg/zkgroup/call_links.go` | Call link credentials |
| `pkg/zkgroup/crypto.go` | Signature keys, attribute points, commitments |
| `pkg/zkgroup/*serialization.go` | Most wire formats. The others are in the file of their type |
| `pkg/zkgroup/zkgroup.go`, `pkg/zkgroup/constants.go` | Common types, sizes and version bytes |
| `pkg/zkgroup/errors.go` | Error types |

## Trust boundaries

- The server is trusted to issue honestly to the right user. It is not trusted with the attributes that are blinded or encrypted.
- `ServerSecretParams` and `GenericServerSecretParams` belong to the server. Whoever holds them can issue and verify.
- `GroupSecretParams` and `CallLinkSecretParams` belong to the members. Whoever holds them can read the encrypted identities.
- All wire bytes are untrusted. The `Deserialize...` functions check lengths and points, and the version byte or reserved byte if the format has one. `DeserializeGroupSendEndorsementsResponse` does not check the points, the receive functions do. The `Deserialize...` functions do not verify proofs. The receive and verify functions do.
- Time comes from the caller. The library does not read the clock.

## What it does not do

- It does not record used receipt serials or refuse a second use. The application does that.
- It does not verify profile key presentations of versions 1 and 2. It only parses them.
- It does not serialize the server parameters or the group parameters.
- It does not talk to a server.
