# Secure value recovery

> **Status: NORMATIVE** · Scope: backup and restore of a secret behind a PIN or password, with several enclave servers · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

Secure value recovery (SVR) lets a user recover a secret with a PIN. The servers limit the number of guesses, so a short PIN is safe enough. Version 4 of the protocol splits the secret across several servers with an oblivious pseudorandom function (OPRF) over Ristretto255. When the shares go to two or more independent servers, no single server learns the PIN or the secret.

The feature has two layers:

| Layer | Package | Task |
|---|---|---|
| Protocol | `pkg/svr` | creates serialized requests and processes serialized responses |
| Client | `pkg/net` (`svrb.go`) | sends the requests to all servers over attested connections |

The API, the KDF labels and the errors are in [engineering.md](engineering.md). The attested connections are described in [enclave attestation](../attestation/architecture.md).

## Backup

The client splits three values into one share for each server:

| Shares | Property | Purpose |
|---|---|---|
| OPRF key shares | sum to the OPRF key | evaluate the password |
| Encryption shares | XOR to the encryption secret | protect the output key |
| Zero shares | sum to zero | hide the individual OPRF results during restore |

```
password -> 64-byte uniform input -> Ristretto255 point P
P * OPRF key -> authentication point -> master authentication key
master authentication key -> one commitment for each server
master authentication key + encryption secret -> output key
```

Each server receives a random version number, the limit on tries, its three shares and its commitment. The caller uses the output key to protect its own data. The output key never goes to a server.

## Restore

**Phase 1.** The client blinds the password point with a random scalar and sends the result to each server. Each server returns its part of the OPRF result, blinded with its zero share.

**Phase 2.** The client:

1. selects a version that every server has;
2. adds the results, which cancels the zero shares, and removes its own blinding;
3. derives the authentication keys and sends a proof to each server;
4. joins the encryption shares that the servers return and derives the output key.

The challenge of the proof is `SHA-512(proof point || blinded point || handshake hash)`. The handshake hash of the attested connection binds the proof to that connection, so a proof cannot be replayed on another one.

A wrong password uses one try. The error tells the caller how many tries remain.

## Trust boundaries

- One server alone learns nothing about the password only when there are two or more servers run by independent operators. `NewOPRFBackup4` accepts a single server ID, and that server then receives the whole OPRF key and the whole encryption secret. Do not send all the shares to one operator. All servers together could test guesses, which is why each one must run in an attested enclave that enforces the limit.
- Every server must take part in a backup and in a restore. If one connection fails, the operation fails. Only the removal of a backup continues with the servers that can be reached.
- The limit on tries exists only on the servers.

## What it does not do

- `pkg/svr` opens no connections. `pkg/net` defines the connector and transport interfaces; the caller implements them.
- The client does not retry and does not wait between connections.
