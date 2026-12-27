# Key transparency

> **Status: NORMATIVE** · Scope: client-side verification of the public log of identity keys · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

Key transparency lets a client find out when a server gives a false identity key for an account. The server records every change of a key in a public log to which entries are only added. The client checks each answer of the server against this log, and it keeps watching the entries that matter to it. The package `pkg/keytrans` contains the verification.

The API, the constants and the exact formulas are in [engineering.md](engineering.md).

## Roles

| Role | Task |
|---|---|
| Server | keeps the log, signs its state, answers searches with proofs |
| Client | verifies each answer and monitors its keys |
| Auditor | checks the log in full and signs what it saw (third-party auditing) |

The client does not have to trust an answer. A search result includes a VRF proof, prefix tree proofs, an inclusion proof and a signed tree head. The client verifies all of them locally.

## Data structures

| Structure | Purpose |
|---|---|
| Log tree | a Merkle tree over all log entries, in their order; its root and size are the *tree head* |
| Prefix tree | one version for each log entry; maps the index of a key to its version counter and first position |
| Commitment | hides the value of an entry until the server opens it |
| Implicit binary search tree | an order over the log positions that tells client and server which entries to look at |

**VRF.** The index of a search key comes from a verifiable random function. The log does not show which accounts exist, and the client can still check that the server used the correct index.

**Search.** The version counter of a key never decreases along the log. The client can therefore find a version, or the most recent one, with a binary search. The position of each step follows from the size of the tree, so the server cannot choose which entries it shows.

## Search

`VerifySearch` performs these steps:

1. Verify the VRF proof and compute the index of the search key.
2. Check the size of the tree and the first position of the key.
3. Follow the binary search. For each step, evaluate the prefix tree proof and compute the log leaf. The number of steps must be exact.
4. Evaluate the inclusion proof. This gives the root of the log tree.
5. Verify that the commitment opens to the search key and the value.
6. Verify the tree head with this root.
7. Update the monitoring data of the key.

## Monitoring

A server could show one key to one client and a different key to others. After a search, the client keeps the positions that it saw. When the log grows, the client requests these positions, and `VerifyMonitor` checks the entries above them in the search tree. The counters at these entries must fit the counters that the client already knows. Thus a false entry cannot disappear from the log without notice.

`VerifySearch` starts monitoring for a new key in contact monitoring mode, or when the caller asks for it for a key that it owns.

## Tree head

The tree head is the signed state of the log. The client checks:

1. **Consistency** with the last tree head that it saw and with the last distinguished tree head. The size and the timestamp never decrease, and the old log must be a prefix of the new log.
2. **Signatures** of the server. There is one for each key associated with the deployment mode, and each covers that key.
3. **Age** of the timestamp.
4. **Auditors**, in the third-party auditing mode. Each auditor head has its own signature, made with the auditor key, and its own limits for age and for the number of missing entries. When the auditor is behind the server, a consistency proof connects the two heads.

A *distinguished* tree head is a well-known state of the log. All clients look for it with the search key `distinguished`, and use it as a common reference. `VerifyDistinguished` checks that the last tree head is consistent with it.

## Deployment modes

| Mode | Associated keys |
|---|---|
| Contact monitoring | none |
| Third-party management | the keys of the service manager |
| Third-party auditing | the keys of the auditors |

The environments for Signal in `pkg/net` contain three auditor keys for third-party auditing. The caller selects the mode.

## Trust boundaries

| Party | Trust |
|---|---|
| Server | Not trusted for its answers; its public keys are part of the configuration |
| Auditors | Trusted to check the complete log; their public keys are part of the configuration |
| Caller | Must store the last tree head, the last distinguished tree head and the monitoring data, and must supply the correct time |

The checks depend on the stored state. Without a stored tree head the client has no earlier state to compare with.

## What it does not do

- It does not send requests. The environments of the [network client](../network-client/architecture.md) contain the public keys, but no request code for key transparency.
- It does not encode or decode protobuf messages. The caller fills the Go structs.
- It does not verify updates of a key. The types for update requests and responses exist, but no function uses them.
- It does not store state.
