# Key transparency: engineering

> **Status: NORMATIVE** · Scope: API, algorithms, constants and errors of `pkg/keytrans` · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

Design and boundaries are in [architecture.md](architecture.md).

## Files

| File | Content |
|---|---|
| `keytrans.go` | `KeyTransparency`, configuration, state and result types |
| `verify.go` | verification of searches, monitoring and tree heads |
| `vrf.go` | verifiable random function |
| `left_balanced.go`, `log.go` | log tree and its proofs |
| `implicit.go`, `guide.go` | implicit search tree and `ProofGuide` |
| `prefix.go`, `commitments.go` | prefix tree proofs and commitments |
| `proto.go` | Go structs for the messages |
| `errors.go` | error types |

## Configuration

`KeyTransparency` has one field, `Config`, of type `PublicConfig`:

| Field | Type | Content |
|---|---|---|
| `Mode` | `DeploymentMode` | from `ContactMonitoring()`, `ThirdPartyManagement(keys)` or `ThirdPartyAuditing(keys)` |
| `SignatureKey` | `ed25519.PublicKey` | signing key of the server |
| `VRFKey` | `*VRFPublicKey` | VRF key of the server |

`KeyTransConfigProduction` and `KeyTransConfigStaging`, of type `KeyTransConfig` in `pkg/net/env.go`, have the keys for the production and staging environments.

## Verification functions

Each function exists as a package function, and as a method of `KeyTransparency`. The package functions take the configuration, except `VerifyDistinguished`, which does not need it.

```go
searchUpdate, err := keytrans.VerifySearch(config, searchRequest, searchResponse, searchContext, forceMonitor, time.Now())
monitorUpdate, err := keytrans.VerifyMonitor(config, monitorRequest, monitorResponse, monitorContext, time.Now())
```

| Function | Behaviour |
|---|---|
| `VerifySearch` | returns the new tree head and monitoring data. The method returns a `VerifiedSearchResult` with `Value` and `StateUpdate` |
| `VerifyMonitor` | needs one proof and stored `MonitoringData` for each key in the request, and a last distinguished tree head in the context |
| `VerifyDistinguished` | checks the stored last tree head against the distinguished one. The full tree head must have the size of the stored last tree head. Then the roots are equal, or a consistency proof connects them. Without a stored last tree head, it only checks that the full tree head has a `TreeHead`, and then returns nil |

With `forceMonitor`, the key is monitored as `Owned`, also when it is already monitored. When a key is already monitored, the index and the first position must stay equal. The version must be equal to the version stored at the same position. For a new position, it must not be larger than the version at the next stored position on its monitoring path, if there is one.

`VerifiedSearchResult.TreeRoot()` returns the verified root. `AreAllRootsEqual(others...)` tells whether several results come from the same tree.

## Tree head

The signed bytes are, in this order:

| Item | Encoding |
|---|---|
| Ciphersuite | two zero bytes |
| Deployment mode | 1 byte: 1 contact monitoring, 2 third-party management, 3 third-party auditing |
| Server signature key, VRF key, associated key if any | each with a 16-bit length |
| Tree size | unsigned 64-bit |
| Timestamp in milliseconds | signed 64-bit |
| Root | 32 bytes |

The tree head has one signature for each associated key. `SignatureKey` verifies every one of them, and a missing signature is an error. In `ThirdPartyAuditing`, the key of each auditor verifies the separate head of that auditor.

Consistency rules:

| Case | Requirement |
|---|---|
| No stored tree head | the proof is empty |
| Same size | same root, same timestamp, empty proof |
| Larger size | the timestamp does not decrease; the proof is valid |
| Smaller size | rejected |
| Auditor head as large as the server head | no root and no proof |
| Auditor head smaller | root and valid consistency proof |
| Auditor head larger | rejected |

## Constants

| Constant | Value | Limit for |
|---|---|---|
| `maxTimestampBehind` | 24 hours | age of the server timestamp |
| `maxTimestampAhead` | 60 seconds | server timestamp in the future |
| `maxAuditorTimestampBehind` | 7 days | age of an auditor timestamp |
| `maxAuditorTimestampAhead` | 60 seconds | auditor timestamp in the future |
| `entriesMaxBehind` | 10,000,000 | entries that an auditor may lack |
| `maxTreeSize` | 2^62 | size of the tree |

## State

| Type | Content |
|---|---|
| `LastTreeHead` | a verified tree head and its root |
| `MonitoringData` | `Index` (32 bytes, the VRF output), `Pos` (first position in the log), `Ptrs` (log position to version counter), `Owned`, `SearchKey` |
| `AccountData` | monitoring data for the `ACI`, `E164` and `UsernameHash` of one account, and its `LastTreeHead` |

`MonitoringData.NextMonitor()` returns the smallest tree size at which monitoring gives new information. `Entries`, `LatestLogPosition`, `GreatestVersion` and `Clone` read the data.

For storage, `IntoStored` converts these types to the `Stored…` structs. `StoredTreeHeadToLastTreeHead`, `MonitoringDataFromStored` and `AccountDataFromStored` convert them back.

## VRF

The function is ECVRF-EDWARDS25519-SHA512-TAI from RFC 9381, with suite 0x03.

`NewVRFPublicKey(publicKey [32]byte)` decodes the point and rejects points of small order.

`ProofToHash(message, proof)` takes an 80-byte proof: `gamma` (32), `c` (16) and `s` (32). It does the following:

1. Decode `gamma` as a point, and `c` and `s` as canonical scalars.
2. Compute `H` from the public key and the message by try-and-increment.
3. Compute `U = [s]B + [-c]Y` and `V = [s]H + [-c]gamma` in variable time. All inputs are public.
4. Compute the challenge from the public key, `H`, `gamma`, `U` and `V`, and compare its first 16 bytes with `c` in constant time.
5. Return the first 32 bytes of `SHA-512(0x03 || 0x03 || [8]gamma || 0x00)`.

Try-and-increment decodes the first 32 bytes of this hash as a point, for counters from 0 to 255:

```
SHA-512(0x03 || 0x01 || public_key || message || counter || 0x00)
```

Each valid point is multiplied by the cofactor 8. The first product that is not the identity is `H`.

## Log tree

The nodes of the left-balanced tree have numbers. Leaves are even. The level of node `x` is the number of trailing one bits of `x`.

| Function | Result |
|---|---|
| `leftStep(x)`, `rightStep(x)` | `x ^ (1 << (k-1))` and `x ^ (3 << (k-1))`, where `k` is the level |
| `parentStep(x)` | parent without a limit |
| `logLeft(x)`, `logRight(x, n)` | children in a tree with `n` leaves |
| `logParent(x, n)`, `logSibling(x, n)` | parent and sibling in that tree |
| `logNodeWidth(n)` | `2*(n-1) + 1` for `n` > 0 |
| `logRoot(n)` | `(1 << log2(logNodeWidth(n))) - 1` |

| Hash | Formula |
|---|---|
| Leaf | `SHA-256(prefixRoot \|\| commitment)` |
| Interior node | `SHA-256(left \|\| right)`; each child is 33 bytes: 1 for interior or 0 for leaf, then the hash |

`EvaluateBatchProof(x, n, values, proof)` returns the root that the leaves and the proof give. It does not compare this root. The caller must check it, as the verification functions do with the tree head.

`VerifyConsistencyProof(m, n, proof, mRoot, nRoot)` verifies that the tree of size `m` is a prefix of the tree of size `n`. It requires 0 < `m` < `n`.

## Prefix tree and commitment

`EvaluatePrefix(key, pos, proof)` returns the root of the prefix tree from a proof with 256 siblings of 32 bytes.

| Hash | Formula |
|---|---|
| Leaf | `SHA-256(0x00 \|\| key \|\| counter (32-bit) \|\| pos (64-bit))` |
| Parent | `SHA-256(0x01 \|\| left \|\| right)` |

`Commit(searchKey, data, nonce)` is HMAC-SHA-256 with a fixed 16-byte key over the 16-byte nonce, the search key with a 16-bit length, and the data with a 32-bit length. In a search, the data is the value with its own 32-bit length. `VerifyCommitment` checks it.

## Implicit search tree

The tree covers the log positions from `start` to `n`, without `n`. `implicitMoveWithin` steps left or right until a node is inside this range.

| Function | Result |
|---|---|
| `implicitRoot(start, n)` | root |
| `implicitLeft(x, start, n)`, `implicitRight(x, start, n)` | children |
| `implicitParent(x, n)` | parent below `n` |
| `implicitDirectPath(x, start, n)` | path from `x` to the root |
| `implicitFrontier(start, n)` | the root and its chain of right children |
| `monitoringPath(x, start, n)` | the nodes above `x` that monitoring must check |
| `fullMonitoringPath` | the same, with the frontier |

`ProofGuide` drives the search. With a version, `NewProofGuide(version, pos, n)` starts at the root and searches for this version. With nil it looks for the most recent version and starts with the frontier.

```go
guide, err := keytrans.NewProofGuide(version, pos, treeSize)
resultIdx, resultID, found, err := guide.Consume(func(g *keytrans.ProofGuide, nextID uint64) error {
    // read the step for nextID, then call g.Insert(nextID, counter)
    return nil
})
```

When the counter of a node is less than the wanted version, the search goes right. Otherwise it goes left, to find an earlier entry. It ends at a leaf or at the limit of the range.

## Errors

| Error | Condition |
|---|---|
| `*Error` | a required field is missing, the data is bad, or the verification failed; the kind is only in the text |
| `*LogError` | a malformed proof, a proof that does not match, or invalid input to the log functions |
| `ErrInvalidCurvePoint` | the VRF public key does not decode or has small order |
| `ErrInvalidVRFProof` | the VRF proof is not valid |
| `ErrTryAndIncrementFailed` | no counter gave a point |
| `ErrMalformedPrefixProof` | a prefix proof does not have the correct form, or a VRF proof does not have 80 bytes |
| `ErrInvalidGuideState` | a counter in a `ProofGuide` decreases at a later position |
| `ErrLeafNodeHasNoChildren`, `ErrRootHasNoParent` | invalid step in a tree |
| `ErrEmptyChain`, `ErrMalformedChain` | invalid input to the root calculation |

The verification functions put the text of log and prefix errors into an `*Error`. `errors.Is` does not find the original error there. `VerifyMonitor` returns `ErrLeafNodeHasNoChildren` unchanged when the tree is not larger than the stored `Pos` of a requested key.
