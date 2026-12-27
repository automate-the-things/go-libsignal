# Key transparency: API

> **Status: NORMATIVE** · Scope: go-libsignal · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

This is the Go API of `pkg/keytrans`. The behavior is in [engineering.md](engineering.md).

The package verifies answers of a key transparency server. It does not use the network, and it does not decode messages. The caller fills the message structs.

## Make a configuration

```go
type KeyTransparency struct {
    Config PublicConfig
}

type PublicConfig struct {
    Mode         DeploymentMode
    SignatureKey ed25519.PublicKey
    VRFKey       *VRFPublicKey
}

func ContactMonitoring() DeploymentMode
func ThirdPartyManagement(keys []ed25519.PublicKey) DeploymentMode
func ThirdPartyAuditing(keys []ed25519.PublicKey) DeploymentMode

func NewVRFPublicKey(publicKey [32]byte) (*VRFPublicKey, error)
func (pk *VRFPublicKey) AsBytes() *[32]byte
```

The [network client](../network-client/api.md) has the keys for each environment:

```go
keys := net.KeyTransConfigProduction
vrfKey, err := keytrans.NewVRFPublicKey(keys.VRFKeyMaterial)
if err != nil {
    return err
}
var auditors []ed25519.PublicKey
for _, k := range keys.AuditorKeyMaterials {
    auditors = append(auditors, ed25519.PublicKey(k[:]))
}
kt := keytrans.KeyTransparency{Config: keytrans.PublicConfig{
    Mode:         keytrans.ThirdPartyAuditing(auditors),
    SignatureKey: ed25519.PublicKey(keys.SigningKeyMaterial[:]),
    VRFKey:       vrfKey,
}}
```

## Verify a search

```go
func (kt *KeyTransparency) VerifySearch(request SlimSearchRequest, response FullSearchResponse, context SearchContext, forceMonitor bool, now time.Time) (*VerifiedSearchResult, error)
func VerifySearch(config *PublicConfig, req SlimSearchRequest, res FullSearchResponse, context SearchContext, forceMonitor bool, now time.Time) (*SearchStateUpdate, error)

func NewSlimSearchRequest(searchKey []byte) SlimSearchRequest
func NewFullSearchResponse(condensed *CondensedTreeSearchResponse, treeHead *FullTreeHead) FullSearchResponse

type SlimSearchRequest struct {
    SearchKey []byte
    Version   *uint32 // nil for the most recent version
}

type FullSearchResponse struct {
    Condensed *CondensedTreeSearchResponse
    TreeHead  *FullTreeHead
}

type SearchContext struct {
    LastTreeHead              *LastTreeHead
    LastDistinguishedTreeHead *LastTreeHead
    Data                      *MonitoringData
}
```

Both fields of `FullSearchResponse` are required. The context is the stored state from the last call. Leave its fields nil when there is no state. When `forceMonitor` is true, the new monitoring data has `Owned` set. When it is false and `Data` is nil, only the `ContactMonitoring` mode makes new monitoring data. The other modes return nil in `MonitoringData`.

```go
result, err := kt.VerifySearch(
    keytrans.NewSlimSearchRequest(searchKey),
    keytrans.NewFullSearchResponse(condensed, treeHead),
    searchContext, false, time.Now())
if err != nil {
    return err
}
// Use result.Value and store result.StateUpdate.
```

The method returns the value and the new state. The package function returns only the new state. Both fail when the response has no `Value`.

```go
type VerifiedSearchResult struct {
    Value       []byte
    StateUpdate SearchStateUpdate
}

func (vsr *VerifiedSearchResult) TreeRoot() *TreeRoot
func (vsr *VerifiedSearchResult) AreAllRootsEqual(others ...*VerifiedSearchResult) bool // ignores nil

type SearchStateUpdate struct {
    TreeHead       TreeHead
    TreeRoot       TreeRoot
    MonitoringData *MonitoringData
}
```

## Verify a monitor answer

```go
func (kt *KeyTransparency) VerifyMonitor(request *MonitorRequest, response *MonitorResponse, context MonitorContext, now time.Time) (*MonitorStateUpdate, error)
func VerifyMonitor(config *PublicConfig, req *MonitorRequest, res *MonitorResponse, context MonitorContext, now time.Time) (*MonitorStateUpdate, error)

type MonitorContext struct {
    LastTreeHead              *LastTreeHead
    LastDistinguishedTreeHead *LastTreeHead // required
    Data                      map[string]*MonitoringData
}

type MonitorStateUpdate struct {
    TreeHead       TreeHead
    TreeRoot       TreeRoot
    MonitoringData map[string]*MonitoringData
}
```

The key of both maps is the search key as a string. Each requested key needs an entry in `context.Data`. A request for the search key `distinguished` also needs `Consistency.Last`.

## Verify the distinguished tree head

```go
func (kt *KeyTransparency) VerifyDistinguished(fullTreeHead *FullTreeHead, lastTreeHead *LastTreeHead, lastDistinguishedTreeHead *LastTreeHead) error
func VerifyDistinguished(fth *FullTreeHead, lastTreeHead *LastTreeHead, lastDistinguishedTreeHead *LastTreeHead) error
```

Neither form uses a configuration. Pass the stored `lastTreeHead`, so that the new tree head is checked against it. When it is not nil, its tree size must equal the size of the new tree head, and `lastDistinguishedTreeHead` is required.

## State

```go
type TreeRoot = [32]byte

type LastTreeHead struct {
    Head TreeHead
    Root TreeRoot
}

type LocalStateUpdate struct {
    TreeHead TreeHead
    TreeRoot TreeRoot
}

type MonitoringData struct {
    Index     [32]byte
    Pos       uint64
    Ptrs      map[uint64]uint32 // log position to version
    Owned     bool
    SearchKey []byte
}

func (md *MonitoringData) Clone() MonitoringData
func (md *MonitoringData) NextMonitor() uint64
func (md *MonitoringData) Entries() []uint64 // sorted positions
func (md *MonitoringData) LatestLogPosition() uint64
func (md *MonitoringData) GreatestVersion() uint32

type AccountData struct {
    ACI          MonitoringData
    E164         *MonitoringData
    UsernameHash *MonitoringData
    LastTreeHead LastTreeHead
}
```

## Stored state

These functions convert the state to and from structs for storage. The caller encodes the structs.

```go
func (lth *LastTreeHead) IntoStored(storedAt time.Time) StoredTreeHead
func StoredTreeHeadToLastTreeHead(sth *StoredTreeHead) *LastTreeHead

func (md *MonitoringData) IntoStored(searchKey []byte) StoredMonitoringData
func MonitoringDataFromStored(smd *StoredMonitoringData) *MonitoringData

func (ad *AccountData) IntoStored(aciSearchKey []byte, e164SearchKey []byte, usernameHashSearchKey []byte, storedAt time.Time) StoredAccountData
func AccountDataFromStored(stored *StoredAccountData) (*AccountData, error)
```

`StoredTreeHeadToLastTreeHead` returns nil when the tree head is missing or the root does not have 32 bytes. The `StoredTreeHead` from `IntoStored` points into its `LastTreeHead`. The two conversions of `MonitoringData` share the `Ptrs` map with their input. Use `Clone` first if you change it.

```go
type StoredTreeHead struct {
    TreeHead   *TreeHead
    Root       []byte
    StoredAtMs uint64
}

type StoredMonitoringData struct {
    Index     []byte
    Pos       uint64
    Ptrs      map[uint64]uint32
    Owned     bool
    SearchKey []byte
}

type StoredAccountData struct {
    ACI          *StoredMonitoringData
    E164         *StoredMonitoringData
    UsernameHash *StoredMonitoringData
    LastTreeHead *StoredTreeHead
}
```

## Messages

These structs have the fields of the protobuf messages.

| Type | Fields |
|---|---|
| `TreeHead` | `TreeSize uint64`, `Timestamp int64`, `Signatures []Signature` |
| `Signature` | `AuditorPublicKey []byte`, `SignatureBytes []byte` |
| `FullTreeHead` | `TreeHead *TreeHead`, `Last [][]byte`, `Distinguished [][]byte`, `FullAuditorTreeHeads []FullAuditorTreeHead` |
| `AuditorTreeHead` | `TreeSize uint64`, `Timestamp int64`, `Signature []byte` |
| `FullAuditorTreeHead` | `TreeHead *AuditorTreeHead`, `RootValue []byte`, `Consistency [][]byte`, `PublicKey []byte` |
| `ProofStep` | `Prefix *PrefixProof`, `Commitment []byte` |
| `SearchProof` | `Pos uint64`, `Steps []ProofStep`, `Inclusion [][]byte` |
| `UpdateValue` | `Value []byte` |
| `Consistency` | `Last *uint64`, `Distinguished *uint64` |
| `CondensedTreeSearchResponse` | `VRFProof []byte`, `Search *SearchProof`, `Opening []byte`, `Value *UpdateValue` |
| `UpdateRequest` | `SearchKey []byte`, `Value []byte`, `Consistency *Consistency` |
| `UpdateResponse` | `TreeHead *FullTreeHead`, `VRFProof []byte`, `Search *SearchProof`, `Opening []byte` |
| `MonitorKey` | `SearchKey []byte`, `EntryPosition uint64`, `CommitmentIndex []byte` |
| `MonitorRequest` | `Keys []MonitorKey`, `Consistency *Consistency` |
| `MonitorProof` | `Steps []ProofStep` |
| `MonitorResponse` | `TreeHead *FullTreeHead`, `Proofs []MonitorProof`, `Inclusion [][]byte` |

The chat server answers for a whole account. `ChatSearchResponse`, `ChatDistinguishedResponse` and `ChatMonitorResponse` hold these answers. Each has one `TreeHead *FullTreeHead` for all its proofs.

| Type | Other fields |
|---|---|
| `ChatSearchResponse` | `ACI`, `E164` and `UsernameHash`, each a `*CondensedTreeSearchResponse` |
| `ChatDistinguishedResponse` | `Distinguished *CondensedTreeSearchResponse` |
| `ChatMonitorResponse` | `ACI`, `UsernameHash` and `E164`, each a `*MonitorProof`; `Inclusion [][]byte` |

## Single proofs

The verification functions call these. Most callers do not need them.

```go
type Hash = [32]byte

func (pk *VRFPublicKey) ProofToHash(m []byte, proof *[80]byte) ([32]byte, error)

func EvaluateBatchProof(x []uint64, n uint64, values []Hash, proof []Hash) (Hash, error)
func VerifyConsistencyProof(m, n uint64, proof []Hash, mRoot, nRoot *Hash) error

type PrefixProof struct {
    Proof   [][]byte
    Counter uint32
}

func EvaluatePrefix(key *[32]byte, pos uint64, proof *PrefixProof) ([32]byte, error)

func Commit(searchKey, data []byte, nonce *[16]byte) []byte
func VerifyCommitment(searchKey, commitment, data []byte, nonce *[16]byte) bool

func NewProofGuide(version *uint32, pos, n uint64) (*ProofGuide, error)
func (g *ProofGuide) Insert(id uint64, ctr uint32)
func (g *ProofGuide) Consume(step func(guide *ProofGuide, id uint64) error) (int, uint64, bool, error)
```

`EvaluateBatchProof` and `EvaluatePrefix` return the root for which the proof is valid. Compare it with a root that you trust. `VerifyConsistencyProof` needs 0 < m < n. `Consume` returns the index and the log position of the result. The boolean is false when there is no result.

## Errors

Most failed checks in the verification functions return an `*Error`. The log tree functions return a `*LogError` or one of the sentinels `ErrEmptyChain`, `ErrMalformedChain` and `ErrRootHasNoParent`. Both have only the method `Error() string`.

The sentinels are for `errors.Is`:

| Sentinel | Type |
|---|---|
| `ErrEmptyChain` | `ErrKeytransEmptyChain` |
| `ErrMalformedChain` | `ErrKeytransMalformedChain` |
| `ErrRootHasNoParent` | `ErrKeytransRootHasNoParent` |
| `ErrMalformedPrefixProof` | `ErrKeytransMalformedPrefixProof` |
| `ErrInvalidCurvePoint` | `ErrKeytransInvalidCurvePoint` |
| `ErrInvalidVRFProof` | `ErrKeytransInvalidVRFProof` |
| `ErrTryAndIncrementFailed` | `ErrKeytransTryAndIncrementFailed` |
| `ErrInvalidGuideState` | `ErrKeytransInvalidGuideState` |
| `ErrLeafNodeHasNoChildren` | `ErrKeytransLeafNodeHasNoChildren` |

`VerifySearch` returns the errors of the VRF and of the proof guide unchanged. `VerifyMonitor` returns `ErrLeafNodeHasNoChildren` unchanged when the tree is not larger than the stored `Pos` of a requested key. Errors of the log tree and the prefix tree become text in an `*Error`, so `errors.Is` does not find them. A VRF proof that does not have 80 bytes returns `ErrMalformedPrefixProof`.
