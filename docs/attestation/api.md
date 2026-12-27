# Enclave attestation: API

> **Status: NORMATIVE** · Scope: go-libsignal · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

This is the Go API of `pkg/attest`. The behavior is in [engineering.md](engineering.md).

## Connect to a known service

Pass the first message of the server as `attestationMsg`. The result is a handshake with a verified enclave.

```go
func CDS2NewHandshake(mrenclave []byte, attestationMsg []byte, currentTime time.Time) (*Handshake, error)
func SVR2NewHandshake(mrenclave []byte, attestationMsg []byte, currentTime time.Time, expectedRaftConfig *RaftConfig) (*Handshake, error)
func SVR2NewHandshakeWithRaftConfigLookup(mrenclave []byte, attestationMsg []byte, currentTime time.Time) (*Handshake, error)
func SVR2LookupGroupID(mrenclave []byte) (uint64, bool)

func (h *Handshake) InitialRequest() []byte
func (h *Handshake) Complete(initialReceived []byte) (*ClientConnection, error)
```

```go
handshake, err := attest.SVR2NewHandshake(
    attest.EnclaveIDSVRB_2026Q1Prod, attestationMsg, time.Now(), attest.RaftConfigSVRB_2026Q1Prod)
if err != nil {
    return err
}
// Send handshake.InitialRequest() and read the answer.
conn, err := handshake.Complete(answer)
if err != nil {
    return err
}
defer conn.Destroy()
```

The two functions with a lookup know only the SVR2 enclaves.

## Send and receive

```go
type ClientConnection struct {
    HandshakeHash []byte // the channel binding
}

func (c *ClientConnection) Send(plaintext []byte) ([]byte, error)
func (c *ClientConnection) Recv(ciphertext []byte) ([]byte, error)
func (c *ClientConnection) Destroy()

const (
    NoiseTransportPerPacketMax  = 65535
    NoiseTransportPerPayloadMax = NoiseTransportPerPacketMax - noiseTransportPerPayloadOverhead // 65519
)
```

`Send` encrypts and `Recv` decrypts. They do not use the network. Do not use a connection after `Destroy`.

## Known enclaves

The measurements are `[]byte` variables: `EnclaveIDSVR2_2025Q3Prod`, `EnclaveIDSVR2_2026Q1Staging`, `EnclaveIDSVR2_2026Q1Prod`, `EnclaveIDSVRB_2025Q3Prod`, `EnclaveIDSVRB_2026Q1Staging`, `EnclaveIDSVRB_2026Q1Prod`, `EnclaveIDCDSIStaging` and `EnclaveIDCDSIProd`.

The Raft configurations are `*RaftConfig` variables: `RaftConfigSVR2_2025Q3Prod`, `RaftConfigSVR2_2026Q1Staging`, `RaftConfigSVR2_2026Q1Prod`, `RaftConfigSVRB_2025Q3Prod`, `RaftConfigSVRB_2026Q1Staging` and `RaftConfigSVRB_2026Q1Prod`.

```go
func GetSWAdvisories(mrenclave []byte) []string

var DefaultSWAdvisories = []string{} // for an unknown enclave
```

## Verify another SGX enclave

```go
func ForSGX(mrenclave []byte, evidence []byte, endorsements []byte, acceptableSWAdvisories []string, currentTime time.Time, handshakeType HandshakeType) (*UnvalidatedHandshake, error)

const (
    PreQuantum HandshakeType = iota
    PostQuantum
)

func (u *UnvalidatedHandshake) Validate(expected *RaftConfig) (*Handshake, error)
func (u *UnvalidatedHandshake) SkipRaftValidation() *Handshake
```

`ForSGX` has verified the enclave when it returns. The name `UnvalidatedHandshake` means that the Raft configuration is not checked yet. Call `Validate` for a service with a Raft group. Call `SkipRaftValidation` for a service without one.

```go
type RaftConfig struct {
    MinVotingReplicas  uint32
    MaxVotingReplicas  uint32
    SuperMajority      uint32
    GroupID            uint64
    DBVersion          int32
    AttestationTimeout uint32
    Simulated          bool
}
```

## Verify without a handshake

```go
func VerifyRemoteAttestation(evidenceBytes []byte, endorsementBytes []byte, expectedMREnclave *MREnclave, acceptableSWAdvisories []string, currentTime time.Time) (map[string][]byte, error)

const MREnclaveSize = 32

type MREnclave [MREnclaveSize]byte

var IntelRootPubKey = []byte{ /* a P-256 point */ }
```

The result is the map of verified custom claims. These functions read claims:

```go
func ClaimsFromCustomClaims(customClaims map[string][]byte) (*Claims, error)
func ClaimsFromAttestationData(publicKey []byte, groupConfig *RaftConfig) (*Claims, error)

type Claims struct {
    PublicKey       []byte
    RaftGroupConfig *RaftConfig
    Custom          map[string][]byte
}
```

`ClaimsFromCustomClaims` removes the `pk` and `config` entries from the map it is given, and `Custom` is that same map. It returns an `*EnclaveError` when `pk` is missing.

`ClaimsFromAttestationData` does not verify anything. It only joins its two arguments, and returns an `*EnclaveError` when `groupConfig` is nil.

## Read metrics

```go
func AttestationMetrics(evidenceBytes []byte, endorsementBytes []byte) (map[string]int64, error)
func CDS2ExtractMetrics(attestationMsg []byte) (map[string]int64, error)
```

The values are not verified. Use them only for monitoring. `AttestationMetrics` returns an empty map and a nil error when the evidence does not parse. `CDS2ExtractMetrics` returns an error when the message does not decode.

## Connect to an HSM enclave

```go
func NewHSMClientConnectionEstablishment(trustedPublicKey [PubKeySize]byte, trustedCodeHashes [][CodeHashSize]byte) (*HSMClientConnectionEstablishment, error)
func (e *HSMClientConnectionEstablishment) InitialRequest() []byte
func (e *HSMClientConnectionEstablishment) Complete(initialReceived []byte) (*ClientConnection, error)

const (
    CodeHashSize = 32
    PubKeySize   = 32
)
```

## Use the post-quantum handshake alone

These functions do not attest anything. The client must already trust the key of the server.

```go
func NewNKhfsInitiator(serverStaticPub []byte) (*UnvalidatedHandshake, error)

func NewNKhfsResponder(staticPriv, staticPub []byte) (*NKhfsResponder, error)
func (r *NKhfsResponder) ProcessMessage1(msg1 []byte) ([]byte, *NKhfsCipherState, *NKhfsCipherState, []byte, error)

func (cs *NKhfsCipherState) Encrypt(ad, plaintext []byte) ([]byte, error)
func (cs *NKhfsCipherState) Decrypt(ad, ciphertext []byte) ([]byte, error)
func (cs *NKhfsCipherState) Destroy()
```

Call `SkipRaftValidation` on the result of `NewNKhfsInitiator`. `Validate` always fails, because there is no Raft configuration. `ProcessMessage1` returns the answer, the send cipher, the receive cipher and the handshake hash. Do not use a cipher after `Destroy`.

```go
responder, err := attest.NewNKhfsResponder(staticPriv, staticPub)
if err != nil {
    return err
}
answer, sendCipher, recvCipher, hash, err := responder.ProcessMessage1(request)
if err != nil {
    return err
}
defer sendCipher.Destroy()
defer recvCipher.Destroy()
```

The type `NKhfsHandshake` is exported but has no exported fields or methods. These constants describe the handshake:

```go
const NoisePattern = "Noise_NK_25519_ChaChaPoly_SHA256"
const NoisePatternHFS = "Noise_NKhfs_25519+Kyber1024_ChaChaPoly_SHA256"
const NoiseHandshakeOverheadHFS = 32 + 1568 + 16 + 16
```

## Errors

There are no sentinel errors. Use `errors.As` for the type, and then compare `Kind`.

```go
type EnclaveError struct {
    Kind    EnclaveErrorKind
    Message string
    Err     error
}

type HSMError struct {
    Kind    HSMErrorKind
    Message string
    Err     error
}

type ClientConnectionError struct {
    Message string
    Err     error
}

type AttestationError struct {
    Message string
}
```

```go
var enclaveErr *attest.EnclaveError
if errors.As(err, &enclaveErr) && enclaveErr.Kind == attest.ErrAttestationFailure {
    // Do not connect to this server.
}
```

The first three types have an `Unwrap` method.

| Type | Values |
|---|---|
| `EnclaveErrorKind` | `ErrAttestationFailure`, `ErrNoiseCommunication`, `ErrNoiseHandshake`, `ErrAttestationData`, `ErrInvalidBridgeState` |
| `HSMErrorKind` | `ErrHSMCommunication`, `ErrHSMHandshake`, `ErrTrustedCode`, `ErrInvalidPublicKey`, `ErrInvalidCodeHash`, `ErrHSMInvalidBridgeState` |

`ForSGX` and `ClaimsFromCustomClaims` return a `*RaftConfigDecodeError` when the Raft configuration in the claims does not decode. `Encrypt` and `Decrypt`, and `Send` and `Recv` of a post-quantum session, return an `*NKhfsNonceExhaustedError` when the message counter is at its maximum. `ProcessMessage1` returns `*NKhfsMsgTooShortError` for a message of less than 1616 bytes and `*NKhfsDecryptError` when a part does not decrypt. For an X25519 or KEM key that is not valid it returns the error of the Go cryptography library.

`DcapError`, `PostQuantumUnsupportedError` and `NKhfsDHError` are never returned, so `IsDcapError` is always false for errors of this package:

```go
func IsDcapError(err error) bool
```

### Types of the single checks

These types are exported, but `VerifyRemoteAttestation` and `ForSGX` give only their text. The text of `Uint16OverflowError` and `SignatureFormatError` does not appear either. All have an `Error` method on the pointer.

| Part | Types |
|---|---|
| Steps | `DcapOperationError`, `DcapValidationError` |
| Certificates and revocation | `CertChainError`, `PEMParseError`, `CRLMissingError`, `CRLParseError`, `CRLSignatureError`, `CRLVerificationError`, `RootCRLVerificationError` |
| Endorsements | `EndorsementParseError`, `EndorsementValidationError`, `EndorsementSignatureError`, `EnclaveIdentityParseError`, `EnclaveIdentityVersionError`, `TCBTypeError`, `JSONFieldError`, `HexDecodeError`, `Uint16OverflowError` |
| Evidence and claims | `EvidenceParseError`, `TrailingDataError`, `ClaimsError`, `ClaimsParseError`, `AttestKeyError`, `SignatureFormatError` |
| Quoting enclave | `EnclaveIdentityTypeError`, `QEVendorIDMismatchError`, `MRSignerMismatchError`, `ISVProdIDMismatchError`, `MiscselectMismatchError`, `QEAttributesMismatchError`, `QETCBStatusError`, `QETCBLevelNotFoundError` |
| Platform status | `PCKExtensionParseError`, `ASN1ParseError`, `FMSPCMismatchError`, `PCEIDMismatchError`, `TCBLevelVersionInconsistencyError`, `TCBUnsupportedError`, `TCBStatusUnacceptableError` |

`ProtobufDecodeError` and `ProtobufWireTypeError` describe a service message or a Raft configuration that does not decode. For a service message, only their text is in the `*EnclaveError`. `HandshakeIncompleteError` is wrapped in an `*EnclaveError` or an `*HSMError`, so `errors.As` finds it.
