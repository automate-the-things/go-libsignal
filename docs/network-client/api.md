# Network client: API

> **Status: NORMATIVE** · Scope: go-libsignal · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

This is the Go API of `pkg/net` and `pkg/net/embeddedcerts`. The behavior and the values are in [engineering.md](engineering.md).

The package has configuration, data types and interfaces. It does not open connections. The caller implements the interfaces. The backup client of this package is in [secure value recovery](../svr/api.md).

## Select an environment

```go
type Environment int

const (
    EnvironmentProduction Environment = iota
    EnvironmentStaging
)

func (e Environment) String() string

func Production() *Env
func Staging() *Env
func EnvForEnvironment(env Environment) *Env

type Env struct {
    CDSI                           EnclaveEndpoint
    SVR2                           EnclaveEndpoint
    SVRB                           SvrBEnv
    ChatDomainConfig               DomainConfig
    ExperimentalChatH2DomainConfig DomainConfig
    KeyTrans                       KeyTransConfig
}

type SvrBEnv struct {
    Current  []*EnclaveEndpoint
    Previous []*EnclaveEndpoint
}

func (s *SvrBEnv) CurrentAndPrevious() []*EnclaveEndpoint
```

```go
env := net.EnvForEnvironment(net.EnvironmentStaging)
host := env.ChatDomainConfig.Connect.Hostname
```

## Endpoint configuration

```go
const DefaultHTTPSPort = 443

type DomainConfig struct {
    Connect ConnectionConfig
    IPv4    []net.IP // fallback addresses
    IPv6    []net.IP // fallback addresses
}

type ConnectionConfig struct {
    Hostname               string
    Port                   uint16
    Certs                  RootCertificates
    MinTLSVersion          *TLSVersion
    HTTPVersion            *HTTPVersion
    ConfirmationHeaderName string
    Proxy                  *ConnectionProxyConfig
}

type ConnectionProxyConfig struct {
    PathPrefix string
    Configs    [2]ProxyConfig
}

type ProxyConfig struct {
    RouteType string
    HTTPHost  string
    SNIList   []string
    Certs     RootCertificates
}

type TLSVersion int

const (
    TLSVersion12 TLSVersion = iota
    TLSVersion13
)

type HTTPVersion int

const (
    HTTPVersion1_1 HTTPVersion = iota
    HTTPVersion2
)
```

`TLSVersion` values are not the version numbers of `crypto/tls`. Convert them before you use them in a `tls.Config`.

The package also has the constants `TimestampHeaderName`, `AlertHeaderName`, `ConnectionInvalidatedCloseCode`, `ConnectedElsewhereCloseCode`, `ChatWebSocketPath` and `ChatProvisioningPath`.

## Key transparency keys

```go
type KeyTransConfig struct {
    SigningKeyMaterial  [32]byte
    VRFKeyMaterial      [32]byte
    AuditorKeyMaterials [][32]byte
}

var KeyTransConfigProduction = KeyTransConfig{ /* ... */ }
var KeyTransConfigStaging = KeyTransConfig{ /* ... */ }
```

The [key transparency API](../key-transparency/api.md) shows how to use them.

## Credentials

```go
type Auth struct {
    Username string
    Password string
}

func AuthFromUIDAndSecret(uid [16]byte, secret [32]byte) Auth
func (a *Auth) BasicAuthHeader() string
func (a *Auth) SetAuthHeader(req *http.Request)
```

`AuthFromUIDAndSecret` uses the current time.

## Pin certificates

```go
type RootCertificates int

const (
    RootCertificatesNative RootCertificates = iota
    RootCertificatesSignal
    RootCertificatesProxyG
)

type CertificatePinner interface {
    PinCertificates(certs RootCertificates) *tls.Config
}

func NewEmbeddedCertificatePinner() (*StaticCertificatePinner, error)

type StaticCertificatePinner struct {
    SignalCerts [][]byte // DER
    ProxyCerts  [][]byte // DER
}

func (p *StaticCertificatePinner) PinCertificates(certs RootCertificates) *tls.Config

type DefaultCertificatePinner struct{}

func (d *DefaultCertificatePinner) PinCertificates(certs RootCertificates) *tls.Config

func NewCertPoolFromDER(certs ...[]byte) (*x509.CertPool, error)
```

Use `NewEmbeddedCertificatePinner` for Signal services. `DefaultCertificatePinner` has no roots, so its configuration rejects every connection to a Signal host or to the Google proxy. For `RootCertificatesNative` it returns nil, like the other implementation.

```go
pinner, err := net.NewEmbeddedCertificatePinner()
if err != nil {
    return err
}
connect := net.Production().ChatDomainConfig.Connect
tlsConfig := pinner.PinCertificates(connect.Certs)
if tlsConfig == nil {
    tlsConfig = &tls.Config{} // system roots
}
tlsConfig.ServerName = connect.Hostname
if connect.MinTLSVersion != nil && *connect.MinTLSVersion == net.TLSVersion13 {
    tlsConfig.MinVersion = tls.VersionTLS13
}
```

`pkg/net/embeddedcerts` has the embedded roots as parsed certificates:

```go
func SignalCAs() ([]*x509.Certificate, error)
func GoogleProxyCAs() ([]*x509.Certificate, error)
```

## Implement the transport

The caller implements these interfaces.

```go
type WebSocketTransport interface {
    Connect(ctx context.Context, url string, headers http.Header) (WebSocketConnection, error)
}

type WebSocketConnection interface {
    SendMessage(ctx context.Context, data []byte) error
    ReceiveMessage(ctx context.Context) ([]byte, error)
    Close() error
}

type Connector interface {
    Connect(ctx context.Context, address string, port uint16) (WebSocketConnection, error)
}

type RouteSelector interface {
    SelectRoute(ctx context.Context, config *DomainConfig) (*SelectedRoute, error)
}

type NetworkChangeNotifier interface {
    Changes() <-chan struct{}
}
```

```go
type SelectedRoute struct {
    Address    string
    Port       uint16
    SNI        string
    HTTPHost   string
    PathPrefix string
    RouteInfo  RouteInfo
}

func (r *SelectedRoute) String() string

type RouteInfo struct {
    RouteType   string
    Description string
}

func (r RouteInfo) String() string

type WSConfig struct {
    LocalIdleTimeout            time.Duration
    RemoteIdlePingTimeout       time.Duration
    RemoteIdleDisconnectTimeout time.Duration
}

func DefaultWSConfig() WSConfig
```

## Record connection results

```go
type ConnectConfig struct {
    ConnectTimeout               time.Duration
    NetworkInterfacePollInterval time.Duration
    MaxConnectionAttempts        int
    CooldownMaxDelay             time.Duration
}

func DefaultConnectConfig() ConnectConfig

func NewConnectState(config ConnectConfig) *ConnectState
func (cs *ConnectState) RecordSuccess(route string)
func (cs *ConnectState) RecordFailure(route string)
func (cs *ConnectState) Reset()

type ConnectionResources struct {
    ConnectState           *ConnectState
    ConfirmationHeaderName string
}
```

`ConnectState` has no method that returns the recorded results. It also does not apply the limits of `ConnectConfig`. The transport of the caller applies them.

## Connect to an enclave

```go
type EnclaveKind int

const (
    EnclaveKindCDSI EnclaveKind = iota
    EnclaveKindSvrSgx
)

func (k EnclaveKind) URLPath(mrEnclave []byte) string

type EnclaveEndpoint struct {
    DomainConfig DomainConfig
    WSConfig     WSConfig
    Params       EndpointParams
}

type EndpointParams struct {
    MrEnclave  MrEnclave
    RaftConfig *attest.RaftConfig // nil for CDSI
}

type MrEnclave struct {
    Value []byte
    Kind  EnclaveKind
}

type NewHandshaker interface {
    NewHandshake(params *EndpointParams, attestationMessage []byte) (*attest.Handshake, error)
}

type CDSIHandshaker struct{}

func (h *CDSIHandshaker) NewHandshake(params *EndpointParams, attestationMessage []byte) (*attest.Handshake, error)

type SvrSgxHandshaker struct{}

func (h *SvrSgxHandshaker) NewHandshake(params *EndpointParams, attestationMessage []byte) (*attest.Handshake, error)
```

```go
endpoint := net.Production().CDSI
path := endpoint.Params.MrEnclave.Kind.URLPath(endpoint.Params.MrEnclave.Value)
// Open a WebSocket to path and receive attestationMessage.
handshaker := &net.CDSIHandshaker{}
handshake, err := handshaker.NewHandshake(&endpoint.Params, attestationMessage)
```

The [attestation API](../attestation/api.md) shows how to complete the handshake.

## Chat

```go
type ChatService interface {
    ConnectAuthenticated(
        ctx context.Context,
        headers *AuthenticatedChatHeaders,
        listener ChatEventListener,
    ) (ChatConnection, error)

    ConnectUnauthenticated(
        ctx context.Context,
        headers *UnauthenticatedChatHeaders,
        listener ChatEventListener,
    ) (ChatConnection, error)
}

type ChatConnection interface {
    Send(ctx context.Context, request *ChatRequest, timeout time.Duration) (*ChatResponse, error)
    Disconnect(ctx context.Context) error
    ConnectionInfo() *ChatConnectionInfo
}
```

The package has no implementation of these interfaces.

```go
type AuthenticatedChatHeaders struct {
    Auth           Auth
    ReceiveStories ReceiveStories
    Languages      LanguageList
}

type UnauthenticatedChatHeaders struct {
    Languages LanguageList
}

type ReceiveStories bool
type LanguageList []string // for the Accept-Language header

type ChatRequest struct {
    Method  string
    Path    string
    Headers http.Header
    Body    []byte
}

type ChatResponse struct {
    Status  int
    Message string
    Headers http.Header
    Body    []byte
}

type ChatEventListener func(event ChatEvent)

type ChatEvent struct {
    Kind    ChatEventKind
    Request *ChatRequest // for ChatEventKindServerRequest
    Error   error        // for ChatEventKindDisconnected
}

type ChatEventKind int

const (
    ChatEventKindServerRequest ChatEventKind = iota
    ChatEventKindDisconnected
)
```

These types describe a connection or a request:

```go
type ChatConnectionInfo struct {
    RouteInfo  RouteInfo
    LocalAddr  string
    RemoteAddr string
}

func (ci *ChatConnectionInfo) String() string

type ChatDebugInfo struct {
    IpType         IpType
    Duration       time.Duration
    ConnectionInfo string
}

type IpType int

const (
    IpTypeUnknown IpType = iota
    IpTypeIPv4
    IpTypeIPv6
)
```

## Contact discovery

```go
type CdsiService interface {
    Lookup(ctx context.Context, auth *Auth, request *CdsiLookupRequest) (*CdsiToken, *CdsiLookupResponse, error)
}

type CdsiLookupRequest struct {
    NewE164s          []E164
    PrevE164s         []E164 // numbers that the token covers
    AcisAndAccessKeys []AciAndAccessKey
    Token             []byte // empty for a first request
}

type CdsiLookupResponse struct {
    Records          []CdsiLookupResponseEntry
    DebugPermitsUsed int32
}

type CdsiToken []byte
```

The package has no implementation of `CdsiService`. An implementation can use these types and functions for the wire format:

```go
const (
    E164SerializedLen                = 8
    UUIDSerializedLen                = 16
    AciAndAccessKeySerializedLen     = UUIDSerializedLen + 16
    LookupResponseEntrySerializedLen = E164SerializedLen + UUIDSerializedLen*2
)

type E164 uint64

func (e E164) Bytes() [E164SerializedLen]byte
func E164FromBytes(b [E164SerializedLen]byte) (E164, error)

type AciAndAccessKey struct {
    ACI       [16]byte
    AccessKey [16]byte
}

func (a *AciAndAccessKey) Bytes() [AciAndAccessKeySerializedLen]byte

type CdsiLookupResponseEntry struct {
    E164 E164
    ACI  [16]byte // all zeros when not found
    PNI  [16]byte // all zeros when not found
}

func (e *CdsiLookupResponseEntry) HasACI() bool
func (e *CdsiLookupResponseEntry) HasPNI() bool
func (e *CdsiLookupResponseEntry) Bytes() [LookupResponseEntrySerializedLen]byte
func LookupResponseEntryFromBytes(b [LookupResponseEntrySerializedLen]byte) (CdsiLookupResponseEntry, error)

func SerializeE164s(e164s []E164) []byte
func SerializeAciAndAccessKeys(pairs []AciAndAccessKey) []byte
func DeserializeLookupResponseEntries(data []byte) ([]CdsiLookupResponseEntry, error)
```

`E164FromBytes` and `LookupResponseEntryFromBytes` return an error for the number zero. `DeserializeLookupResponseEntries` skips such entries.

The close codes of the service have the type `CdsiCloseCode`: `CdsiCloseCodeInvalidArgument`, `CdsiCloseCodeRateLimitExceeded`, `CdsiCloseCodeServerInternalError`, `CdsiCloseCodeServerUnavailable` and `CdsiCloseCodeInvalidToken`.

## Secure value recovery

```go
type SvrService interface {
    ConnectSVR2(ctx context.Context, auth *Auth) (*SvrConnection, error)
    ConnectSVRB(ctx context.Context, auth *Auth) ([]*SvrConnection, error)
}

type SvrConnection struct {
    Attested    *attest.ClientConnection
    RouteInfo   RouteInfo
    EnclaveKind EnclaveKind
}
```

The package has no implementation of `SvrService`.

## Errors

Use `errors.As` for the error types. Each type in this table has the method `Unwrap`. The kinds are constants.

| Type | Other fields | Kinds |
|---|---|---|
| `*ChatConnectError` | `RetryAfter` | `ChatConnectErrorAllAttemptsFailed`, `ChatConnectErrorDeviceDeregistered`, `ChatConnectErrorAppExpired`, `ChatConnectErrorRetryLater` |
| `*ChatSendError` | none | `ChatSendErrorDisconnected`, `ChatSendErrorRequestTimedOut`, `ChatSendErrorIncomingDataInvalid` |
| `*CdsiLookupError` | `RetryAfter`, `ServerReason` | `CdsiLookupErrorAttestationFailed`, `CdsiLookupErrorRateLimited`, `CdsiLookupErrorInvalidToken`, `CdsiLookupErrorProtocol`, `CdsiLookupErrorTransport`, `CdsiLookupErrorWebSocket`, `CdsiLookupErrorTimeout`, `CdsiLookupErrorInvalidArgument`, `CdsiLookupErrorServer`, `CdsiLookupErrorInvalidResponse` |
| `*SvrError` | `RetryAfter` | `SvrErrorWebSocketConnect`, `SvrErrorRateLimited`, `SvrErrorWebSocket`, `SvrErrorProtocol`, `SvrErrorAttestation`, `SvrErrorAllAttemptsFailed` |
| `*CertPinError` | none | `CertPinErrorNoCertificates`, `CertPinErrorParseFailed`, `CertPinErrorPoolCreationFailed` |

Each of these types has the fields `Kind` and `Err`. The type of `Kind` is `ChatConnectErrorKind`, `ChatSendErrorKind`, `CdsiLookupErrorKind`, `SvrErrorKind` or `CertPinErrorKind`. `RetryAfter` is a `time.Duration`, and it is for the rate limit and retry later kinds. `ServerReason` is a string, and it is for `CdsiLookupErrorInvalidArgument`.

```go
var connectErr *net.ChatConnectError
if errors.As(err, &connectErr) && connectErr.Kind == net.ChatConnectErrorRetryLater {
    time.Sleep(connectErr.RetryAfter)
}
```

These types have no kind:

| Type | Fields | Meaning |
|---|---|---|
| `*WebSocketServiceConnectError` | `RejectedByServer bool`, `StatusCode int`, `Response *http.Response`, `Err error` | the WebSocket connection failed |
| `*WebSocketCloseError` | `Code int`, `Reason string` | the remote end closed the connection |
| `*CdsiSerializeError` | `Field string`, `Msg string` | contact discovery data is not valid |
| `*EmbeddedPinnerError` | `Err error` | the embedded certificates did not load |
| `*embeddedcerts.EmbeddedCertError` | `Name string`, `Err error` | an embedded certificate did not parse |
| `*ErrMissingRaftConfig` | none | an SVR handshake has no `RaftConfig` |
| `*ErrRequestConnectionMismatch` | `Requests int`, `Connections int` | the backup client has a different number of requests and connections |
| `*ErrNoServerResponse` | `ServerIndex int` | a server did not answer the backup client |

```go
func IsWebSocketCloseError(err error) (*WebSocketCloseError, bool)
```

The sentinels are for `errors.Is`:

| Sentinel | Type | Meaning |
|---|---|---|
| `ErrChatDisconnected` | `*ErrChatDisconnectedType` | use of a closed chat connection |
| `ErrCdsiNoTokenInResponse` | `*ErrCdsiNoTokenInResponseType` | the first contact discovery answer has no token |

The package defines the chat, contact discovery, WebSocket and `*SvrError` errors for implementations of its interfaces. Its own code does not create them, except `*CdsiSerializeError`. It also does not use the kind `CertPinErrorPoolCreationFailed`.
