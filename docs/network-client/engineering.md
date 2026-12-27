# Network client: engineering

> **Status: NORMATIVE** · Scope: exported surface, configuration values, wire sizes and errors of `pkg/net`, except the backup client · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

Design and boundaries are in [architecture.md](architecture.md). The backup client in `pkg/net/svrb.go` is documented in [secure value recovery](../svr/engineering.md).

## Files

| File | Content |
|---|---|
| `net.go` | `Environment`, `IpType` |
| `env.go` | endpoint configuration for production and staging |
| `connect_state.go` | connection settings, outcome tracking, route interfaces |
| `auth.go` | service credentials |
| `certs.go`, `embeddedcerts/` | certificate pinning |
| `ws.go` | WebSocket interfaces and errors |
| `enclave.go` | enclave endpoints and handshakes |
| `chat.go`, `cdsi.go`, `svr.go` | the interface of each service |
| `svrb.go` | the backup client |
| `errors.go` | shared errors |

## Environments

`EnvForEnvironment` returns `Production()` for `EnvironmentProduction` and for unknown values, and `Staging()` for `EnvironmentStaging`. Each call creates a new `Env`.

| `Env` field | Content |
|---|---|
| `ChatDomainConfig` | the chat service, HTTP/1.1 |
| `ExperimentalChatH2DomainConfig` | the experimental chat service, HTTP/2 |
| `CDSI`, `SVR2` | one `EnclaveEndpoint` each |
| `SVRB` | `Current` and `Previous` endpoints; `CurrentAndPrevious()` returns both, current first |
| `KeyTrans` | signing key, VRF key and auditor keys |

A `DomainConfig` has a `ConnectionConfig` and fallback IPv4 and IPv6 addresses. A `ConnectionConfig` has the host name, port, root certificates, minimum TLS version, HTTP version, confirmation header and proxy settings. The experimental chat service has no fallback addresses, and only the two chat services have a confirmation header. Every endpoint sets TLS 1.3 as the minimum and port 443.

Each endpoint has two domain-fronting proxies:

| Route type | Provider | Root certificates |
|---|---|---|
| `proxy-f` | Fastly | system store |
| `proxy-g` | Google | `RootCertificatesProxyG` |

| Constant | Value |
|---|---|
| `TimestampHeaderName` | `x-signal-timestamp`, present only on responses of the chat server |
| `AlertHeaderName` | `x-signal-alert` |
| `ChatWebSocketPath` | `/v1/websocket/` |
| `ChatProvisioningPath` | `/v1/websocket/provisioning/` |
| `ConnectionInvalidatedCloseCode` | 4401 |
| `ConnectedElsewhereCloseCode` | 4409 |

## Connection settings

| `DefaultConnectConfig()` field | Value |
|---|---|
| `ConnectTimeout` | 10 s |
| `NetworkInterfacePollInterval` | 100 ms |
| `MaxConnectionAttempts` | 5 |
| `CooldownMaxDelay` | 30 s |

| `DefaultWSConfig()` field | Value |
|---|---|
| `LocalIdleTimeout` | 30 s |
| `RemoteIdlePingTimeout` | 3 s |
| `RemoteIdleDisconnectTimeout` | 30 s |

`ConnectState` records outcomes with `RecordSuccess` and `RecordFailure`, and is safe for concurrent use. Call `Reset` when the network changes. The caller implements `Connector`, `RouteSelector`, `NetworkChangeNotifier`, `WebSocketTransport` and `WebSocketConnection`.

## Credentials

`Auth` holds a `Username` and a `Password`. The authentication endpoints of the chat server return such a pair. `AuthFromUIDAndSecret(uid, secret)` computes one from a 16-byte UID and a 32-byte shared secret:

1. The username is the UID in hexadecimal.
2. The MAC is HMAC-SHA256 over `username:unix_timestamp` with the shared secret as key.
3. The password is `timestamp:` followed by the first 20 hexadecimal digits of the MAC.

The function zeroizes its own copy of the secret. The caller zeroizes the original.

`SetAuthHeader(req)` sets HTTP basic authentication on a request, and `BasicAuthHeader()` returns the header value.

## Certificate pinning

| `RootCertificates` value | Roots |
|---|---|
| `RootCertificatesNative` | the system store |
| `RootCertificatesSignal` | `signal.cer` |
| `RootCertificatesProxyG` | `GIAG2.cer`, `GSR2.cer`, `GSR4.cer`, `GTSR1.cer`, `GTSR2.cer`, `GTSR3.cer`, `GTSR4.cer` |

The files are embedded from `pkg/net/embeddedcerts/res/`.

`CertificatePinner.PinCertificates(certs)` returns a `*tls.Config`. It returns nil for `RootCertificatesNative`, which means the system store. For the others it returns a pinned `RootCAs` pool with `MinVersion` TLS 1.2. The caller also applies the higher `MinTLSVersion` of the endpoint.

| Implementation | Use |
|---|---|
| `NewEmbeddedCertificatePinner()` | production; returns a `StaticCertificatePinner` with the embedded roots |
| `StaticCertificatePinner` | roots from the caller, in `SignalCerts` and `ProxyCerts` (DER) |
| `DefaultCertificatePinner` | rejects every connection to a Signal host or to the Google proxy, because its pool is empty |

`StaticCertificatePinner` also returns an empty pool when its certificates do not parse.

`NewCertPoolFromDER(certs...)` builds a pool. It returns a `*CertPinError` of kind `CertPinErrorNoCertificates` without input, or `CertPinErrorParseFailed` for a certificate that does not parse. `NewEmbeddedCertificatePinner` returns an `*EmbeddedPinnerError`.

## Enclave endpoints

An `EnclaveEndpoint` joins a `DomainConfig`, a `WSConfig` and `EndpointParams`, which hold the expected `MrEnclave` and, for SVR, a `*attest.RaftConfig`.

| Kind | `URLPath` | Handshaker | Attestation call |
|---|---|---|---|
| `EnclaveKindCDSI` | `/v1/<mrenclave hex>/discovery` | `CDSIHandshaker` | `attest.CDS2NewHandshake` |
| `EnclaveKindSvrSgx` | `/v1/<mrenclave hex>` | `SvrSgxHandshaker` | `attest.SVR2NewHandshake` |

Both handshakers implement `NewHandshaker` and use the current time for validity checks. `SvrSgxHandshaker` returns `*ErrMissingRaftConfig` when `RaftConfig` is nil.

## Contact discovery

All integers are big-endian.

| Item | Size | Layout |
|---|---|---|
| `E164` | 8 bytes | the phone number as an integer |
| `AciAndAccessKey` | 32 bytes | ACI, then access key |
| `CdsiLookupResponseEntry` | 40 bytes | E.164, PNI, ACI; an all-zero UUID means not found |

`SerializeE164s` and `SerializeAciAndAccessKeys` pack request lists. `DeserializeLookupResponseEntries` returns a `*CdsiSerializeError` when the length is not a multiple of 40, and skips entries whose phone number is zero. `LookupResponseEntryFromBytes` returns an error for such an entry.

A `CdsiToken` lets the next request refer to numbers that were already looked up. `CdsiLookupError` has a `Kind`, and sets `RetryAfter` for a rate limit and `ServerReason` for an invalid argument.

| Close code | Value |
|---|---|
| `CdsiCloseCodeInvalidArgument` | 4003 |
| `CdsiCloseCodeRateLimitExceeded` | 4008 |
| `CdsiCloseCodeServerInternalError` | 4013 |
| `CdsiCloseCodeServerUnavailable` | 4014 |
| `CdsiCloseCodeInvalidToken` | 4101 |

## Chat

`ChatService` opens an authenticated or an unauthenticated `ChatConnection`. The connection sends a `ChatRequest` with a timeout and returns a `ChatResponse`. A `ChatEventListener` receives server requests and the disconnect event.

## Errors

| Error | Condition |
|---|---|
| `*ChatConnectError` | all attempts failed, the device is deregistered, the app is expired, or retry later (`RetryAfter`) |
| `*ChatSendError` | disconnected, timed out, or invalid incoming data |
| `ErrChatDisconnected` | use of a closed chat connection |
| `ErrCdsiNoTokenInResponse` | the first CDSI response has no token |
| `*SvrError` | connection, rate limit (`RetryAfter`), protocol or attestation failure |
| `*WebSocketServiceConnectError` | the WebSocket connection failed; `RejectedByServer` is true only when the service itself refused it |
| `*WebSocketCloseError` | the remote end closed the connection; `IsWebSocketCloseError` finds it in an error chain |

The package does not create `*ChatConnectError`, `*ChatSendError`, `*SvrError`, `*WebSocketServiceConnectError` or `*WebSocketCloseError`, and does not return `ErrChatDisconnected` or `ErrCdsiNoTokenInResponse`. They are for your implementation of the service interfaces.
