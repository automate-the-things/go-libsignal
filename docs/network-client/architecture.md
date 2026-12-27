# Network client

> **Status: NORMATIVE** · Scope: the interfaces and the configuration for connections to the Signal services · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

`pkg/net` describes how a client reaches the Signal services: endpoints, certificates, credentials, message formats and errors. It is mostly a layer of interfaces. The caller supplies the code that opens connections. The full surface is in [engineering.md](engineering.md).

## Services

| Service | Interface | Protection above TLS |
|---|---|---|
| Chat | `ChatService`, `ChatConnection` | none |
| Contact discovery (CDSI) | `CdsiService` | attested enclave session |
| Secure value recovery | `SvrService`, `SvrBClient` | attested enclave session |

The backup client is the one service with an implementation in the package, `SvrBNetClient`. It is described in [secure value recovery](../svr/architecture.md). The enclave sessions are described in [enclave attestation](../attestation/architecture.md).

## Configuration

`Production()` and `Staging()` return the full configuration of an environment: host names, fallback IP addresses, TLS and HTTP versions, domain-fronting proxies, enclave measurements and the public keys for [key transparency](../key-transparency/architecture.md). The values match the Rust reference implementation. The backup service can have a current and a previous enclave, so a client can restore from the previous one after an enclave change.

## Certificate pinning

With `NewEmbeddedCertificatePinner`, direct connections to Signal hosts do not trust the certificate store of the system. They trust only the root certificates that the package embeds. The proxy that Google hosts has its own set of embedded roots.

The Fastly proxy (`proxy-f`) is the exception. Its configuration selects `RootCertificatesNative` in production and in staging, so a connection to it trusts the system store.

A pinned certificate set fails closed. When the set is missing or does not parse, the TLS configuration has an empty root pool, and every handshake fails. The code does not fall back from a pinned set to the system store.

## Trust boundaries

- TLS protects the path to the host, with pinned roots for Signal hosts and the Google proxy, and with the system roots for the Fastly proxy.
- An enclave service also needs a verified attestation. A valid certificate alone does not prove which code runs on the server.
- For the chat services, a confirmation header shows whether a response came from the service and not from a proxy. The other services have no confirmation header.

## What it does not do

- It contains no WebSocket client, no DNS resolver and no TLS dialer.
- It does not choose routes. `ConnectState` records successes and failures; a `RouteSelector` from the caller makes the choice.
- It does not enforce the timeouts and limits in its configuration types. The caller applies them.
