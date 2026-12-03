| Status   | Date       | Author(s)                                                |
|:---------|:-----------|:---------------------------------------------------------|
| Proposed | 2026-12-03 | [@2748109647](https://github.com/2748109647)             |

## Context

Alpine fetches OpenID Connect (OIDC) provider metadata, user information, and JSON Web Key Sets
through Nimbus' HTTP transport. That transport accepts a `java.net.Proxy`, which represents an
HTTP proxy but cannot request TLS to the proxy itself. A proxy that expects TLS on its listening
port therefore receives a plaintext `CONNECT` request and rejects the connection.

## Decision

We will add the `dt.http.proxy.scheme` setting. It defaults to `http` so existing deployments keep
their current behavior. When it is set to `https`, OIDC requests that use the configured proxy will
connect to the proxy with TLS through Apache HttpClient 5. Requests without a proxy and requests
using an HTTP proxy will keep using Nimbus' existing transport.

TLS validation will use the JVM's configured trust store. Proxy authentication and non-OIDC HTTP
clients are outside the scope of this change.

## Consequences

Deployments can use TLS-protected proxies for OIDC discovery, user-info, and key retrieval. Existing
HTTP proxy settings remain compatible. The OIDC code now maintains two request transports, and TLS
proxy certificates must be trusted by the JVM.
