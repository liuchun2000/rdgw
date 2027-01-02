# rdgw side-agent

[中文](./README.zh.md) | English

A sidecar proxy for existing Kubernetes applications: it intercepts (or takes over) HTTP / HTTPS / SSE / WS / WSS requests issued by application containers inside a Pod, converts them into header-routed requests understood by the rdgw server, and lets the rdgw tunnel forward them to the target service in the region of a chosen client. Application containers need no code or header changes.

This directory is a standalone Go module (standard library only); it does not modify the dependencies of the root rdgw module, and the root `README.md` only links to the documentation here.

## How it works

- **Plaintext requests (http / ws / SSE)**: the agent keeps the original protocol in `Rdgw-Scheme`, the target authority in `Rdgw-Host`, the regional client ID in `Rdgw-Client-Id`, and the caller token in `X-Proxy-Token`. The URL sent to the rdgw server carries only the original path and query string, with `http` as its scheme. All four routing headers are forcibly overwritten with single values by the agent, preventing spoofing by the application or repeated values that would make the server return 400.
- **TLS requests (https / wss)**: by default the agent terminates the first TLS hop using a self-signed CA that **dynamically issues** leaf certificates for the SNI hostname (leaf certificates are cached by hostname, so target domains do not need to be enumerated in advance), then forwards the decrypted request using the same header-based routing. The rdgw server opens the second TLS hop to the real target on the client side according to `Rdgw-Scheme`; certificate verification is enabled by default (use the server's `-upstream-ca-file` to trust an internal CA).
- **Non-decryptable traffic (certificate pinning, mTLS, generic TCP, HTTP/3)**: when a target matches `bypass_hosts`, the agent skips MITM and encapsulates the raw byte stream in SOCKS5 to the rdgw server's `-socks5-listen` (username = client ID, password = caller token). Bytes are relayed unchanged and end-to-end TLS stays intact.

The server's `applyRewrite` strips the four routing headers and rewrites `X-Forwarded-Proto` / `X-Forwarded-Host` according to the target scheme; application headers such as `Authorization`, `Cookie`, `Origin`, `Upgrade`, and `Sec-WebSocket-*` are passed through unchanged.

## rdgw server configuration

Split mode is recommended to keep the public `/connect` endpoint separate from the proxy entry points reachable only by Pods:

```bash
./server/server \
  -listener-mode split \
  -id edge-server -token peer-token \
  -client-auth-file ./conf/client-auth.json \
  -proxy-auth-file ./conf/proxy-auth.json \
  -connect-listen 0.0.0.0:8123 \
  -proxy-listen 10.0.0.10:8124 \
  -socks5-listen 10.0.0.10:2222 \
  -http-proxy-limit 1024 \
  -socks5-limit 512
```

The token in `proxy-auth-file` is the agent's `proxy_token` / `RDGW_PROXY_TOKEN` and also serves as the SOCKS5 password. Run `./client/client` in each remote region to connect to `/connect`.

## Build and configuration

```bash
cd agent
go test -race ./...
go build -o rdgw-agent .
```

### Docker image

```bash
cd agent
docker build -t your-registry/rdgw-agent:latest .
```

The `Dockerfile` uses a multi-stage static build with `golang:1.27.5-alpine3.25` as both builder and runtime base image by default (allowing offline builds when that image is present locally). For a smaller runtime image, pass `--build-arg RUNTIME_IMAGE=gcr.io/distroless/static-debian12:nonroot`. The container runs as UID 10001 (matching the InitContainer's `--uid-owner 10001` exclusion rule). iptables redirection is still performed by the InitContainer (`alpine:3.20`) at Pod startup, so the agent container needs no `NET_ADMIN`:

```bash
docker run --rm -p 18080:18080 \
  -v "$PWD/agent.json:/etc/rdgw-agent/agent.json:ro" \
  -e RDGW_PROXY_TOKEN \
  your-registry/rdgw-agent:latest \
  -config /etc/rdgw-agent/agent.json
```

Example configuration file (kebab-case command-line flags such as `-server-addr` override the corresponding snake_case JSON fields such as `server_addr`):

```json
{
  "listen": "127.0.0.1:18080",
  "mode": "transparent",
  "server_addr": "http://10.0.0.10:8124",
  "socks5_addr": "10.0.0.10:2222",
  "trust_client_id_header": true,
  "direct_without_client_id": true,
  "mitm": true,
  "ca_file": "/etc/rdgw-agent/ca.crt",
  "ca_key_file": "/etc/rdgw-agent/ca.key",
  "max_concurrent": 1024,
  "response_header_timeout": "120s",
  "dial_timeout": "10s"
}
```

| Field | Description |
|---|---|
| `listen` | Agent listen address: HTTP proxy port in `proxy` mode, iptables REDIRECT target port in `transparent` mode |
| `mode` | `proxy` (explicit proxy via `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY`) or `transparent` (transparent interception) |
| `server_addr` | rdgw server plaintext HTTP proxy entry point (`-proxy-listen`) |
| `socks5_addr` | rdgw server SOCKS5 address (`-socks5-listen`), used for bypass and plaintext CONNECT tunnels |
| `proxy_token` | Caller token (1–128 bytes, matching the SOCKS5 password limit); in Kubernetes prefer injecting via `RDGW_PROXY_TOKEN` or `-proxy-token` |
| `default_client_id` / `client_id_rules` | Optional static fallback client ID (ordered host/path mapping) used before decryption (TLS/CONNECT), for `bypass_hosts`/SOCKS5, and when an application omits the header; omit entirely in the recommended header-driven setup |
| `trust_client_id_header` | When `true`, a single valid `Rdgw-Client-Id` header from the application request takes precedence over static rules; duplicate or invalid values are rejected, not silently replaced |
| `direct_without_client_id` | Transparent mode only: connect directly to the original destination (`SO_ORIG_DST`) when no valid client ID is present or the stream is non-HTTP, instead of returning 502/closing |
| `bypass_hosts` | Host patterns that skip MITM; with a static client ID they use SOCKS5 passthrough, otherwise they connect directly to the original destination |
| `mitm` | When `false`, all TLS traffic uses SOCKS5 and no CA is needed |
| `ca_file` / `ca_key_file` | PEM certificate and private key of the self-signed MITM CA; `IsCA` must be true |
| `auto_ca` / `ca_mirror_file` | When no CA is supplied, auto-generate an ECDSA P-256 self-signed CA and write its public certificate to `ca_mirror_file` for trust injection (development/testing only) |
| `max_concurrent` | Upper bound on concurrent agent connections; `0` means unlimited; default 1024 |
| `response_header_timeout` / `dial_timeout` | Response header timeout and dial timeout to the server; default `120s` / `10s`; no overall request timeout is set so SSE/WS long connections keep working |

`Rdgw-Client-Id` must be 1–128 bytes with no whitespace, control characters, or `/ \ ? #`, matching the server validation and the SOCKS5 username limit.

### Routing semantics (transparent mode)

With the configuration above, applications choose the target region per request via `Rdgw-Client-Id`, and both `default_client_id` and `client_id_rules` can be omitted:

- Requests carrying a valid `Rdgw-Client-Id` are routed through rdgw. For HTTPS/WSS/SSE, the agent first terminates TLS with the injected CA, reads the decrypted header, then forwards with `Rdgw-Scheme: https|wss`.
- Requests without a valid client ID (and non-HTTP byte streams such as databases or MQ) connect directly to the original destination obtained via `SO_ORIG_DST`, so no rdgw tunnel is used. For decrypted HTTPS the agent re-originates TLS to the real target, so the agent must trust the target's certificate and SNI must be present.
- CONNECT, `bypass_hosts`, and `mitm: false` have no access to application headers; without static `default_client_id`/`client_id_rules` they also fall back to a direct TCP connection (bypassing SOCKS5). Explicit `proxy` mode still requires static client ID rules.
- If `default_client_id` / `client_id_rules` are kept alongside `trust_client_id_header`, they only act as a fallback when the application omits the header and as the static client ID for pre-decryption, CONNECT, and SOCKS5 paths.
- This fallback requires Linux iptables `REDIRECT` (`SO_ORIG_DST`), and agent traffic must remain excluded by UID to avoid loops.

## Explicit proxy mode (quick validation)

```bash
./rdgw-agent -config agent.json -mode proxy -listen 127.0.0.1:18080
export HTTP_PROXY=http://127.0.0.1:18080 HTTPS_PROXY=http://127.0.0.1:18080
curl https://internal.example.com/api/status
```

In explicit proxy mode, HTTPS/WSS target hostnames are obtained from `CONNECT`, and plaintext HTTP/WS/SSE requests are rewritten directly into header-routed requests. Applications must honor the standard proxy environment variables; clients that ignore them are not covered.

## Kubernetes transparent interception deployment

### 1. Inject trust for the MITM CA

Generate a self-signed CA with cert-manager (private key in an agent Secret, public certificate in a trust-source Secret), then distribute it to the namespaces that need proxying with trust-manager:

```yaml
apiVersion: trust.cert-manager.io/v1alpha1
kind: Bundle
metadata:
  name: rdgw-agent-ca
spec:
  sources:
    - useDefaultCAs: true
    - secret:
        name: rdgw-agent-ca-public
        key: ca.crt
  target:
    configMap:
      key: ca-certificates.crt
    namespaceSelector:
      matchLabels:
        rdgw-agent-inject: "true"
```

Mount the generated `rdgw-agent-ca` ConfigMap into application containers. Trust-store locations vary by runtime, so add the corresponding environment variables as needed:

- System / Go: `/etc/ssl/certs/ca-certificates.crt`; Go also honors `SSL_CERT_FILE`
- Java: generate a trustStore with trust-manager's `additionalFormats.jks` and set `JAVA_TOOL_OPTIONS=-Djavax.net.ssl.trustStore=...`
- Node.js: `NODE_EXTRA_CA_CERTS`
- Python certifi: `REQUESTS_CA_BUNDLE` / `SSL_CERT_FILE`

If cert-manager / trust-manager is not available, the InitContainer merges the CA into a bundle and bind-mounts it over the application's default trust store; see section 2 and the notes in section 3.

### 2. Set up iptables redirection and CA bundle in a Pod InitContainer

Give the agent container a fixed `runAsUser: 10001` so the InitContainer can exclude the agent's own outbound traffic by UID and avoid loops. Also exclude local cluster CIDRs (Pod CIDR and Service CIDR), the rdgw server address, loopback, and cloud metadata addresses. In-cluster dependencies such as databases, Kafka, and MQ then stay direct, and only traffic to non-local networks (other rdgw clients' internal networks) enters the agent.

`/etc/rdgw-agent/agent.json` is not a file shipped in this repository. Save the JSON example from "Build and configuration" above as `agent.json` after adapting it to your environment (server address, CA paths, and any optional static/bypass rules), and mount it via a ConfigMap. Do not put `proxy_token` in the ConfigMap; inject it as an environment variable from a Secret as shown below. The InitContainer also merges the agent MITM CA into a bundle and writes it to a shared `emptyDir` for application containers. This requires a fixed `ca_file` / `ca_key_file` (not `auto_ca`): mount the CA Secret into the agent container and the matching public certificate into the InitContainer:

```bash
kubectl -n <namespace> create configmap rdgw-agent-config --from-file=agent.json=./agent.json
```

```yaml
initContainers:
  - name: rdgw-agent-iptables
    image: alpine:3.20
    securityContext:
      capabilities:
        add: ["NET_ADMIN", "NET_RAW"]
    command: ["sh", "-c"]
    args:
      - |
        iptables -t nat -N RDGW_AGENT || true
        iptables -t nat -F RDGW_AGENT
        iptables -t nat -C OUTPUT -p tcp -j RDGW_AGENT 2>/dev/null || \
          iptables -t nat -I OUTPUT 1 -p tcp -j RDGW_AGENT
        iptables -t nat -A RDGW_AGENT -m owner --uid-owner 10001 -j RETURN
        iptables -t nat -A RDGW_AGENT -d 127.0.0.0/8 -j RETURN
        iptables -t nat -A RDGW_AGENT -d 169.254.169.254/32 -j RETURN
        iptables -t nat -A RDGW_AGENT -d 10.233.0.0/16 -j RETURN
        iptables -t nat -A RDGW_AGENT -d 10.96.0.0/12 -j RETURN
        iptables -t nat -A RDGW_AGENT -d 10.0.0.10/32 -j RETURN
        # Linux <4.18 with iptables-nft requires PREROUTING/POSTROUTING NAT hooks
        # for reply-side NAT binding of OUTPUT REDIRECT; RETURN does not alter traffic.
        iptables -t nat -C PREROUTING -j RETURN 2>/dev/null || \
          iptables -t nat -A PREROUTING -j RETURN
        iptables -t nat -C POSTROUTING -j RETURN 2>/dev/null || \
          iptables -t nat -A POSTROUTING -j RETURN
        iptables -t nat -A RDGW_AGENT -p tcp -j REDIRECT --to-ports 18080
        cat /etc/ssl/certs/ca-certificates.crt /rdgw-ca/ca.crt > /ca-bundle/ca-certificates.crt
    volumeMounts:
      - name: agent-ca-public
        mountPath: /rdgw-ca
        readOnly: true
      - name: ca-bundle
        mountPath: /ca-bundle
containers:
  - name: rdgw-agent
    image: your-registry/rdgw-agent:latest
    securityContext:
      runAsUser: 10001
    args: ["-config", "/etc/rdgw-agent/agent.json"]
    env:
      - name: RDGW_PROXY_TOKEN
        valueFrom:
          secretKeyRef:
            name: rdgw-agent-token
            key: token
      - name: SSL_CERT_FILE
        value: /ca-bundle/ca-certificates.crt
    volumeMounts:
      - name: agent-config
        mountPath: /etc/rdgw-agent/agent.json
        subPath: agent.json
        readOnly: true
      - name: agent-ca
        mountPath: /etc/rdgw-agent
        readOnly: true
      - name: ca-bundle
        mountPath: /ca-bundle
        readOnly: true
  - name: app
    image: your-registry/your-app:latest
    volumeMounts:
      - name: ca-bundle
        mountPath: /etc/ssl/certs/ca-certificates.crt
        subPath: ca-certificates.crt
        readOnly: true
    # Runtimes that read their own trust store can point to the same bundle:
    # env:
    #   - name: NODE_EXTRA_CA_CERTS       # Node.js
    #     value: /etc/ssl/certs/ca-certificates.crt
    #   - name: REQUESTS_CA_BUNDLE        # Python requests / certifi
    #     value: /etc/ssl/certs/ca-certificates.crt
    #   - name: SSL_CERT_FILE             # Go / OpenSSL-based clients
    #     value: /etc/ssl/certs/ca-certificates.crt
volumes:
  - name: agent-config
    configMap:
      name: rdgw-agent-config
  - name: agent-ca
    secret:
      secretName: rdgw-agent-ca   # contains ca.crt and ca.key, matching ca_file / ca_key_file in agent.json
  - name: agent-ca-public
    secret:
      secretName: rdgw-agent-ca-public   # contains ca.crt, matching the CA in rdgw-agent-ca
  - name: ca-bundle
    emptyDir: {}
```

Notes:

- Containers in a Pod share a network namespace, so one `OUTPUT` rule covers outbound TCP from all application containers in that Pod.
- `10.233.0.0/16` and `10.96.0.0/12` are example Pod CIDR and Service ClusterIP CIDR; replace them with your actual cluster CIDRs (Headless Services resolve to Pod IPs, covered by Pod CIDR; ClusterIPs are covered by Service CIDR). Excluding both avoids the ordering pitfall where kube-proxy DNATs a ClusterIP to a Pod IP in `nat/OUTPUT` before the Service CIDR match. Add a `RETURN` for the node IP range as well if direct access to nodes is needed.
- **Non-overlapping CIDRs are a prerequisite**: the server-side agent cluster's Pod CIDR, Service CIDR, node range (and `RETURN` exclusions such as metadata) must not overlap any client internal target network that needs to be reached through the tunnel. iptables matches on destination IP in the `OUTPUT` chain before any domain, SNI, or `Rdgw-Client-Id` decision; traffic hitting a `RETURN` rule never reaches the agent, so these requests are treated as local traffic (delivered inside the local cluster or unreachable) instead of going through the tunnel. This holds regardless of whether the client side is Kubernetes (clients on default K8s CIDRs are in fact the most common collision); allocate a dedicated range for the server side during address planning. If ranges do overlap, renumber the server side or use explicit proxy / SOCKS5 for those targets to bypass the iptables IP match.
- With `REDIRECT`, the agent reads the original destination `IP:Port` via `SO_ORIG_DST` on Linux, avoiding misclassification of non-443 ports; non-Linux platforms fall back to `SNI:443`.
- On Linux kernels older than 4.18 with `iptables-nft`, empty `PREROUTING`/`POSTROUTING` NAT hooks must be registered; otherwise an `OUTPUT` `REDIRECT` matches the rule but the TCP handshake times out. These `RETURN` rules do not alter traffic, and no changes to `ip_forward`, `route_localnet`, `rp_filter`, or a privileged InitContainer are needed. Do not mix `iptables-legacy` and `iptables-nft` NAT rules in the same netns: kernels before 4.18 cannot register both sets of NAT hooks.
- UDP (DNS), ICMP, Unix domain sockets, and HTTP/3 (QUIC/UDP 443) are unaffected by TCP redirection.
- `PodSecurity restricted` forbids `NET_ADMIN`; in that case perform redirection at the node level with Istio CNI / Cilium, or use explicit proxy mode only.
- Any container in the same netns with `CAP_NET_ADMIN` can delete these rules, so do not treat sidecar interception as a strong security boundary; combine it with `NetworkPolicy` to restrict egress.
- The InitContainer also appends the CA merge command after the iptables rules and writes the bundle to the shared `ca-bundle` volume; section 3 explains the trust-store details and caveats.

### 3. Notes on InitContainer CA injection (without trust-manager)

In the section 2 manifest, the InitContainer uses `alpine:3.20` system CAs plus `/rdgw-ca/ca.crt` to produce `/ca-bundle/ca-certificates.crt`, which application containers bind-mount over `/etc/ssl/certs/ca-certificates.crt` with `subPath`. curl/OpenSSL load trust anchors from that file by default, so `https://...` works without `--cacert` or environment variables such as `CURL_CA_BUNDLE` / `SSL_CERT_FILE`. Overriding only this file leaves hashed symlinks under `/etc/ssl/certs` intact.

- InitContainers and application containers do not share a rootfs. The InitContainer must write the merged bundle to a shared `emptyDir` for the application container to mount; editing `/etc/ssl/certs/ca-certificates.crt` inside the InitContainer has no effect on other containers.
- The InitContainer runs before the agent starts, so `auto_ca`'s `ca_mirror_file` does not exist yet. Use a fixed `ca_file` / `ca_key_file` and mount the matching public certificate into the InitContainer; `auto_ca` regenerates the CA on every agent start, invalidating already-injected trust.
- System CAs in the bundle come from the InitContainer image (`alpine:3.20`); merge any extra corporate root CAs from the application image into the `cat` command if needed. Java/Node.js/Python runtimes use their own trust stores and may still need `JAVA_TOOL_OPTIONS` / `NODE_EXTRA_CA_CERTS` / `REQUESTS_CA_BUNDLE`.
- The agent container mounts the same `ca-bundle` volume and points `SSL_CERT_FILE` at `/ca-bundle/ca-certificates.crt`, so Go's TLS verification uses this trust store when the agent re-originates TLS directly to the real target (`direct_without_client_id` or decrypted HTTPS fallback). Add any internal CA required by those direct targets to the `cat` command; for traffic routed through rdgw, configure the server's `-upstream-ca-file` instead.
- The mount applies to every application container in the Pod that uses it. For large multi-namespace deployments, prefer the trust-manager Bundle in section 1, which distributes and updates the CA automatically.

## Pinning, mTLS, and failure handling

- **SSL Pinning**: dynamically issued leaf certificates cannot satisfy an application's public-key fingerprint check. Add the corresponding domains to `bypass_hosts` (supports `*.suffix` and CIDR) so the agent skips MITM and the real certificate reaches the application unchanged. With a static `default_client_id`/`client_id_rules`, those targets go through SOCKS5 passthrough; without one, they connect directly to the original destination. For applications you control, you can instead pin the agent CA's SPKI SHA-256 hash (in Android `network_security_config.xml`, `<certificates src="@raw/agent_ca" overridePins="true"/>` bypasses pinning only for that CA).
- **mTLS / generic TCP / SSH**: add the targets to `bypass_hosts`; they use SOCKS5 passthrough when a static client ID is configured, otherwise a direct TCP connection.
- **Rollout advice**: start with full bypass, then move domains with no TLS failure logs to MITM + header-based routing one by one to benefit from `http.Transport` connection pooling.

## MITM leaf certificate cache and eviction

During the TLS handshake the agent dynamically issues a leaf certificate for the SNI (or the original destination host in transparent mode when SNI is absent), valid for 365 days. Certificates are cached only in the agent process memory using a bounded LRU + idle TTL policy:

| Parameter | Default | Effect |
| --- | --- | --- |
| Capacity | 4096 entries | Evicts the least recently used entry when full, keeping memory bounded |
| Idle TTL | 24 hours | Removes cold entries unused for over 24 hours lazily when a new certificate is issued; no background cleanup task, and actively used hosts are not reissued due to TTL |
| Absolute age | 300 days | Forces reissue before the 365-day leaf validity expires, even for continuously active hosts |

Implications for users:

- Stable hosts keep the same cached certificate. A new certificate (and therefore a new leaf fingerprint) is issued on a cache miss, when a cold entry is revisited after eviction, or when the 300-day absolute age is reached.
- Do not pin the leaf certificate fingerprint long term; pin the agent CA's SPKI hash instead, or add the domain to `bypass_hosts` to preserve the end-to-end certificate.
- Random or forged SNIs cannot grow memory without bound, but the first handshake still costs one ECDSA key generation and signature. Cold entries unused for over 24 hours are removed lazily on new certificate issuance, and LRU eviction caps the cache at 4096 entries.
- The cache is not shared across Pods or agent restarts: a restart clears it and reissues certificates on demand (the CA chain stays the same), and replicas maintain independent caches.

These thresholds are built-in defaults in this version and are not exposed as configuration flags.

## Concurrency and performance

- See the previous section for the MITM leaf certificate cache and eviction policy; under high concurrency, raise the server's `-http-proxy-limit` (default 256) and `-socks5-limit` (default 32, `0` for unlimited).
- SOCKS5 does not reuse connections: each connection keeps two relay goroutines and long-lived connections continuously occupy a `-socks5-limit` slot. Size this limit by concurrent online connections rather than QPS.
- A single rdgw client reuses one WS tunnel to a given server instance, and all virtual connections share that TCP connection. For high concurrency, deploy multiple server instances per region with their respective clients, and distribute traffic across `server_addr` values on the agent side (the current config file holds a single server address, so multi-instance distribution must be done at the deployment layer with separate Pods/config shards).
- SSE relies on chunked response flushing; if SSE heartbeats are infrequent, raise the server's `-http-idle-timeout` (default 60s) or set it to `0`. WS `101 Switching Protocols` is exempt from the response body idle timeout.
- Connections that stay idle between HTTP requests (transparent/MITM keep-alive) are closed after 60s, and MITM TLS handshakes time out after 15s; these defaults prevent stalled connections from occupying `max_concurrent` slots indefinitely and are built-in (not configurable flags in this version).

## Observability

The agent writes structured JSON logs to stderr: every proxied HTTP request emits `http_proxy` / `http_proxy_failed` (with `mode`, `method`, `host`, `scheme`, `status`, `duration_ms`), and tunnel/direct paths emit `connect_socks5`, `connect_mitm`, `transparent_socks5`, `transparent_mitm`, `transparent_direct`, and related events. Every 60 seconds it emits an `agent stats` snapshot (`http_requests`, `http_failures`, `connect_tunnels`, `socks5_dials`, `mitm_sessions`, `direct_fallback`). Logs never include `X-Proxy-Token`, `Authorization`, `Cookie`, or request paths/query strings.

## Security considerations

- `X-Proxy-Token` and the MITM CA private key are highly sensitive credentials and should live only in Kubernetes Secrets; anyone holding the CA private key can decrypt all traffic from Pods that trust it.
- Restrict CA trust injection with `namespaceSelector` to only the namespaces that need proxying.
- Expose the rdgw server's `-proxy-listen` and `-socks5-listen` only to the Pod-side internal network; expose `/connect` to the public internet with `-client-auth-file` and `-proxy-auth-file` enabled.
- The agent does not log sensitive headers such as `X-Proxy-Token`, `Authorization`, or `Cookie`.

## Tests

```bash
cd agent
go vet ./...
go test -race -count=1 ./...
```

The tests embed a fake server emulating rdgw's header-based routing and SOCKS5 entry point, covering header injection and anti-spoofing, HTTPS dynamic certificate MITM, pinning bypass via SOCKS5, WS/WSS upgrades, SSE streaming, and plaintext/TLS detection in transparent mode.
