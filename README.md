Reverse Tunneling Dialer
========================

rdgw is a maintained fork of Rancher's
[remotedialer](https://github.com/rancher/remotedialer). The Go module path is:

```go
import "github.com/liuchun2000/rdgw"
```

rdgw creates a two-way connection between a server and a client, so that a
`net.Dial` or `Session.Dial` can be performed on the server and actually connects
to the client running services accessible on localhost or behind a NAT or
firewall.

Architecture
------------

### Abstractions

rdgw consists of structs that organize and abstract a TCP connection between a
server and a client. Both client and server use `Session`s, which provides a
means to make a network connection to a remote endpoint and keep track of
incoming connections. A server uses the `Server` object which contains a
`sessionManager` that tracks local client sessions (`clients`), peer sessions
(`peers`), and session listeners (`listeners`). A client creates a `Session`
directly.

A `Session` wraps its WebSocket connection as a `wsConn` (implemented by
`wsWrapper`) and keeps a `conns` map of `connID` to `connection`. Server
sessions also track `remoteClientKeys` learned from peers and the
`ConnectAuthorizer` used to authorize client-initiated dials. Each `connection`
is a virtual `net.Conn` multiplexed over the session WebSocket and identified by
its `connID`. It carries a `readBuffer` and a `backPressure` controller. The
`readBuffer` buffers
inbound bytes and uses `backPressure` to send `Pause` and `Resume` control
frames when the buffer crosses its high and low watermarks; backpressure can be
applied in both directions. `connection` also supports TCP half-close through
`CloseWrite`.

```mermaid
flowchart TB
    subgraph ServerProcess["Server process"]
        direction LR
        Server["Server<br/>PeerID / PeerToken<br/>authorizer / ClientConnectAuthorizer<br/>errorWriter / peers map[peerID]peer"]
        SM["sessionManager<br/>clients: map[clientKey][]*Session<br/>peers: map[peerKey][]*Session<br/>listeners: map[sessionListener]*notificationQueue<br/>getDialer / add / remove<br/>listClients / disconnect"]
        PeerCfg["peer<br/>url / id / token / cancel<br/>outbound WebSocket"]
        PeerHandshake["peer /connect handshake<br/>X-API-Tunnel-ID<br/>X-API-Tunnel-Token"]
        Server --> SM
        Server --> PeerCfg
        PeerCfg -->|"AddPeer / RemovePeer"| PeerHandshake
    end

    subgraph SessionModule["Session and transport"]
        direction LR
        Session["Session (client flag selects behavior)<br/>clientKey / sessionKey / client<br/>conn: wsConn<br/>conns: map[connID]*connection<br/>remoteClientKeys<br/>auth: ConnectAuthorizer / dialer: Dialer<br/>protocolVersion / nextConnID / maxSeenConnID<br/>connectLock / syncLock / pingCancel / pingWait"]
        WS["wsConn interface<br/>Close / NextReader<br/>WriteControl / WriteMessage"]
        WSW["wsWrapper<br/>conn: *websocket.Conn<br/>writeMu / connectedAt / lastHeartbeat<br/>read deadline + Ping/Pong handlers"]
        Session --> WS --> WSW
    end

    subgraph ConnModule["Per-connection buffering and backpressure"]
        direction LR
        Conn["connection<br/>virtual net.Conn + CloseWrite<br/>connID / addr{proto, address}<br/>session / err / writeDeadline<br/>buffer: *readBuffer<br/>backPressure: *backPressure"]
        RB["readBuffer<br/>id / buf: bytes.Buffer<br/>cond / deadline / err / backPressure<br/>readCount / offerCount<br/>pauseThreshold = MaxBuffer / 8<br/>resumeThreshold = MaxBuffer / 32<br/>hard limit = 2 * MaxBuffer (4 MiB)"]
        BP["backPressure<br/>cond / c: *connection<br/>paused / closed<br/>ctrlMu / sentPause<br/>Wait / Pause / Resume<br/>OnPause / OnResume"]
        Conn --> RB --> BP
    end

    subgraph ClientProcess["Client process"]
        direction LR
        Connect["ConnectToProxy / ClientConnectWithOpts<br/>backoff / URL resolution / LocalDialer"]
        CSession["Client Session<br/>client = true / conn: wsConn<br/>auth: ConnectAuthorizer / dialer: Dialer"]
        ClientDial["clientDial + pipe<br/>resolve and dial target once<br/>TCP half-close"]
        TargetConn["Target connection"]
        Connect --> CSession --> ClientDial --> TargetConn
    end

    ServerProcess -->|"sessionManager tracks sessions<br/>clients / peers / listeners"| SessionModule
    SessionModule -->|"Session creates one connection per connID<br/>Pause / Resume control frames"| ConnModule
    SessionModule <-->|"single WebSocket per client or peer session<br/>binary messages, 4 MiB frame limit"| ClientProcess
    ConnModule ~~~ ClientProcess
```

#### Wire protocol messages

All messages travel as binary WebSocket messages carrying a type, connection ID
where applicable, and payload. Protocol version negotiation uses the
`X-Remotedialer-Protocol-Version` handshake header; peers that do not send it
use the legacy format.

| Message | Sent by | Purpose |
|---|---|---|
| `Data` | both ends | Application bytes for one `connID`. |
| `Connect` | the session that dials | Ask the peer to open `proto`/`address` for one `connID`. Payload is limited to 266 bytes. |
| `Error` | both ends | Close one virtual connection with an error; the reserved `REMOTEDIALER_CLOSE_WRITE` marker represents a TCP half-close and older peers close only that connection instead of the session. |
| `Pause` / `Resume` | both ends | Backpressure control for one `connID`. |
| `AddClient` / `RemoveClient` | peer session listener | Advertise or withdraw a remote `clientKey/sessionKey` learned through peering. |
| `SyncConnections` / `SyncConnectionsTop` | client or peer session | Reconcile active connection IDs and close stale connections; the Top variant also carries the highest received connection ID so in-flight connections are not closed. |

### Entry points and trust boundaries

The server exposes separate entry points for tunnel establishment and caller
traffic. Split mode keeps `/connect` separate from the proxy listener; single
mode registers `/connect`, `/client/...`, `/metrics`, and the header-routing
fallback on one listener for compatibility. SOCKS5 is always a separate
listener when `-socks5-listen` is set.

```mermaid
flowchart TB
    subgraph Callers["Callers / workloads"]
        direction LR
        Direct["Direct caller<br/>curl / SDK / SSH / Prometheus"]
        App["Application container"] --> Agent["rdgw side-agent<br/>proxy or transparent mode<br/>MITM CA / bypass_hosts<br/>direct fallback"]
    end

    subgraph ConnectEntryModule["Tunnel entry: /connect"]
        direction LR
        ConnectEntry["/connect listener<br/>GET + WebSocket only<br/>client auth: X-Tunnel-ID + X-Tunnel-Token<br/>optional Origin allowlist"]
        ClientAuth{"client auth store<br/>+ optional Origin allowlist"}
        AddSession["sessionManager.add<br/>append Session to clients[clientKey]"]
        NotifyPeers["notify session listeners<br/>AddClient / RemoveClient to peers"]
        Reject["400 / 401 / 403"]
        ConnectEntry --> ClientAuth
        ClientAuth -->|accepted| AddSession --> NotifyPeers
        ClientAuth -->|rejected| Reject
    end

    subgraph ProxyModule["HTTP / WebSocket proxy entry"]
        direction LR
        ProxyEntry["proxy listener<br/>/client/{id}/{scheme}/{host}/...<br/>or on any path:<br/>Rdgw-Client-Id / Rdgw-Scheme / Rdgw-Host<br/>/metrics"]
        ProxyAuth{"-proxy-auth-file set?"}
        Resolve["resolveProxyTarget<br/>clientKey + scheme + target host/path"]
        Rewrite["ReverseProxy rewrite<br/>strip X-Proxy-Token and Rdgw-*<br/>set Host and X-Forwarded-Proto/Host"]
        ProxyDial["per-client http.Transport<br/>Server.Dialer(clientKey)"]
        ProxyEntry --> ProxyAuth
        ProxyAuth -->|"yes: require X-Proxy-Token<br/>401 if missing or invalid"| Resolve
        ProxyAuth -->|"no"| Resolve
        Resolve --> Rewrite --> ProxyDial
    end

    subgraph SocksModule["SOCKS5 entry"]
        direction LR
        SocksEntry["SOCKS5 listener<br/>TCP CONNECT only"]
        SocksAuth["SOCKS5 auth<br/>username = clientID<br/>client exists + optional password token"]
        SocksDial["Server.Dialer(clientKey)"]
        SocksEntry -->|"username / password"| SocksAuth --> SocksDial
    end

    subgraph RoutingModule["Session selection and routing"]
        direction LR
        Select{"sessionManager.getDialer"}
        Local["local Session<br/>prefer responsive session<br/>fallback across local sessions"]
        PeerRoute["peer Session<br/>forward Connect with clientKey::proto"]
        PeerServer["Peer rdgw server<br/>same sessionManager routing"]
        NoSession["ErrNoSession<br/>502 / SOCKS5 REP 0x04"]
        Select -->|"local client session exists"| Local
        Select -->|"no local; peer knows clientKey"| PeerRoute
        PeerRoute --> PeerServer --> Local
        Select -->|"no session"| NoSession
    end

    subgraph TunnelTargetModule["Tunnel, direct fallback and target"]
        direction LR
        Tunnel["WebSocket tunnel<br/>Connect / Data / Pause / Resume<br/>Error / CloseWrite"]
        Client["rdgw client<br/>ConnectAuthorizer / target allowlist<br/>LocalDialer resolves once<br/>pipe + half-close"]
        DirectTarget["Original target<br/>direct dial, no tunnel"]
        Target["Target service"]
        Tunnel --> Client --> Target
        DirectTarget --> Target
    end

    Callers -->|"HTTP/HTTPS/WS/WSS + Rdgw-* headers<br/>X-Proxy-Token"| ProxyModule
    Callers -->|"bypass_hosts / CONNECT"| SocksModule
    Callers -. "no client ID or non-HTTP<br/>direct via SO_ORIG_DST" .-> TunnelTargetModule
    ConnectEntryModule -. "registers client sessions" .-> RoutingModule
    ProxyModule -->|"Server.Dialer(clientKey)"| RoutingModule
    SocksModule -->|"Server.Dialer(clientKey)"| RoutingModule
    RoutingModule -->|"selected local or peer session"| TunnelTargetModule
```

### Session establishment and heartbeat

```mermaid
sequenceDiagram
    autonumber
    participant Client as rdgw client
    participant Server as rdgw server
    participant SM as sessionManager

    Client->>Server: GET /connect (Upgrade: websocket)<br/>X-Tunnel-ID, X-Tunnel-Token, protocol version header
    Server->>Server: validate client token and Origin allowlist
    alt authentication failed
        Server-->>Client: 400 / 401 / 403
    else accepted
        Server-->>Client: 101 Switching Protocols with negotiated version
        Server->>SM: add(clientKey, wsConn, peer=false)
        SM->>SM: clients[clientKey] append Session
        SM->>SM: notify listeners with AddClient / RemoveClient
        Client->>Client: NewClientSessionWithDialer, start ping loop
        loop PingWriteInterval / SyncConnectionsInterval
            Client->>Server: WebSocket Ping
            Server-->>Client: WebSocket Pong
            Client->>Client: refresh read deadline and lastHeartbeat
            Client->>Server: SyncConnections / SyncConnectionsTop
        end
    end
```

### Data flow

A client establishes a session with a server using the server's URL. The server
authenticates the client token and upgrades the connection to a WebSocket
connection, which it uses to create a `Session`. The client also creates a
`Session` over the same WebSocket. All virtual connections for that client are
multiplexed over this single WebSocket using `connID`, and the client keeps the
session alive with periodic ping/pong heartbeats.

Callers do not talk to the WebSocket directly. The example server exposes
separate entry points for different protocols and authentication layers:

- `/connect` accepts the client WebSocket connection and authenticates client
  tokens (`X-Tunnel-ID` and `X-Tunnel-Token`).
- HTTP/HTTPS/WS/WSS and SSE requests enter through the proxy listener, using
  either `/client/{id}/{scheme}/{host}/...` paths or the three routing headers
  (`Rdgw-Client-Id`, `Rdgw-Scheme`, `Rdgw-Host`). When `-proxy-auth-file` is
  configured, callers also send `X-Proxy-Token`.
- `/metrics` exposes Prometheus metrics on the proxy listener.
- An optional SOCKS5 listener accepts arbitrary TCP connections; the SOCKS5
  username identifies the client and the password is the caller token when
  caller authentication is enabled.
- Split mode puts `/connect` and the proxy listener on separate addresses;
  single mode shares one listener for compatibility.

The optional `agent/` sidecar intercepts application traffic and translates it
into header-routed requests to the server's proxy listener, or uses SOCKS5 for
`bypass_hosts` traffic and local direct fallback when no client ID is present.

When a request reaches an entry point, the server:

1. Authenticates the caller when caller authentication is configured and
   resolves the target `clientKey`, scheme, and target host/port from the path
   or routing headers (HTTP/WS), or from the SOCKS5 handshake.
2. Calls `Server.Dialer(clientKey)`. `sessionManager.getDialer` chooses a local
   client session when available, preferring a session that is still answering
   heartbeats, and otherwise falls back to a peer session that has learned the
   client key through `AddClient` notifications.
3. For the selected session, `Session.serverConnect` allocates a connection ID,
   creates a `connection` with its own `readBuffer`, and sends a `Connect`
   control frame containing the protocol and target address.
4. The client's `Session.clientConnect` checks `ConnectAuthorizer` (the example
   client enforces `-target-allowlist-file` here), dials the target through its
   local `Dialer`, and runs a bidirectional `pipe` between the target
   connection and the virtual connection.
5. Request bytes are sent as `Data` frames carrying the connection ID and
   copied to the target; response bytes return the same way through the server
   connection buffer to the HTTP reverse proxy, SOCKS5 relay, or side-agent.
   `Pause` and `Resume` frames apply backpressure, `Error` frames with the
   close-write marker implement TCP half-close, and `Error` frames close a
   single virtual connection without closing the WebSocket session.

For peering, `AddClient` / `RemoveClient` notifications advertise remote client
keys to peer sessions, and `SyncConnections` / `SyncConnectionsTop` reconcile
active connection IDs so stale connections are closed. Peer connections use the
same WebSocket session and message protocol.

```mermaid
sequenceDiagram
    participant Caller as Caller / side-agent
    participant Entry as Server entry
    participant Manager as sessionManager
    participant SS as Server Session
    participant CS as Client Session
    participant Target as Target service

    Caller->>Entry: HTTP/HTTPS/WS/WSS request or SOCKS5 CONNECT
    Entry->>Entry: authenticate caller, resolve clientKey and target
    Entry->>Manager: Server.Dialer(clientKey)
    alt local client session is available
        Manager-->>Entry: local Session
    else peer session knows the client key
        Manager-->>Entry: peer Session
    end
    Entry->>SS: Dial(ctx, proto, target)
    SS->>SS: allocate connID and create connection/readBuffer
    SS->>CS: WebSocket Connect frame with connID, proto, target
    CS->>CS: ConnectAuthorizer check, resolve target once
    Note over CS: denied target or dial error returns Error for this connID only
    CS->>Target: dial target
    Entry->>SS: write request or relayed bytes
    SS->>CS: WebSocket Data frame with connID and bytes
    CS->>Target: pipe bytes, half-close aware
    Target-->>CS: response bytes
    CS-->>SS: WebSocket Data frame with connID and bytes
    SS-->>Entry: buffered read
    Entry-->>Caller: response or relayed bytes
    Note over SS,CS: Pause/Resume apply backpressure, CloseWrite and Error close one connID
```

### High availability (peering)

Multiple rdgw servers can be connected as peers using `Server.AddPeer` or the
`-peers` flag. Each server keeps local client sessions in
`sessionManager.clients` and peer sessions in `sessionManager.peers`. Peer
sessions advertise remote client keys through `AddClient` / `RemoveClient`, so
any peer can route requests for a client connected to another peer. Incoming
peer connections are authenticated against the configured peer ID and token
pairs. rdgw itself does not reassign clients between servers; clients reconnect
to their configured `/connect` URL, and a gateway, load balancer, or external
orchestration decides which server they reach. See
[HA peering](#ha-peering) for flags and examples.

Running Locally
---------------

The `server/` and `client/` binaries are standalone examples for controlled
testing and deployment experiments. The client must run on a host that can
reach the target services. The server must be reachable by the client.

### Tests

`make test` runs the unit tests and end-to-end proxy matrix with `-race`. The
end-to-end tests start a real tunnel server, tunnel client, proxy entry point,
and local targets to verify HTTP/HTTPS/WS/WSS proxying, SOCKS5, authentication,
timeouts, concurrency limits, and client reconnection. CI also runs
`go vet ./...`.

### Compile

```shell
make server
make client
```

The client example accepts `-id` (default `foo`), `-connect` (default
`ws://localhost:8123/connect`), `-token-file` (required), `-debug` (debug
log level, disabled by default), `-target-allowlist-file` (optional target
allowlist), and `-target-dial-log` (log denied targets and dial failures, disabled by default).
Its token file contains the client token; the client sends it as
`X-Tunnel-Token` together with `X-Tunnel-ID` during the WebSocket handshake.
The example process keeps running and reconnects after a connection failure
using cancellable exponential backoff with jitter; SIGINT and SIGTERM stop the
reconnect loop. SIGHUP reloads the target allowlist atomically, keeping the
previous snapshot if the new file is invalid. See
[docs/t1-target-acl-design.md](docs/t1-target-acl-design.md) for the allowlist
format and matching semantics.

### Usage modes

The client command is the same in every mode (`-id`, `-token-file`, and
`-connect`). What changes is the server listener layout and whether the server
requires client tokens and caller tokens:

| Mode | Server shape | `/connect` auth | Caller auth (`/client`, `/metrics`, SOCKS5) | Notes |
|---|---|---|---|---|
| Local development | single on loopback, no auth files | disabled | disabled | Warnings only; never expose publicly |
| Shared-network single | single non-loopback + `-client-auth-file` + `-allow-insecure-listen` | client tokens | disabled unless `-proxy-auth-file` is set | `/connect`, `/client/...`, `/metrics` share one port |
| Split, network boundary | split + `-client-auth-file` | client tokens | disabled | Restrict `-proxy-listen` and `-socks5-listen` with firewall/ACL |
| Split, caller auth | split + `-client-auth-file` + `-proxy-auth-file` | client tokens | caller tokens | `X-Proxy-Token` for HTTP/WS/metrics; token as SOCKS5 password |
| Strict production | `-production -listener-mode split` + both auth files | client tokens | caller tokens | Upstream TLS verification required; `-debug` and `-allow-insecure-listen` rejected |

The default `-listen :8123` binds all interfaces, not loopback. For local
development without auth files, pass `-listen 127.0.0.1:8123` explicitly.

#### Local development (loopback single, no auth files)

```shell
# Server: loopback only; startup logs warnings about disabled auth.
./server/server -listen 127.0.0.1:8123

# Client: the example client still requires a token file, although the server
# accepts any non-empty X-Tunnel-ID in this mode.
printf '%s\n' 'local-dev-token' > conf/foo.token
./client/client \
  -id foo \
  -token-file ./conf/foo.token \
  -connect ws://127.0.0.1:8123/connect

# Proxy and metrics require no X-Proxy-Token.
curl 'http://127.0.0.1:8123/client/foo/http/127.0.0.1:8125/'
curl -s 'http://127.0.0.1:8123/metrics' | grep session_server
```

To try SOCKS5 locally, add `-socks5-listen 127.0.0.1:2222`. Without
`-proxy-auth-file`, the SOCKS5 password only needs to be non-empty.

#### Single mode on a non-loopback address

Single mode preserves the legacy one-port command shape. Because `/connect`,
`/client/...`, `/metrics`, and `/socks5` share that port, a non-loopback
address requires `-client-auth-file` and the explicit
`-allow-insecure-listen` acknowledgement. Add `-proxy-auth-file` if callers
must also send tokens.

```shell
./server/server \
  -listener-mode single \
  -allow-insecure-listen \
  -id first-server \
  -token peer-token \
  -client-auth-file ./conf/client-auth.json \
  -listen 172.168.0.126:8123 \
  -socks5-listen 172.168.0.126:2222

./client/client \
  -id foo \
  -token-file ./conf/foo.token \
  -connect ws://172.168.0.126:8123/connect

# Without -proxy-auth-file: no X-Proxy-Token; SOCKS5 password only non-empty.
curl 'http://172.168.0.126:8123/client/foo/http/127.0.0.1:8125/'
ssh -o 'ProxyCommand=socat - SOCKS5:172.168.0.126:%h:%p,socksport=2222,socksuser=foo,sockspass=pass' root@10.0.0.20
```

Protect the port with a trusted internal network boundary. With
`-proxy-auth-file` added, use the caller-token examples below for `/client`,
`/metrics`, and SOCKS5; `/connect` still uses client tokens.

#### Split mode with network-boundary caller access

Split mode separates `/connect` from `/client/...`, `/metrics`, and SOCKS5.
Without `-proxy-auth-file`, callers are not authenticated and the internal
listener addresses must be protected by firewall rules, security groups, or
NetworkPolicy.

```shell
./server/server \
  -listener-mode split \
  -id first-server \
  -token peer-token \
  -client-auth-file ./conf/client-auth.json \
  -connect-listen 172.168.0.126:8123 \
  -proxy-listen 172.168.0.126:8124 \
  -socks5-listen 172.168.0.126:2222

./client/client \
  -id foo \
  -token-file ./conf/foo.token \
  -connect ws://172.168.0.126:8123/connect

# No X-Proxy-Token header is required.
curl 'http://172.168.0.126:8124/client/foo/http/127.0.0.1:8125/'
curl -s 'http://172.168.0.126:8124/metrics' | grep session_server

# SOCKS5 password must be non-empty, but is not checked as a token.
ssh -o 'ProxyCommand=socat - SOCKS5:172.168.0.126:%h:%p,socksport=2222,socksuser=foo,sockspass=pass' root@10.0.0.20
```

#### Split mode with caller authentication

Create a separate caller-token list in `conf/proxy-auth.json`:

```shell
cat > conf/proxy-auth.json <<'EOF'
["caller-token-current", "caller-token-next"]
EOF
```

Start the server with both auth files:

```shell
./server/server \
  -listener-mode split \
  -id first-server \
  -token peer-token \
  -client-auth-file ./conf/client-auth.json \
  -proxy-auth-file ./conf/proxy-auth.json \
  -connect-listen 172.168.0.126:8123 \
  -proxy-listen 172.168.0.126:8124 \
  -socks5-listen 172.168.0.126:2222
```

The client command is unchanged; its token file authenticates the tunnel
session, not proxy callers:

```shell
./client/client \
  -id foo \
  -token-file ./conf/foo.token \
  -connect ws://172.168.0.126:8123/connect
```

Callers must present a configured caller token:

```shell
# HTTP/HTTPS/WS/WSS proxy: X-Proxy-Token header. It is stripped before
# forwarding to the upstream target, so application headers such as
# Authorization remain independent.
curl -H 'X-Proxy-Token: caller-token-current' \
  'http://172.168.0.126:8124/client/foo/https/internal.example.com/'

# Metrics use the same header.
curl -s -H 'X-Proxy-Token: caller-token-current' \
  'http://172.168.0.126:8124/metrics' | grep session_server

# SOCKS5: username is the client ID, password is the caller token.
ssh -o 'ProxyCommand=socat - SOCKS5:172.168.0.126:%h:%p,socksport=2222,socksuser=foo,sockspass=caller-token-current' root@10.0.0.20
```

Notes:

- Missing or invalid tokens receive `401 Unauthorized` for `/client/...` and
  `/metrics`, and SOCKS5 authentication failure for SOCKS5.
- SOCKS5 username/password fields are capped at 128 bytes; keep SOCKS5 caller
  tokens within that limit.
- WebSocket callers must send `X-Proxy-Token` in the upgrade request. Browsers
  cannot set custom headers on WebSocket connections, so use a non-browser
  client or a fronting reverse proxy that injects the header.
- If `-proxy-auth-file` is configured but the loaded caller-token snapshot is
  empty, caller requests fail closed.

#### Strict production mode

`-production` enables strict startup preflight checks: split mode, both auth
files, upstream TLS verification enabled, and no `-debug` or
`-allow-insecure-listen`. The example server does not terminate TLS itself;
expose only `/connect` through a TLS-terminating reverse proxy and keep the
listed addresses internal.

```shell
./server/server \
  -production \
  -listener-mode split \
  -id first-server \
  -token peer-token \
  -client-auth-file ./conf/client-auth.json \
  -proxy-auth-file ./conf/proxy-auth.json \
  -connect-listen 127.0.0.1:8123 \
  -proxy-listen 127.0.0.1:8124 \
  -socks5-listen 127.0.0.1:2222
```

Client connection through the TLS terminator:

```shell
./client/client \
  -id foo \
  -token-file ./conf/foo.token \
  -connect wss://rdgw.example.com/connect
```

All caller requests use the `X-Proxy-Token` or SOCKS5 password examples above.
If upstream HTTPS/WSS services use a private CA, pass `-upstream-ca-file`
instead of disabling verification; `-upstream-tls-verify=false` is rejected in
production mode.

#### Upstream HTTPS/WSS with private CA or self-signed certificates

Upstream certificate verification is enabled by default using the system trust
store.

```shell
# Private CA: keep verification enabled and add the CA bundle.
./server/server \
  -listener-mode split \
  -client-auth-file ./conf/client-auth.json \
  -proxy-auth-file ./conf/proxy-auth.json \
  -connect-listen 172.168.0.126:8123 \
  -proxy-listen 172.168.0.126:8124 \
  -upstream-ca-file ./conf/private-ca.pem

# Self-signed upstream in development/internal environments only.
./server/server \
  -listener-mode split \
  -client-auth-file ./conf/client-auth.json \
  -connect-listen 172.168.0.126:8123 \
  -proxy-listen 172.168.0.126:8124 \
  -upstream-tls-verify=false
```

Disabling verification logs a startup warning and is rejected by
`-production`. `-upstream-ca-file` has no effect while verification is
disabled.

#### Auth file hot reload

After editing `-client-auth-file`, `-proxy-auth-file`, or
`-origin-allowlist-file`, send `SIGHUP` to the server process:

```shell
kill -HUP <server-pid>
```

All configured auth files reload together as one atomic snapshot. A failed
parse keeps the previous snapshot active, and existing tunnel sessions are not
disconnected. On platforms without `SIGHUP`, restart the server to load
changes.

### Client authentication

The server authorization file maps each client ID to one or more active
tokens. Keep this file readable only by the server process.

```json
{
  "foo": [
    "foo-token-current",
    "foo-token-next"
  ],
  "bar": [
    "bar-token-current"
  ]
}
```

Create a token file for the client. The file contains only the token, optionally
followed by a newline.

```shell
mkdir -p conf
cat > conf/client-auth.json <<'EOF'
{
  "foo": [
    "foo-token-current",
    "foo-token-next"
  ]
}
EOF
printf '%s\n' 'foo-token-current' > conf/foo.token
chmod 600 conf/foo.token
chmod 600 conf/client-auth.json
```

### Proxy caller authentication

The optional `-proxy-auth-file` adds caller authentication to the proxy
listeners. The file is a JSON array of caller tokens, separate from client
tokens:

```json
["caller-token-current", "caller-token-next"]
```

When configured:

- HTTP and WebSocket proxy requests to `/client/...` must send
  `X-Proxy-Token: <token>`. Missing or invalid tokens receive `401
  Unauthorized`. The header is removed before the request is forwarded to the
  upstream target.
- `/metrics` on the same listener requires the same `X-Proxy-Token` header.
- SOCKS5 clients send the token as the password; the username remains the
  client ID. SOCKS5 username/password fields are capped at 128 bytes, so keep
  SOCKS5 caller tokens within that limit.

When `-proxy-auth-file` is omitted, the entry points remain unauthenticated for
compatibility. The file participates in the same `SIGHUP` atomic reload as
`-client-auth-file` and `-origin-allowlist-file`; a failed reload keeps the
previous snapshot.

### Library API notes

`ConnectToProxyWithDialer` is the client entry point for supplying a custom
local `Dialer`. The dialer is used when the remote server asks the client to
open a connection, so it can apply local routing, network namespaces, or other
connection policy. Pass `nil` to use the default `net.Dialer` behavior via
`ConnectToProxy`.

`Server.HasSession(clientKey)` reports whether a client session is currently
available. `Server.ListClients()` returns the currently known client keys,
including clients learned through peering. `Server.Disconnect(clientKey)`
closes that client's active local sessions so it can reconnect.
`Session.Dial(ctx, proto, address)` opens a tunneled connection from an
existing session and returns a `net.Conn`.

The server-side `Server.ClientConnectAuthorizer` controls Connect requests
initiated by the client. It is deliberately unset by `New`, which means such
requests are denied by default. Applications that need client-initiated
connections must set this field explicitly and authorize the requested
protocol and address.

### Recommended split listeners

Split mode keeps the public client connection endpoint separate from the
internal HTTP/WebSocket proxy endpoint. The `connect-listen` address should be
reachable by the client or by the TLS-terminating reverse proxy. The
`proxy-listen` and `socks5-listen` addresses must be restricted to trusted
internal callers with firewall rules, security groups, or NetworkPolicy.
Split mode requires both `-connect-listen` and `-proxy-listen` and forbids
`-listen`; single mode uses `-listen` and forbids the split listener options.
The SOCKS5 listener is disabled unless `-socks5-listen` is explicitly set.
Client tokens authenticate `/connect` sessions only. By default the
`/client/...` HTTP proxy, `/metrics` and the SOCKS5 listener do not authenticate
callers; any caller that can reach them can use a connected client's network
access. Configure `-proxy-auth-file` to require caller tokens (see Proxy caller
authentication), and otherwise protect these listeners with the network
boundary rather than exposing them as public APIs.

```shell
./server/server \
  -listener-mode split \
  -id first-server \
  -token peer-token \
  -client-auth-file ./conf/client-auth.json \
  -connect-listen 172.168.0.126:8123 \
  -proxy-listen 172.168.0.126:8124 \
  -socks5-listen 172.168.0.126:2222
```

```shell
./client/client \
  -id foo \
  -token-file ./conf/foo.token \
  -connect ws://172.168.0.126:8123/connect
```

### Startup security preflight

Before binding listeners the server checks listener exposure and security
flags, logs every listener address with its exposure scope plus the active auth
and upstream TLS settings, and refuses to start on unsafe combinations:

- Any non-loopback listener without `-client-auth-file` fails startup.
- Single mode on a non-loopback address fails startup because `/connect`,
  `/client/...` and `/metrics` share one port.
- Non-loopback proxy or SOCKS5 listeners without `-proxy-auth-file` log a
  warning; strict production mode rejects them.
- Disabling upstream TLS verification logs a warning, and `-upstream-ca-file`
  is reported as ignored.

`-allow-insecure-listen` explicitly acknowledges the two non-loopback risks
above for development and testing. `-production` enables strict checks: it
requires split mode, `-client-auth-file`, `-proxy-auth-file`, and upstream TLS
verification, and rejects `-debug` and `-allow-insecure-listen`. Loopback-only
single mode without client auth remains available for local testing and still
logs a warning.

### Origin allowlist

When browser requests send an `Origin` header to `/connect`, configure
`-origin-allowlist-file` with a JSON array of exact origins:

```json
["https://console.example.com", "https://admin.example.com"]
```

Any non-empty Origin not listed in the file is rejected. The file is optional;
when omitted, non-empty Origins are rejected. Connections without an Origin,
including the example client, remain supported. Origin matching is exact and
does not replace the client ID/token check.
The WebSocket upgrader also keeps Gorilla's default same-origin check, so an
allowlisted browser Origin may still need to match the server request Host.
When any auth file is configured (`-client-auth-file`, `-origin-allowlist-file`,
or `-proxy-auth-file`), changes to configured files can be reloaded together
with `SIGHUP`; a failed reload leaves the previous snapshot active.

When Nginx or an Ingress terminates TLS, use its public WSS address for the
client connection:

```shell
./client/client \
  -id foo \
  -token-file ./conf/foo.token \
  -connect wss://public.example.com/connect
```

The example server does not terminate TLS itself. Plain `ws://` is suitable only
for local or controlled-network testing. Production deployments should expose
only `/connect` through the TLS-terminating reverse proxy.

### Client target allowlist

The example client can restrict which destinations are dialed through the
tunnel. Configure `-target-allowlist-file` with a JSON policy of allowed hosts
or CIDRs and optional ports:

```json
{
  "targets": [
    {"hosts": ["api.prod.internal", "*.svc.internal", "10.20.0.0/16"], "ports": [80, 443, "8000-8999"]},
    {"hosts": ["db.prod.internal"], "ports": [3306]}
  ]
}
```

```shell
./client/client \
  -id foo \
  -token-file ./conf/foo.token \
  -connect wss://public.example.com/connect \
  -target-allowlist-file ./conf/target-allowlist.json \
  -target-dial-log
```

Host patterns support exact names, `*.suffix` (including the bare domain), and
IPv4/IPv6 CIDRs; `ports` accepts single ports or `start-end` ranges and is
optional. Host rules and resolved-IP CIDR rules are combined with OR: a listed
domain is allowed regardless of its resolved subnet, and an unlisted domain is
allowed if its resolved IP matches a CIDR rule. Both internal and public
domains are supported. An explicit `{"targets": []}` denies every target;
invalid rules fail at startup or reload.

The policy is enforced on the client for every tunneled connection. Each
Connect request resolves the target once on the client and dials only checked
IPs, preventing DNS rebinding. A denied target replies with a per-connection
error without closing the WebSocket tunnel. With `-target-dial-log`, policy
denials (`result=deny`) and dial failures (`result=dial_error`) are logged
without request paths or credentials. `SIGHUP` reloads the policy atomically
and keeps the previous snapshot if the new file is invalid; reloads apply to
newly established connections only. In Kubernetes, mount the file from a
ConfigMap without `subPath` so updates propagate, then send `SIGHUP` to the
client process.

This governs only traffic entering the client's network through the tunnel;
agent local direct connections (`direct_without_client_id`) are unaffected.
See [docs/t1-target-acl-design.md](docs/t1-target-acl-design.md) for the full
design, including the optional server-side fast-fail path.

### Single-listener compatibility mode

Single mode preserves the legacy command shape, but `/connect` and `/client/...`
share one listener. Use it only when the listener is protected by a trusted
internal network boundary. Do not expose this port directly to the public
Internet.

`-listener-mode` defaults to `single`. Split mode requires both
`-connect-listen` and `-proxy-listen` and forbids `-listen`. Binding single mode
to a non-loopback address requires `-allow-insecure-listen`; `-production`
requires split mode.

```shell
./server/server \
  -listener-mode single \
  -allow-insecure-listen \
  -id first-server \
  -token peer-token \
  -client-auth-file ./conf/client-auth.json \
  -listen 172.168.0.126:8123 \
  -socks5-listen 172.168.0.126:2222
```

`-allow-insecure-listen` only acknowledges the listener exposure; it does not
disable client authentication or add caller authentication.

### HTTP, HTTPS, WebSocket, and WSS proxying

The proxy URL format is:

```text
http://SERVER:PROXY_PORT/client/CLIENT_ID/SCHEME/TARGET_HOST[:PORT]/TARGET_PATH
```

Supported schemes are `http`, `https`, `ws`, and `wss`. Explicit target ports
are supported and are preserved in the upstream HTTP `Host` header.

```shell
curl -v \
  'http://172.168.0.126:8124/client/foo/http/updownload.cogiot.net:5000/cogiot/jstt/'
```

```shell
curl -v \
  'http://172.168.0.126:8124/client/foo/https/www.baidu.com/'
```

#### Header-based routing (alternative URL format)

Instead of encoding the client ID, scheme, and target host in the URL path, a
caller can pass all three as request headers while the URL only carries the
target path and query string:

```text
http://SERVER:PROXY_PORT/TARGET_PATH
Rdgw-Client-Id: CLIENT_ID
Rdgw-Scheme: http|https|ws|wss
Rdgw-Host: TARGET_HOST[:PORT]
```

```shell
curl -v \
  -H 'Rdgw-Client-Id: foo' \
  -H 'Rdgw-Scheme: https' \
  -H 'Rdgw-Host: internal.example.com:8443' \
  -H 'X-Proxy-Token: caller-token-current' \
  'http://172.168.0.126:8124/api/status'
```

`Rdgw-Client-Id` must be 1–128 bytes with no whitespace, control characters, or
path separators, matching the SOCKS5 username limit so the same client ID works
for both HTTP/WS and SOCKS5. All three headers must be present together. If none
are present, the legacy `/client/CLIENT_ID/SCHEME/TARGET_HOST[:PORT]/TARGET_PATH`
URL format is used and these headers are ignored; if only one or two are
present, the request is rejected with `400`. Supported schemes, explicit target
ports, application headers, `X-Proxy-Token` authentication, timeouts,
concurrency limits, and WebSocket upgrades behave identically in both formats. The three routing headers
and `X-Proxy-Token` are stripped before forwarding to the upstream target.

Because the header format uses arbitrary target paths, registered routes take
precedence over the `/` fallback: in `single` mode `/connect` and `/metrics` are
reserved, while in `split` mode only `/metrics` is reserved on the proxy listener
(`/connect` there falls through to header routing). Avoid targeting those reserved
paths. Browsers cannot set custom headers on WebSocket connections, so the header
format requires a non-browser client or a fronting reverse proxy that injects the
headers.

When `-proxy-auth-file` is configured, add the caller token header:

```shell
curl -v \
  -H 'X-Proxy-Token: caller-token-current' \
  'http://172.168.0.126:8124/client/foo/https/www.baidu.com/'
```

For an upstream service requiring HTTP Basic Authentication, send the normal
`Authorization` header. The proxy forwards ordinary application headers; the
caller token header is separate and is stripped before forwarding.

```shell
curl -v \
  -u 'username:password' \
  'http://172.168.0.126:8124/client/foo/http/updownload.cogiot.net:5000/cogiot/jstt/'
```

WebSocket proxy requests must use a WebSocket client and a valid Upgrade
handshake. In the proxy path, the `ws` or `wss` segment selects the protocol
used from the client-side host to the target service. The URL scheme used by
the caller is separate: use `ws://` for an unencrypted server entry point, or
`wss://` when a TLS-terminating reverse proxy is in front of the server.

```text
ws://172.168.0.126:8124/client/foo/ws/internal.example.com/socket
wss://proxy.example.com/client/foo/wss/internal.example.com/socket
```

With header-based routing, `Rdgw-Scheme: ws` or `Rdgw-Scheme: wss` selects the
target-side protocol and the URL is simply the upgrade path (for example
`ws://172.168.0.126:8124/socket`).

When `-proxy-auth-file` is configured, WebSocket upgrade requests must carry
the same `X-Proxy-Token` header as HTTP proxy requests. Browsers cannot set
custom headers on WebSocket connections; use a non-browser client or a fronting
reverse proxy that injects the header.

For internal services with self-signed certificates that are not in the trust
store, certificate verification can be explicitly disabled with
`-upstream-tls-verify=false`. The server logs a warning at startup, and
`-production` rejects this setting. Disabling verification must not be used as
a substitute for securing the server-client connection.

Upstream HTTPS/WSS certificates are verified by default using the system trust
store. When verification is enabled, `-upstream-ca-file` adds PEM certificates
to the system trust store and has no effect while verification is disabled. The
ordinary example client has no private-CA flag for its outbound WSS connection
and uses the system trust store.

```shell
./server/server \
  -listener-mode split \
  -client-auth-file ./conf/client-auth.json \
  -proxy-auth-file ./conf/proxy-auth.json \
  -connect-listen 172.168.0.126:8123 \
  -proxy-listen 172.168.0.126:8124 \
  -socks5-listen 172.168.0.126:2222 \
  -upstream-ca-file ./conf/private-ca.pem
```

The example server does not impose an absolute lifetime on HTTP proxy requests.
After response headers arrive, it closes a response whose body has produced no
data for 60 seconds by default; configure this response-body idle timeout with
`-http-idle-timeout` (use `0` to disable). SSE streams with periodic data or
heartbeats can remain connected. This timeout does not limit request-body
uploads or total request duration. WebSocket/WSS upgrades are not subject to
this body idle timeout. Upstream response headers, including a WebSocket
handshake response, must arrive within 120 seconds by default; configure this
with `-response-header-timeout` (use `0` to disable).

HTTP/WS proxy concurrency defaults to 256 and SOCKS5 concurrency defaults to 32.
Configure them independently with `-http-proxy-limit` and `-socks5-limit`;
`0` means unlimited. These limits apply to active proxy connections, not to the
number of connected clients.

### TCP and SSH through SOCKS5

The SOCKS5 listener accepts TCP `CONNECT` requests. The username identifies the
remotedialer client and must match a currently connected client ID. The
password must be non-empty. Without `-proxy-auth-file` it is not checked as a
credential and does not provide caller authorization; with `-proxy-auth-file`
configured, the password must match a configured caller token. Each active SOCKS5
connection counts against `-socks5-limit`. Its 30-second handshake deadline
ends after CONNECT succeeds, so established TCP streams have no absolute
lifetime imposed by the example server. Established streams support TCP
half-close in both directions: a FIN on one side is forwarded through the
tunnel without truncating the reverse direction. The half-close signal reuses
the existing tunnel error message with a reserved marker, so older peers keep
the session alive and fall back to closing only that connection. Synchronous
tunnel dial errors return `REP=0x04` when the client has no active
session and `REP=0x06` on timeout; target-side dial failures are reported
asynchronously after the optimistic CONNECT reply, so the client may first
observe `REP=0x00` and then a closed stream. Keep the listener on a trusted
internal network.

Without `-proxy-auth-file`, the password only needs to be non-empty:

```shell
ssh -o 'ProxyCommand=socat - SOCKS5:172.168.0.126:%h:%p,socksport=2222,socksuser=foo,sockspass=pass' root@10.0.0.20
```

```shell
ssh -o 'ProxyCommand=ncat --proxy 172.168.0.126:2222 --proxy-type socks5 --proxy-auth foo:pass %h %p' root@10.0.0.20
```

With `-proxy-auth-file`, replace the password with a configured caller token
(maximum 128 bytes):

```shell
ssh -o 'ProxyCommand=socat - SOCKS5:172.168.0.126:%h:%p,socksport=2222,socksuser=foo,sockspass=caller-token-current' root@10.0.0.20
```

```shell
ssh -o 'ProxyCommand=ncat --proxy 172.168.0.126:2222 --proxy-type socks5 --proxy-auth foo:caller-token-current %h %p' root@10.0.0.20
```

### Dummy HTTP service

Build and run the test HTTP service:

```shell
make dummy
mkdir -p /tmp/remotedialer-www
printf '%s\n' 'hello' > /tmp/remotedialer-www/index.html
cd /tmp/remotedialer-www
/path/to/dummy -listen :8125
```

Then request it through the proxy listener:

```shell
curl -v 'http://172.168.0.126:8124/client/foo/http/127.0.0.1:8125/'
```

### HA peering

Peers use the existing `-token` and `-peers id:token:url` options. Peer tokens
are separate from ordinary client tokens. Each server needs its own `-id` and
`-token`; configure the other server in `-peers` on both sides. Peer connections
use the system CA store by default; `-peer-ca-file` adds private CA
certificates for WSS peers and must be configured before peers are added. This
option does not affect ordinary client WSS connections or upstream HTTPS/WSS
trust settings.

Multiple peers are separated by commas, for example
`-peers first:token-a:ws://first/connect,second:token-b:ws://second/connect`.
The peer notification protocol encodes a client as `clientKey/sessionKey`;
therefore client keys must not contain `/` when peering is enabled.

```shell
./server/server \
  -listener-mode single \
  -id first \
  -token peer-token \
  -client-auth-file ./conf/client-auth.json \
  -listen 127.0.0.1:8123 \
  -peers second:peer-token:ws://127.0.0.1:8124/connect
```

```shell
./server/server \
  -listener-mode single \
  -id second \
  -token peer-token \
  -client-auth-file ./conf/client-auth.json \
  -listen 127.0.0.1:8124 \
  -peers first:peer-token:ws://127.0.0.1:8123/connect
```

```shell
./client/client \
  -id foo \
  -token-file ./conf/foo.token \
  -connect ws://127.0.0.1:8123/connect
```

For peer servers using WSS with certificates issued by a private CA, provide
that CA bundle on each server before adding the peer:

```shell
./server/server \
  -id first \
  -token peer-token \
  -peer-ca-file ./conf/peer-ca.pem \
  -listen 127.0.0.1:8123 \
  -peers second:peer-token:wss://peer-2.example.com/connect
```

### Metrics

The example server registers Prometheus session metrics at startup and exposes
them at `/metrics`. In split mode, `/metrics` is on the internal
`-proxy-listen` port; in single mode, it shares the `-listen` port because no
separate internal listener exists:

```shell
# single mode
curl -s http://127.0.0.1:8123/metrics | grep session_server
# split mode: use the -proxy-listen port
curl -s http://127.0.0.1:8124/metrics | grep session_server
# with -proxy-auth-file configured
curl -s -H 'X-Proxy-Token: caller-token-current' \
  http://127.0.0.1:8124/metrics | grep session_server
```

Scrape it with any Prometheus-compatible collector. The main metric families
are:

> Note: Labeled session metrics appear only after sessions or tunnel traffic have
> been observed. An idle server still exposes the unlabeled
> `session_server_proxy_http_limit`, `session_server_proxy_socks5_limit` and
> `session_server_proxy_socks5_session_duration_seconds` families alongside Go
> runtime and promhttp metrics.

- `session_server_total_add_websocket_session` /
  `total_remove_websocket_session`: client sessions added and removed,
  labeled by `clientkey` and `peer`.
- `session_server_active_websocket_sessions`: current active websocket
  sessions, labeled by `clientkey` and `peer`.
- `session_server_total_add_connections` /
  `total_remove_connections`: tunneled connections opened and closed,
  labeled by `clientkey`, `proto`, and `addr`.
- `session_server_active_connections`: current active tunneled connections,
  labeled by `clientkey`, `proto`, and `addr`. To keep time-series cardinality
  bounded, the process admits at most 4096 distinct `(clientkey, proto, addr)`
  combinations; any further target addresses are aggregated under
  `addr="__other__"` (both active gauge and cumulative counters use the same
  bucket). If you need different aggregation, drop or rewrite the `addr` label
  in Prometheus `metric_relabel_configs`.
- `session_server_total_transmit_bytes` /
  `session_server_total_receive_bytes` /
  `session_server_total_transmit_error_bytes`: tunnel traffic volume per
  client.
- `session_server_total_peer_ws_attempt` /
  `total_peer_ws_connected` / `total_peer_ws_disconnected`: HA peer
  connection attempts and state changes, labeled by `peer`.
- `session_server_proxy_http_active_requests` / `proxy_http_limit`: current
  HTTP/WebSocket proxy concurrency and configured limit (0 means unlimited).
- `session_server_total_proxy_http_requests` and
  `session_server_proxy_http_request_duration_seconds`: request count and
  duration, labeled by `scheme` and `outcome` (`1xx`/`2xx`/`3xx`/`4xx`/`5xx`,
  `auth_failed`, `method_not_allowed`, `limit_exceeded`, `invalid_target`,
  `not_found`, `unknown`).
- `session_server_proxy_socks5_active_connections` / `proxy_socks5_limit`:
  current SOCKS5 connections holding a slot and configured limit.
- `session_server_total_proxy_socks5_connections` and
  `session_server_proxy_socks5_handshake_duration_seconds`: SOCKS5 attempts and
  handshake duration, labeled by `result` (`success`, `limit_exceeded`,
  `auth_failed`, `handshake_error`, `protocol_error`, `dial_failed`).
- `session_server_proxy_socks5_session_duration_seconds`: lifetime histogram of
  established SOCKS5 connections.

When `-proxy-auth-file` is configured, `/metrics` requires the same
`X-Proxy-Token` caller token as `/client/...`. For example, a Prometheus scrape
configuration can send the header with `http_headers`:

```yaml
scrape_configs:
  - job_name: rdgw
    static_configs:
      - targets: ["172.168.0.126:8124"]
    http_headers:
      X-Proxy-Token:
        values: ["caller-token-current"]
```

Without `-proxy-auth-file`, the endpoint is unauthenticated. In split mode it
shares the internal proxy listener; in single mode, keep the listener on a
trusted network or protect it with a reverse proxy.

The library's metrics package also auto-registers these metrics during package
initialization when `CATTLE_PROMETHEUS_METRICS=true`. Otherwise metric updates
remain disabled until the application calls `metrics.Register()` or
`metrics.MustRegister(...)` explicitly.

### fakek8s example

`examples/fakek8s` is a small TCP echo client used for Kubernetes and tunnel
integration checks. It connects to `TARGET_HOST:TARGET_PORT`, sends an initial
message, and echoes received bytes. `TARGET_HOST` defaults to
`api-extension.cattle-system.svc.cluster.local`, `TARGET_PORT` to `6666`, and
`SEND_INTERVAL` to `5` seconds. The included
[`fakek8s.yaml`](examples/fakek8s/fakek8s.yaml) deploys it in the
`cattle-system` namespace; [`Dockerfile`](examples/fakek8s/Dockerfile) builds
the image.

### Java client examples

The [Java examples](examples/java-rdgw/README.md) provide JDK 8-compatible
adapters for Spring `RestTemplate`, Apache HttpClient 4, Hutool 5, and OkHttp 3.
They share one URL rewrite implementation and include a self-contained local
verification program:

```shell
cd examples/java-rdgw
mvn test
mvn compile exec:java -Dexec.mainClass=com.liuchun2000.rdgw.examples.SimpleExample
```

### Current limitations

- The example client currently requires `-token-file`; older client commands
  without a token file must be migrated when server client authentication is
  enabled.
- If `-client-auth-file` is omitted, the example server accepts any non-empty
  `X-Tunnel-ID` in compatibility mode. This is allowed only on loopback
  listeners by default; a non-loopback listener requires `-client-auth-file` or
  the explicit `-allow-insecure-listen` acknowledgement. Never use the
  compatibility mode for a public deployment.
- In single mode, `/client/...` and `/metrics` share the listener with
  `/connect`; binding a non-loopback address requires `-allow-insecure-listen`
  and network isolation to prevent direct public access to the proxy routes.
  `-production` requires split mode.
- Without `-proxy-auth-file`, `/client/...`, `/metrics`, and SOCKS5 do not
  authenticate callers and rely on the network boundary. `-production` requires
  `-proxy-auth-file`.
- The proxy forwards individual HTTP/HTTPS/WS/WSS requests. It does not rewrite
  HTML, JavaScript, CSS, redirects, cookies, or absolute resource URLs, so it is
  not a transparent whole-site reverse proxy.
- Each WebSocket data message and each tunnel read buffer is limited to 4 MiB;
  exceeding the limit closes the affected tunnel connection. `connection.Write`
  automatically splits writes larger than 1 MiB into multiple Data messages, so
  callers using the library API do not need to chunk large buffers themselves.
- Connect control messages are limited to 266 bytes. Oversized target addresses
  are rejected instead of being truncated.
- Peer TLS verification can be configured with `-peer-ca-file`; without it,
  peer certificates must chain to the system CA store. By default the example
  client uses the same network access as direct requests from the client host;
  when `-target-allowlist-file` is unset, no allowlist authorizer or custom
  dialer is installed, preserving the original dialing behavior. See
  [Client target allowlist](#client-target-allowlist) for the allowlist format
  and matching semantics.
- The server does not originate WebSocket ping frames for client sessions. It
  relies on the client sending periodic ping frames; the example client does
  this automatically. Custom clients must implement the same heartbeat or the
  server will close an idle connection after 60 seconds.
- Do not enable `-debug` in production. It enables tunnel data debugging and can
  expose sensitive payloads in logs; `-production` rejects it. The
  `CATTLE_TUNNEL_DATA_DEBUG=true` environment variable has the same effect. The
  client example's `-debug` option controls its log level; the server's
  `-debug` option enables `PrintTunnelData`.
- `/metrics` exposes Prometheus counters for sessions, peers, and tunnel traffic;
  in split mode it is available on `-proxy-listen`, while single mode shares
  `-listen`.

# Kubernetes side-agent

See [agent/README.md](./agent/README.md).

# Versioning

See [VERSION.md](VERSION.md).
