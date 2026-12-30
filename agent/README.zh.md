# rdgw side-agent

[English](./README.md) | 中文

面向已有 Kubernetes 应用的旁路代理：在 Pod 内拦截（或接管）业务容器发起的 HTTP / HTTPS / SSE / WS / WSS 请求，转换为 rdgw server 可识别的三头路由请求，由 rdgw 隧道转发到指定 client 所在区域的目标服务。业务容器无需修改代码或请求头。

本目录是独立 Go 模块（仅使用标准库），不修改 rdgw 根模块的依赖；根 `README.md` 仅保留到本文的链接。

## 工作方式

- **明文请求（http / ws / SSE）**：agent 把目标协议保留在 `Rdgw-Scheme`，目标 authority 放在 `Rdgw-Host`，区域 client ID 放在 `Rdgw-Client-Id`，调用方 token 放在 `X-Proxy-Token`；发往 rdgw server 的 URL 只保留原始路径与查询串，scheme 统一为 `http`。四个入口头均由 agent 强制覆盖为单值，防止业务伪造或重复值导致 server 400。
- **TLS 请求（https / wss）**：默认由 agent 用自签 CA 按 SNI **动态签发**目标域名证书并终止第一段 TLS（叶子证书按 hostname 缓存复用，不需要预先枚举域名），解密后同样按三头路由转发；rdgw server 经隧道到 client 侧后按 `Rdgw-Scheme` 对真实目标发起第二段 TLS，默认校验证书（可用 server 的 `-upstream-ca-file` 补充内网 CA）。
- **不可解密流量（证书锁定 pinning、mTLS、非 HTTP TCP、HTTP/3）**：命中 `bypass_hosts` 时不做 MITM，直接封装为 SOCKS5 发往 rdgw server 的 `-socks5-listen`（用户名 = client ID，密码 = 调用方 token），字节级透传，端到端 TLS 保持不变。

server 端 `applyRewrite` 会剥离上述四个入口头，并按目标 scheme 重写 `X-Forwarded-Proto` / `X-Forwarded-Host`；业务的 `Authorization`、`Cookie`、`Origin`、`Upgrade`、`Sec-WebSocket-*` 头原样透传。

## rdgw server 配置

建议使用 split 模式，把公网 `/connect` 与仅供 Pod 访问的代理入口分开：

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

`proxy-auth-file` 中的 token 即 agent 的 `proxy_token` / `RDGW_PROXY_TOKEN`，同时作为 SOCKS5 密码。client 侧在各区域运行 `./client/client` 连到 `/connect`。

## 构建与配置

```bash
cd agent
go test -race ./...
go build -o rdgw-agent .
```

配置文件示例（可用命令行参数覆盖同名字段）：

```json
{
  "listen": "127.0.0.1:18080",
  "mode": "transparent",
  "server_addr": "http://10.0.0.10:8124",
  "socks5_addr": "10.0.0.10:2222",
  "proxy_token": "optional-in-config-use-env-in-k8s",
  "default_client_id": "region-a",
  "client_id_rules": [
    { "hosts": ["*.bank.internal"], "client_id": "secure-region" },
    { "hosts": ["api.internal"], "path_prefix": "/v2/", "client_id": "region-c" }
  ],
  "bypass_hosts": ["*.pinned.example", "10.0.0.0/8"],
  "mitm": true,
  "ca_file": "/etc/rdgw-agent/ca.crt",
  "ca_key_file": "/etc/rdgw-agent/ca.key",
  "max_concurrent": 1024,
  "response_header_timeout": "120s",
  "dial_timeout": "10s"
}
```

| 字段 | 说明 |
|---|---|
| `listen` | agent 监听地址；`proxy` 模式为 HTTP 代理端口，`transparent` 模式为 iptables REDIRECT 目标端口 |
| `mode` | `proxy`（配合 `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY` 显式代理）或 `transparent`（透明拦截） |
| `server_addr` | rdgw server 明文 HTTP 代理入口地址（`-proxy-listen`） |
| `socks5_addr` | rdgw server SOCKS5 地址（`-socks5-listen`），用于 bypass 与 CONNECT 明文隧道 |
| `proxy_token` | 调用方 token；K8s 中推荐通过环境变量 `RDGW_PROXY_TOKEN` 或 `-proxy-token` 注入 |
| `default_client_id` / `client_id_rules` | 目标 host（精确、`*.后缀`、CIDR）与可选路径前缀到区域 client ID 的映射，按顺序匹配 |
| `bypass_hosts` | 跳过 MITM、走 SOCKS5 透传的 host 模式 |
| `mitm` | `false` 时所有 TLS 均走 SOCKS5；此时无需 CA |
| `ca_file` / `ca_key_file` | 自签 MITM CA 的 PEM 证书与私钥；`IsCA` 必须为 true |
| `auto_ca` / `ca_mirror_file` | 未提供 CA 时自动生成 ECDSA P-256 自签 CA，并把公钥证书写入 `ca_mirror_file` 供信任注入（开发与测试用） |
| `max_concurrent` | agent 并发连接上限，0 表示不限；默认 1024 |
| `response_header_timeout` / `dial_timeout` | 响应头超时与到 server 的拨号超时，默认 `120s` / `10s`；不设整体请求超时以保证 SSE/WS 长连接 |

`Rdgw-Client-Id` 需为 1–128 字节、无空白/控制字符及 `/ \ ? #`，与 server 校验及 SOCKS5 用户名上限一致。

## 显式代理模式（快速验证）

```bash
./rdgw-agent -config agent.json -mode proxy -listen 127.0.0.1:18080
export HTTP_PROXY=http://127.0.0.1:18080 HTTPS_PROXY=http://127.0.0.1:18080
curl https://internal.example.com/api/status
```

显式代理下，HTTPS/WSS 通过 `CONNECT` 获取目标域名；明文 HTTP/WS/SSE 直接改写为三头路由请求。该模式需应用遵循标准代理环境变量，无法覆盖不使用代理变量的客户端。

## Kubernetes 透明拦截部署

### 1. 注入 MITM CA 信任

用 cert-manager 生成自签 CA（私钥放 agent Secret，公钥证书放信任源 Secret），再由 trust-manager 分发给需要代理的命名空间：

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

业务容器挂载生成的 `rdgw-agent-ca` ConfigMap；不同运行时读取信任库的位置不同，需按需补环境变量：

- 系统 / Go：`/etc/ssl/certs/ca-certificates.crt`，Go 可设 `SSL_CERT_FILE`
- Java：`trust-manager` 的 `additionalFormats.jks` 生成 trustStore，设 `JAVA_TOOL_OPTIONS=-Djavax.net.ssl.trustStore=...`
- Node.js：`NODE_EXTRA_CA_CERTS`
- Python certifi：`REQUESTS_CA_BUNDLE` / `SSL_CERT_FILE`

### 2. Pod 内 InitContainer 设置 iptables 重定向

为 agent 容器设置固定 `runAsUser: 10001`，使 InitContainer 可以按 UID 排除 agent 自身出站，避免回环；同时排除本地集群网段（Pod CIDR 与 Service CIDR）、rdgw server 地址、loopback 与云元数据地址。这样数据库、Kafka、MQ 等集群内依赖按本地网段直连，只有访问其他 rdgw client 内网（非本地网段）的流量才进入 agent：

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
        iptables -t nat -A OUTPUT -p tcp -j RDGW_AGENT
        iptables -t nat -A RDGW_AGENT -m owner --uid-owner 10001 -j RETURN
        iptables -t nat -A RDGW_AGENT -d 127.0.0.0/8 -j RETURN
        iptables -t nat -A RDGW_AGENT -d 169.254.169.254/32 -j RETURN
        iptables -t nat -A RDGW_AGENT -d 10.233.0.0/16 -j RETURN
        iptables -t nat -A RDGW_AGENT -d 10.96.0.0/12 -j RETURN
        iptables -t nat -A RDGW_AGENT -d 10.0.0.10/32 -j RETURN
        iptables -t nat -A RDGW_AGENT -p tcp -j REDIRECT --to-ports 18080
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
    volumeMounts:
      - name: agent-config
        mountPath: /etc/rdgw-agent
```

要点：

- Pod 内容器共享 network namespace，因此一条 OUTPUT 规则即可覆盖同 Pod 所有业务容器的出站 TCP。
- `10.233.0.0/16` 与 `10.96.0.0/12` 分别示例 Pod CIDR 与 Service ClusterIP CIDR，需替换为实际集群网段（Headless Service 解析为 Pod IP，由 Pod CIDR 覆盖；ClusterIP 由 Service CIDR 覆盖）。同时排除两者可避免 kube-proxy 在 `nat/OUTPUT` 先将 ClusterIP DNAT 为 Pod IP 导致按 Service CIDR 匹配失效。集群节点 IP 网段如需直连也应一并 `RETURN`。
- **网段不重叠是前提**：server 侧 K8s 的 Pod/Service CIDR 不得与任何 rdgw client 内网网段重叠，否则访问该 client 的目标 IP 会被本地网段规则放行、无法进入 agent；地址规划阶段应为 server 侧分配独立网段。
- `REDIRECT` 在 Linux 下由 agent 通过 `SO_ORIG_DST` 读取原始目的 IP:Port，避免非 443 端口被误判；非 Linux 平台回退到 `SNI:443`。
- UDP（DNS）、ICMP、Unix domain socket、HTTP/3（QUIC/UDP 443）不受 TCP 重定向影响。
- `PodSecurity restricted` 会禁止 `NET_ADMIN`；此时可改用 Istio CNI / Cilium 在节点侧完成重定向，或只采用显式代理模式。
- 同一 netns 内具备 `CAP_NET_ADMIN` 的容器可自行删除规则，因此不要把 sidecar 拦截当作强安全边界，应配合 `NetworkPolicy` 限制出站。

## pinning、mTLS 与失败处理

- **证书锁定（SSL Pinning）**：动态签发的叶子证书无法通过应用内的公钥指纹校验。把对应域名加入 `bypass_hosts`（支持 `*.suffix` 与 CIDR），agent 将走 SOCKS5 透传，真实证书原样返回，pin 校验通过。自建应用也可把 pin 改为 agent CA 的 SPKI SHA-256 哈希（Android `network_security_config.xml` 中 `<certificates src="@raw/agent_ca" overridePins="true"/>` 可仅对该 CA 跳过 pinning）。
- **mTLS / 通用 TCP / SSH**：加入 `bypass_hosts` 走 SOCKS5 透传。
- **灰度建议**：先全量 bypass，逐个把无 TLS 失败日志的域名切到 MITM + 三头路由，以复用 `http.Transport` 连接池。

## 并发与性能

- MITM 叶子证书按 host 缓存，避免每次握手重新签发密钥；高并发下应调大 server 的 `-http-proxy-limit`（默认 256）与 `-socks5-limit`（默认 32，0 为不限）。
- SOCKS5 无连接复用、每条连接常驻两个转发 goroutine，且长连接持续占用 `-socks5-limit` 名额；该上限应按「同时在线连接数」而非 QPS 估算。
- 单个 rdgw client 与某个 server 实例之间复用一条 WS 隧道，所有虚拟连接共享该 TCP 连接；高并发场景应按区域部署多个 server 实例、让 client 分别接入，agent 侧按目标分发到不同 `server_addr`（当前配置文件为单 server 地址，多实例分发需在部署层用多个 Pod/配置分片实现）。
- SSE 依赖响应逐块 flush；若 SSE 心跳间隔较长，需调大 server 的 `-http-idle-timeout`（默认 60s）或设为 0。WS 的 `101 Switching Protocols` 不受响应体空闲超时影响。

## 安全注意事项

- `X-Proxy-Token` 与 MITM CA 私钥属于高敏感凭据，应只存于 K8s Secret；持有 CA 私钥可解密所有信任该 CA 的 Pod 流量。
- CA 信任注入范围建议通过 `namespaceSelector` 限制到需要代理的命名空间。
- rdgw server 的 `-proxy-listen` 与 `-socks5-listen` 应仅对 Pod 侧内网开放，`/connect` 才暴露公网，并启用 `-client-auth-file` 与 `-proxy-auth-file`。
- agent 不会记录 `X-Proxy-Token`、`Authorization`、`Cookie` 等敏感头。

## 测试

```bash
cd agent
go vet ./...
go test -race -count=1 ./...
```

测试内嵌了一个模拟 rdgw 三头路由与 SOCKS5 入口的 fake server，覆盖头注入与防伪造、HTTPS 动态签发 MITM、证书锁定 bypass 走 SOCKS5、WS/WSS 升级、SSE 流式转发以及透明模式明文/TLS 识别。
