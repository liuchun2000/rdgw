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

### Docker 镜像

```bash
cd agent
docker build -t your-registry/rdgw-agent:latest .
```

`Dockerfile` 采用多阶段静态编译，默认以 `golang:1.27.5-alpine3.25` 作为构建与运行基础镜像（本地已有该镜像时可离线构建）；如需更小的运行镜像，可加 `--build-arg RUNTIME_IMAGE=gcr.io/distroless/static-debian12:nonroot`。容器以 UID 10001 运行（与 InitContainer 的 `--uid-owner 10001` 排除规则一致）。iptables 重定向仍由 InitContainer（`alpine:3.20`）在 Pod 启动阶段完成，agent 容器无需 `NET_ADMIN`：

```bash
docker run --rm -p 18080:18080 \
  -v "$PWD/agent.json:/etc/rdgw-agent/agent.json:ro" \
  -e RDGW_PROXY_TOKEN \
  your-registry/rdgw-agent:latest \
  -config /etc/rdgw-agent/agent.json
```

配置文件示例（可用 kebab-case 命令行参数如 `-server-addr` 覆盖对应的 snake_case JSON 字段如 `server_addr`）：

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

| 字段 | 说明 |
|---|---|
| `listen` | agent 监听地址；`proxy` 模式为 HTTP 代理端口，`transparent` 模式为 iptables REDIRECT 目标端口 |
| `mode` | `proxy`（配合 `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY` 显式代理）或 `transparent`（透明拦截） |
| `server_addr` | rdgw server 明文 HTTP 代理入口地址（`-proxy-listen`） |
| `socks5_addr` | rdgw server SOCKS5 地址（`-socks5-listen`），用于 bypass 与 CONNECT 明文隧道 |
| `proxy_token` | 调用方 token（1–128 字节，与 SOCKS5 密码上限一致）；K8s 中推荐通过环境变量 `RDGW_PROXY_TOKEN` 或 `-proxy-token` 注入 |
| `default_client_id` / `client_id_rules` | 可选的静态兜底 client ID（按 host 精确/`*.后缀`/CIDR 与可选路径前缀顺序匹配），用于解密前、CONNECT、`bypass_hosts`/SOCKS5 路径以及应用未带请求头时；推荐的应用头驱动配置可完全省略 |
| `trust_client_id_header` | 为 `true` 时优先采用应用请求中的单个合法 `Rdgw-Client-Id`，静态规则只作回退；重复或非法值直接拒绝，不静默替换 |
| `direct_without_client_id` | 仅透明模式：未带合法 client ID 或流量非 HTTP 时，按 `SO_ORIG_DST` 直连原始目的，而不是返回 502/关闭连接 |
| `bypass_hosts` | 跳过 MITM 的 host 模式；配了静态 client ID 时走 SOCKS5 透传，否则直连原始目的 |
| `mitm` | `false` 时所有 TLS 均走 SOCKS5；此时无需 CA |
| `ca_file` / `ca_key_file` | 自签 MITM CA 的 PEM 证书与私钥；`IsCA` 必须为 true |
| `auto_ca` / `ca_mirror_file` | 未提供 CA 时自动生成 ECDSA P-256 自签 CA，并把公钥证书写入 `ca_mirror_file` 供信任注入（开发与测试用） |
| `max_concurrent` | agent 并发连接上限，0 表示不限；默认 1024 |
| `response_header_timeout` / `dial_timeout` | 响应头超时与到 server 的拨号超时，默认 `120s` / `10s`；不设整体请求超时以保证 SSE/WS 长连接 |

`Rdgw-Client-Id` 需为 1–128 字节、无空白/控制字符及 `/ \ ? #`，与 server 校验及 SOCKS5 用户名上限一致。

### 路由语义（透明模式）

按上面的配置，已有应用通过 `Rdgw-Client-Id` 按请求指定目标区域，`default_client_id` 与 `client_id_rules` 均可完全省略：

- 带合法 `Rdgw-Client-Id` 的请求经 rdgw 转发；HTTPS/WSS/SSE 先由 agent 用注入的 CA 终止 TLS，读到解密后的头再按 `Rdgw-Scheme: https|wss` 转发。
- 不带合法 client ID 的请求（以及数据库、MQ 等非 HTTP 字节流）按 `SO_ORIG_DST` 直连原始目的，不经 rdgw；解密后的 HTTPS 会向真实目标重新发起 TLS，因此 agent 需信任目标证书且请求需要带 SNI。
- CONNECT、`bypass_hosts`、`mitm: false` 拿不到应用头，未配静态 `default_client_id`/`client_id_rules` 时同样直接 TCP 连原始目的（不走 SOCKS5）；显式 `proxy` 模式仍要求配置静态 client ID 规则。
- 若同时保留 `default_client_id` / `client_id_rules`，它们只在应用未带头时作为回退，并为解密前、CONNECT 与 SOCKS5 路径提供静态 client ID。
- 该兜底依赖 Linux iptables `REDIRECT` 的 `SO_ORIG_DST`，且 agent 自身出站仍需按 UID 排除以防回环。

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

若集群未部署 cert-manager / trust-manager，InitContainer 会合并 CA bundle 并通过覆盖挂载让业务容器默认信任，见第 2 节示例与第 3 节说明。

### 2. Pod 内 InitContainer 设置 iptables 重定向与 CA bundle

为 agent 容器设置固定 `runAsUser: 10001`，使 InitContainer 可以按 UID 排除 agent 自身出站，避免回环；同时排除本地集群网段（Pod CIDR 与 Service CIDR）、rdgw server 地址、loopback 与云元数据地址。这样数据库、Kafka、MQ 等集群内依赖按本地网段直连，只有访问其他 rdgw client 内网（非本地网段）的流量才进入 agent。

`/etc/rdgw-agent/agent.json` 需要由前面「构建与配置」中的 JSON 示例按实际环境（server 地址、CA 路径以及可选的静态/bypass 规则）保存为 `agent.json` 后，用 ConfigMap 挂载进来；`proxy_token` 不要写进 ConfigMap，按如下方式通过 Secret 注入环境变量。InitContainer 同时会把 agent MITM CA 合并成 bundle 写入共享 `emptyDir`，供业务容器挂载；这要求使用固定的 `ca_file` / `ca_key_file`（不能用 `auto_ca`），并把 CA Secret 挂给 agent 容器、把对应的公钥证书挂给 InitContainer：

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
        # Linux <4.18 下 iptables-nft 需注册 PREROUTING/POSTROUTING NAT 钩子，
        # 以完成 OUTPUT REDIRECT 的回包 NAT 绑定；RETURN 不改变流量。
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
    # 使用独立信任库的运行时可指向同一 bundle：
    # env:
    #   - name: NODE_EXTRA_CA_CERTS       # Node.js
    #     value: /etc/ssl/certs/ca-certificates.crt
    #   - name: REQUESTS_CA_BUNDLE        # Python requests / certifi
    #     value: /etc/ssl/certs/ca-certificates.crt
    #   - name: SSL_CERT_FILE             # Go / 基于 OpenSSL 的客户端
    #     value: /etc/ssl/certs/ca-certificates.crt
volumes:
  - name: agent-config
    configMap:
      name: rdgw-agent-config
  - name: agent-ca
    secret:
      secretName: rdgw-agent-ca   # 含 ca.crt 与 ca.key，对应 agent.json 中的 ca_file / ca_key_file
  - name: agent-ca-public
    secret:
      secretName: rdgw-agent-ca-public   # 含 ca.crt，与 rdgw-agent-ca 中的公钥证书一致
  - name: ca-bundle
    emptyDir: {}
```

要点：

- Pod 内容器共享 network namespace，因此一条 OUTPUT 规则即可覆盖同 Pod 所有业务容器的出站 TCP。
- `10.233.0.0/16` 与 `10.96.0.0/12` 分别示例 Pod CIDR 与 Service ClusterIP CIDR，需替换为实际集群网段（Headless Service 解析为 Pod IP，由 Pod CIDR 覆盖；ClusterIP 由 Service CIDR 覆盖）。同时排除两者可避免 kube-proxy 在 `nat/OUTPUT` 先将 ClusterIP DNAT 为 Pod IP 导致按 Service CIDR 匹配失效。集群节点 IP 网段如需直连也应一并 `RETURN`。
- **网段不重叠是前提**：server 侧 agent 集群的 Pod CIDR、Service CIDR、节点网段（以及 `RETURN` 列表中的 metadata 等排除项）不得与任何需要通过隧道访问的 client 内部目标网段重叠。iptables 在 `OUTPUT` 链按目的 IP 匹配，先于域名、SNI 和 `Rdgw-Client-Id` 判定；命中 `RETURN` 的流量不会进入 agent，因此这类访问会被当作本地流量送到本地集群或直接不可达，而不是走隧道。该约束与 client 侧是否为 K8s 无关（client 使用默认 K8s 网段反而是最常见冲突场景）；地址规划阶段应为 server 侧分配独立网段。发生重叠时需更换 server 侧网段，或对该部分目标改用显式代理 / SOCKS5 绕开 iptables 的 IP 匹配。
- `REDIRECT` 在 Linux 下由 agent 通过 `SO_ORIG_DST` 读取原始目的 IP:Port，避免非 443 端口被误判；非 Linux 平台回退到 `SNI:443`。
- Linux <4.18 内核使用 `iptables-nft` 时，需要注册空的 `PREROUTING`/`POSTROUTING` NAT 钩子，否则 `OUTPUT` 的 `REDIRECT` 虽命中规则但 TCP 握手会超时；这两条 `RETURN` 不改变流量，且不需要调整 `ip_forward`、`route_localnet` 或 `rp_filter`，也不需要特权 initContainer。同一 netns 内不要混用 `iptables-legacy` 与 `iptables-nft` 的 NAT 规则：4.18 前内核无法同时注册两套 NAT 钩子。
- UDP（DNS）、ICMP、Unix domain socket、HTTP/3（QUIC/UDP 443）不受 TCP 重定向影响。
- `PodSecurity restricted` 会禁止 `NET_ADMIN`；此时可改用 Istio CNI / Cilium 在节点侧完成重定向，或只采用显式代理模式。
- 同一 netns 内具备 `CAP_NET_ADMIN` 的容器可自行删除规则，因此不要把 sidecar 拦截当作强安全边界，应配合 `NetworkPolicy` 限制出站。
- InitContainer 在 iptables 规则之后追加 CA 合并命令，并把结果写入共享的 `ca-bundle` 卷；信任库细节与注意事项见第 3 节。

### 3. InitContainer 证书注入说明（不依赖 trust-manager）

第 2 节示例中，InitContainer 用 `alpine:3.20` 的系统 CA 与 `/rdgw-ca/ca.crt` 合并生成 `/ca-bundle/ca-certificates.crt`，业务容器通过 `subPath` 将其覆盖挂载到 `/etc/ssl/certs/ca-certificates.crt`。curl/OpenSSL 等默认从该文件加载信任锚点，因此业务容器内所有进程默认信任 agent 的 MITM CA，访问 `https://...` 时无需 `--cacert` 或 `CURL_CA_BUNDLE`/`SSL_CERT_FILE` 等环境变量；只覆盖这一个文件，不影响 `/etc/ssl/certs` 下的哈希链接。

要点：

- InitContainer 与业务容器不共享 rootfs，必须在 InitContainer 中把合并结果写到共享 `emptyDir`，再由业务容器挂载；直接在 InitContainer 里改 `/etc/ssl/certs/ca-certificates.crt` 对业务容器无效。
- InitContainer 先于 agent 启动，此时 `auto_ca` 的 `ca_mirror_file` 尚未生成，因此该方案必须使用固定的 `ca_file` / `ca_key_file`，并把同一 CA 的公钥证书挂给 InitContainer；`auto_ca` 每次启动都会重建 CA，会导致已注入的信任失效。
- bundle 中的系统 CA 来自 InitContainer 镜像（`alpine:3.20`）；业务镜像若自带额外企业根证书，需一并合入 `cat` 命令。Java/Node.js/Python 等运行时仍按各自的信任库读取，必要时配合 `JAVA_TOOL_OPTIONS` / `NODE_EXTRA_CA_CERTS` / `REQUESTS_CA_BUNDLE`。
- agent 容器同样挂载 `ca-bundle` 卷，并通过 `SSL_CERT_FILE` 指向 `/ca-bundle/ca-certificates.crt`，使 Go 在直连原始目的重新发起 TLS 时（`direct_without_client_id` 或解密后的 HTTPS 回退）按该信任库校验证书；若这些直连目标使用内网私有 CA，需一并合入 `cat` 命令。经 rdgw 转发的流量则应在 server 侧配置 `-upstream-ca-file`。
- 该挂载对同一 Pod 内挂载了它的所有业务容器生效；多命名空间大规模部署建议使用第 1 节的 trust-manager Bundle，可自动分发与更新 CA。

## pinning、mTLS 与失败处理

- **证书锁定（SSL Pinning）**：动态签发的叶子证书无法通过应用内的公钥指纹校验。把对应域名加入 `bypass_hosts`（支持 `*.suffix` 与 CIDR），agent 跳过 MITM，真实证书原样返回，pin 校验通过；配了静态 `default_client_id`/`client_id_rules` 时走 SOCKS5 透传，未配时直连原始目的。自建应用也可把 pin 改为 agent CA 的 SPKI SHA-256 哈希（Android `network_security_config.xml` 中 `<certificates src="@raw/agent_ca" overridePins="true"/>` 可仅对该 CA 跳过 pinning）。
- **mTLS / 通用 TCP / SSH**：加入 `bypass_hosts`；配了静态 client ID 时走 SOCKS5 透传，否则直连原始 TCP 目的。
- **灰度建议**：先全量 bypass，逐个把无 TLS 失败日志的域名切到 MITM + 三头路由，以复用 `http.Transport` 连接池。

## MITM 叶子证书缓存与淘汰

agent 在 TLS 握手时按 SNI（透明模式无 SNI 时按原始目的 host）动态签发叶子证书，有效期 365 天。证书仅缓存在当前 agent 进程内存中，采用有界的 LRU + 空闲 TTL 策略：

| 参数 | 默认值 | 作用 |
| --- | --- | --- |
| 容量上限 | 4096 条 | 超限时按最近最少使用（LRU）淘汰，保证内存有界 |
| 空闲 TTL | 24 小时 | 仅在签发新证书时惰性清理距上次访问超过 24 小时的冷条目，无后台周期任务；持续有流量的域名不会因 TTL 到期被重签 |
| 绝对年龄上限 | 300 天 | 即使一直活跃，也在证书临近 365 天有效期前强制重签一次 |

对使用方的影响：

- 稳定业务域名命中缓存时证书保持不变；缓存未命中、冷条目回收后重访、或达到 300 天绝对年龄时会签发新证书，叶子证书指纹随之变化。
- 不要对 agent 签发的叶子证书做长期指纹 pinning；需要 pinning 时应使用 agent CA 的 SPKI 哈希，或把对应域名加入 `bypass_hosts` 保留端到端证书。
- 随机或伪造 SNI 不会造成无界内存增长，但首次握手仍会产生一次 ECDSA 密钥生成与签名开销；空闲超过 24 小时的冷条目仅在签发新证书时惰性回收，容量达到 4096 条时按 LRU 淘汰。
- 缓存不跨 Pod 或 agent 重启共享：重启后清空并按需重新签发（CA 链不变），多副本各自独立缓存。

上述阈值是当前版本的内置默认值，暂未通过配置项暴露。

## 并发与性能

- MITM 叶子证书缓存与淘汰策略见上一节；高并发下应调大 server 的 `-http-proxy-limit`（默认 256）与 `-socks5-limit`（默认 32，0 为不限）。
- SOCKS5 无连接复用、每条连接常驻两个转发 goroutine，且长连接持续占用 `-socks5-limit` 名额；该上限应按「同时在线连接数」而非 QPS 估算。
- 单个 rdgw client 与某个 server 实例之间复用一条 WS 隧道，所有虚拟连接共享该 TCP 连接；高并发场景应按区域部署多个 server 实例、让 client 分别接入，agent 侧按目标分发到不同 `server_addr`（当前配置文件为单 server 地址，多实例分发需在部署层用多个 Pod/配置分片实现）。
- SSE 依赖响应逐块 flush；若 SSE 心跳间隔较长，需调大 server 的 `-http-idle-timeout`（默认 60s）或设为 0。WS 的 `101 Switching Protocols` 不受响应体空闲超时影响。
- 透明/MITM 模式下 HTTP keep-alive 空闲超过 60s 会关闭连接，MITM TLS 握手超过 15s 会超时；这些内置默认值避免停滞连接长期占用 `max_concurrent` 槽位，当前版本未作为配置项暴露。

## 可观测性

agent 向 stderr 输出结构化 JSON 日志：每个转发的 HTTP 请求记录 `http_proxy` / `http_proxy_failed`（含 `mode`、`method`、`host`、`scheme`、`status`、`duration_ms`），隧道与直连记录 `connect_socks5`、`connect_mitm`、`transparent_socks5`、`transparent_mitm`、`transparent_direct` 等事件；每 60 秒输出一次 `agent stats` 汇总（`http_requests`、`http_failures`、`connect_tunnels`、`socks5_dials`、`mitm_sessions`、`direct_fallback`）。日志不记录 `X-Proxy-Token`、`Authorization`、`Cookie` 以及请求路径与查询串。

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
