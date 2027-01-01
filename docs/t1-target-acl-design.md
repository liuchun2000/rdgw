# T1 客户端侧目标访问控制（最小权限）详细设计

仅中文 | 总览见 [todo.zh.md](./todo.zh.md) | 适用场景见 [usecases.zh.md](./usecases.zh.md) / [usecases.md](./usecases.md)

## 1. 定位与口径

T1 解决一个问题：**限制单个 rdgw client 允许被拨号访问的目标集合**，使持有 caller token 的一方无法借该 client 访问其网络内任意可达地址。这是客户环境敢装 client、私有化交付、跨组织互联与固定出口 IP 收敛滥用的前提。

职责划分：

| 层 | 角色 | 配置来源 | 是否必需 |
| --- | --- | --- | --- |
| client | **唯一强制执行点**，裁决所有经隧道的虚拟连接 | 本地 `-target-allowlist-file`，SIGHUP 热加载 | 必需 |
| server | 可选快速失败，在发出 Connect 帧前先拒绝 | 同策略的 `clientKey → Policy` 副本，SIGHUP 热加载 | 可选优化 |
| agent | **不改**：不做目标 ACL、不拉取策略 | — | 不涉及 |

**关于 agent 的本地直连**：`direct_without_client_id` 使未带合法 `Rdgw-Client-Id` 的应用流量按 `SO_ORIG_DST` 直连原始目的（`agent/transparent.go:217-242`），用于访问同 Pod/同集群的其他应用、数据库、MQ 等本地服务。这是功能完整的必要一环，**不是安全缺陷或 ACL 绕过口**。它访问的是 agent 所在网络的目标，根本不经过 server 与 client，不在 client ACL 的管辖范围内，本方案保持其行为完全不变；本地直连的访问边界由调用方侧 K8s `NetworkPolicy` / 安全组承担。

## 2. 现状依据

| 位置 | 现状 |
| --- | --- |
| `client.go:16` | `type ConnectAuthorizer func(proto, address string) bool` 已导出 |
| `client.go:91,121` | `ConnectToProxyWithDialer` 支持注入 `localDialer`，`NewClientSessionWithDialer` 接收 authorizer |
| `session_serve.go:54-65` | `clientConnect` 在 `clientDial` 之前执行 `s.auth(message.proto, message.address)`，参数为 `tcp` 与 `host:port` |
| `message.go:36,143-190` | `Connect` 帧解析 `proto/address`，总长上限 266 字节 |
| `connection.go:172-180` | `writeErr` 用 `newErrorMessage(connID, err)` 与 `SendErrorTimeout`（5s）向对端发送单条连接错误 |
| `client_dialer.go:11-28` | `clientDial` 用 `net.Dialer` 按 `message.proto, message.address` 拨号，1 分钟超时 |
| `client/main.go:48` | 示例将 authorizer 硬编码为 `func(string, string) bool { return true }` |
| `server/main.go:404-475` | `resolveProxyTarget` 已产出 `proxyTarget{clientKey, scheme, hostAuthority}` |
| `server/rawtcp.go:202-208` | `handleSocks5` 已拿到 `clientKey` 与 `targetAddr` 后才调用 `server.Dialer(clientKey)` |
| `server/main.go:63,906-916` | `authStore.reload` + SIGHUP 原子快照热加载模式 |
| `agent/config.go:254-305` | `parseHostPattern` / `matchHostPattern` 已实现精确主机、`*.suffix`、CIDR 匹配语义（仅作语义参考） |

所有经隧道路径（HTTP 三头路由、路径格式、SOCKS5、agent CONNECT、agent `bypass_hosts` 走 SOCKS5 的分支）最终都会向 client 发送 `Connect` 帧，因此 client 侧 `ConnectAuthorizer` 是全部经隧道流量的统一最终执行点。

## 3. 核心设计

### 3.1 策略模型与配置格式

`targetacl.go`（根模块）提供 `TargetACL`、`LoadTargetACL`/`ParseTargetACL`、`Allow(proto, address)`、`AllowResolved(proto, host, ip, port)` 与 `Dial(ctx, proto, address)`。主机匹配语义沿用 `agent/config.go` 的 `parseHostPattern`（精确主机、`*.suffix`、CIDR，忽略地址中的可选端口），端口由 `ports` 单独约束，未填表示不限制。

```json
{
  "targets": [
    {"hosts": ["*.api.internal", "10.20.0.0/16"], "ports": [80, 443, "8000-8999"]},
    {"hosts": ["db.prod.internal"], "ports": [3306]}
  ]
}
```

- `proto` 当前仅支持 `tcp`；非 `tcp` 一律拒绝。
- 参数未配置时全放行且不注入 `LocalDialer`，保持原有的 `net.Dialer` 拨号路径与 SIGHUP 行为不变；显式配置 `"targets": []` 表示全拒绝（fail closed）。
- 文件读取或规则解析失败时启动即失败，不把非法规则带入运行期。

**裁决语义**：域名规则（精确 / `*.suffix`）与 CIDR 规则之间取并集（OR），CIDR 匹配的是**解析后的目标 IP**而非域名字符串：

| 目标形式 | 裁决时机 | 判定 |
| --- | --- | --- |
| 字面 IP | `ConnectAuthorizer` 阶段 | 按精确主机 / CIDR 规则匹配，未命中即拒绝 |
| 域名 | `ConnectAuthorizer` 阶段先查域名规则；未命中则在 `localDialer` 解析后按 IP 查 CIDR 规则 | 域名命中精确/后缀规则，或解析 IP 命中 CIDR 规则，即允许；两者都不命中则拒绝且不拨号 |

因此不在名单的公网域名，若其解析 IP 也不命中任何 CIDR 规则，则被拒绝；若命中 CIDR 规则（例如 `105.20.0.0/16` 且域名解析到 `105.20.X.Y`），则允许——CIDR 授权的是 IP 网段，不校验域名身份。如需「域名与 IP 同时限定」的 AND 约束，应扩展规则支持独立的 `cidrs` 字段，而不是把 CIDR 放进 `hosts`。

**已确认的特殊场景**（均按上述 OR 语义执行）：

| 场景 | 结果 | 说明 |
| --- | --- | --- |
| 域名在白名单（如 `*.svc.internal`），解析出的 IP 段不在任何 CIDR 白名单 | **允许访问** | 域名规则表达对该域名 DNS 的信任，不要求解析 IP 命中 CIDR；仍受端口约束 |
| 域名不在白名单，但解析出的 IP 命中 CIDR 白名单（如 `105.20.0.0/16` 与 `105.20.X.Y`） | **允许访问** | CIDR 按解析后的 IP 匹配，授权的是 IP 网段，不校验域名身份 |
| 内网域名与公网域名 | **均支持配置** | 精确主机、`*.suffix`、CIDR 对两类域名与字面 IP 一视同仁；DNS 在 client 所在网络解析 |
| 域名不在白名单，解析 IP 也不命中任何 CIDR 白名单 | **拒绝访问** | 不发起本地出站连接，且不影响所在 WebSocket 隧道 |

**配置示例**：

```json
{
  "targets": [
    {
      "hosts": ["api.prod.internal", "*.svc.internal", "10.20.0.0/16", "fd00:10::/64"],
      "ports": [80, 443, "8000-8999"]
    },
    {
      "hosts": ["db.prod.internal"],
      "ports": [3306]
    }
  ]
}
```

启动方式：

```bash
./client \
  -connect "wss://rdgw.example.com/connect" \
  -id "region-a" \
  -token-file /etc/rdgw/client.token \
  -target-allowlist-file /etc/rdgw/target-allowlist.json \
  -target-dial-log
```

未传 `-target-allowlist-file` 时全放行，与现有行为完全一致；显式配置 `{"targets": []}` 表示全拒绝。K8s 中通过 ConfigMap 挂载并在更新后向 client 进程发 `SIGHUP` 热加载（不要使用 `subPath` 挂载，否则 ConfigMap 更新不会同步到文件）。

### 3.2 拒绝语义：按 connID 回 Error 帧（必要库级修复）

若 `s.auth` 返回 false 时直接返回会话错误，该错误会冒泡到 `session.go:285-287` 的 `Serve`，**返回 500 并关闭整条 WebSocket 隧道**；一次对非白名单目标的请求就会切断该 client 上所有在线虚拟连接并触发重连。

`clientConnect` 因此只拒绝单条虚拟连接，不注册连接、不拨号、不返回会话错误：

```go
if s.auth == nil || !s.auth(message.proto, message.address) {
    msg := newErrorMessage(message.connID, errors.New("connect not allowed"))
    _, _ = s.writeMessage(time.Now().Add(SendErrorTimeout), msg)
    return nil
}
```

与 `connection.go:172-180` 的 `writeErr` 语义一致：server 侧收到该 connID 的 Error 后只关闭对应虚拟连接，调用方读到明确错误，隧道保持存活。该行为同时适用于 `auth == nil` 的拒绝场景，已由 `TestSession_clientConnectDeniedKeepsSessionAlive` 覆盖。

### 3.3 DNS 重绑定防护（IP 二次校验）

authorizer 只看到 `host:port` 字符串，而 `clientDial` 会用 `net.Dialer` 再次解析域名。若白名单包含域名后缀，存在解析结果漂移到白名单外 IP 的风险。

`ConnectOpts.LocalDialer` 已在 `ClientConnectWithOpts` 中透传给 `ConnectToProxyWithDialer`（向后兼容，不改现有函数签名）。`client/main.go` 注入的 `localDialer` 在 client 侧解析 `host:port` 一次并直接用该 IP 拨号，避免在 authorizer 校验后由 `net.Dialer` 二次解析漂移的 TOCTOU 问题。其中：

- 域名已命中精确/后缀规则时，视为该域名 DNS 受信任，不再要求解析 IP 命中 CIDR，解析后直接拨号（仍受端口约束）。
- 域名未命中域名规则时，authorizer **不立即拒绝**，把裁决推迟到 `localDialer`：用 `AllowResolved` 按解析出的 IP 匹配 CIDR 规则，命中才拨号，否则拒绝且不产生出站连接。这样 CIDR 规则对域名目标同样生效。

`localDialer` 仅解析一次并使用该 IP 拨号，因此策略校验与本地拨号使用同一份解析结果。

### 3.4 热加载与生效范围

参照 `server/main.go:63` `authStore.reload` 的原子快照模式：

1. ConfigMap/Secret 更新 → kubelet 原子替换挂载文件（不要用 `subPath`）；
2. 向 client 进程发 `SIGHUP` → 重新读取并解析策略；
3. 校验通过后用 `atomic.Pointer[Policy]` 原子替换快照；解析失败记错误日志并**保留旧快照**，避免误全开或误全拒；
4. Authorizer 闭包在每次回调时读取当前快照，**不得把旧 Policy 捕获成不可变值**。

生效范围仅限**新发起的 Connect 请求**，不回溯切断已建立的虚拟连接。若要求撤销目标访问时立即断开存量连接，需额外遍历 `Session.conns` 主动关闭，属于增强项，首版不做。

### 3.5 server 侧可选快速失败

server 在发 Connect 帧之前已同时知道 `clientKey` 与目标地址，因此可挂一份 `clientKey → Policy` 映射做快速失败：

- **HTTP 入口**（`server/main.go` `dispatch`）：在 `authorizeProxyRequest` 之后、`resolveProxyTarget` 得到 `target` 之后、`tryAcquire` 之前校验 `target.clientKey` 与 `target.hostAuthority`，拒绝返回 403，不占用并发槽位、不发 Connect 帧。
- **SOCKS5 入口**（`server/rawtcp.go:202-208`）：在解析出 `targetAddr` 之后、`server.Dialer(clientKey)` 之前校验，拒绝时回 SOCKS5 连接拒绝码，不发 Connect 帧、不占虚拟连接（此时已占用 SOCKS5 握手槽位，随后即释放）。
- **策略源**：与 client 读同一份共享策略源（按 clientKey 分组的 ConfigMap），随现有 SIGHUP 路径热加载。**server 侧没有某 client 的策略条目时直接放行**，由 client 侧强制裁决，避免 server 配置缺失造成误拒。
- client 侧 `ConnectAuthorizer` 始终保留，覆盖 server 未启用快速失败或外部程序直接消费库 API 的场景。

## 4. 明确排除的方案

| 方案 | 不采纳的原因 |
| --- | --- |
| agent 侧配目标 ACL / 从 server 定时拉取所有 client 的 ACL | server 不持有 client ACL，需新增上报与下发控制面；把各客户内网目标清单下发到每个调用方 Pod 会造成信息泄露；定时拉取存在陈旧窗口，旧策略误拒合法请求是实际伤害；收益仅为省一次到 server 的往返 |
| 关闭 `direct_without_client_id` 或在 agent 侧拦截直连 | 会破坏应用访问本地 DB/MQ/其他服务的能力，属于必要功能 |
| 让 client 上报 ACL 给 server | 引入「被攻陷 client 上报放宽策略」的信任问题，以及 HA 对等节点间的策略同步问题 |
| 要求 agent 与 client 共享 Go 包 | `agent/go.mod` 是独立 module 且无根模块依赖，抽象共享包会耦合两者的发布周期；T1 已收敛到根模块单侧实现，无需共享 |

## 5. 改动清单

| 文件 | 改动 | 状态 |
| --- | --- | --- |
| `targetacl.go`（新增） | `TargetACL`、`LoadTargetACL`/`ParseTargetACL`、`Allow`、`AllowResolved`、`Dial`；主机与端口匹配 | 已实现 |
| `targetacl_test.go`（新增） | 规则解析、匹配、拒绝与重载单元测试 | 已实现 |
| `session_serve.go` | `clientConnect` 拒绝按 connID 回 Error 帧，保持隧道 | 已实现 |
| `client.go` | `ConnectOpts` 增加 `LocalDialer Dialer` 并在 `ClientConnectWithOpts` 透传 | 已实现 |
| `client/main.go`、`client/main_test.go` | 新增 `-target-allowlist-file`、`-target-dial-log`；替换 `return true`；注入 `localDialer`；SIGHUP 热加载与进程级测试 | 已实现 |
| `client_test.go`、`session_serve_test.go` | `LocalDialer` 透传与拒绝不断隧道的回归测试 | 已实现 |
| `README.md` | 补充 client 参数、热加载与限制说明 | 已实现 |
| `server/main.go`、`server/rawtcp.go`（可选，第二步） | 共享策略的 `clientKey → Policy` 快照与 HTTP/SOCKS5 快速失败，纳入 SIGHUP reload | 未实施 |

开发阶段注释只描述当前结构与关键决策原因，不体现变更过程。

## 6. 测试与验收

**单元测试**：精确主机、`*.suffix`（含裸域）、CIDR、IPv6 方括号、大小写归一化、端口区间、空数组 fail closed、非法规则启动失败、热加载成功与失败保留旧快照、`AllowResolved` IP 校验；域名命中后缀规则但解析 IP 不在 CIDR 白名单应允许，域名未命中域名规则但解析 IP 命中 CIDR 应允许、解析 IP 不命中 CIDR 应拒绝；`Dial` 决策分类（全拒绝 / 全拨号失败 / 混合顺序 / 空解析结果）的日志类别与返回错误优先级。

**集成测试**：
1. 配置白名单后，非白名单目标在 client 侧被拒绝且不产生任何本地出站连接，调用方得到明确错误。
2. **拒绝一次后隧道不重连**：同一条隧道上先请求被拒目标，再请求允许目标，后者成功；WS 连接未被关闭。
3. 未配置 `-target-allowlist-file` 时行为与当前完全一致。
4. 经隧道的 HTTP 路径格式、HTTP 三头路由、SOCKS5、agent CONNECT、agent `bypass_hosts` 策略一致。
5. agent 本地直连（应用不带 `Rdgw-Client-Id`）在白名单启用后仍可正常访问本地目标，行为不变。
6. 并发大量拒绝无 goroutine 泄漏；`TargetACL.Dial` 解析一次并直接用该 IP 拨号，避免二次解析漂移。

**回归**：根与 agent 模块 `go vet`、`make test`（`-race`）。

## 7. 风险与边界

- **不保护本地直连**：client ACL 只覆盖经隧道进入 client 网络的流量；agent 本地直连由调用方侧 NetworkPolicy / 安全组约束。
- **网络互通部署的隔离边界**：若 agent 与 client 所在网络本身路由互通，本地直连与隧道流量在目标可达性上会重叠；按调用方侧 NetworkPolicy / 安全组明确 Pod 可直连的本地网段，即可保持「本地直连」与「client ACL 约束的隧道访问」两条路径的职责清晰。
- **存量连接**：策略收紧不切断已建立的连接，需等待应用重连或主动重启会话。
- **可观测性**：`-target-dial-log` 仅记录 `proto/address/result`（`deny` 或 `dial_error`）及必要的被拒 IP 或错误摘要，不记录请求路径、查询串与凭据，对齐 README 的隐私约定。策略拒绝与拨号失败分别在决策点记录、不共用错误槽位；`ErrTargetNotAllowed` 仅表示所有候选 IP 均被策略拒绝、未发起任何拨号，混合场景返回拨号错误并附被拒 IP 列表。可选增加 `target_acl_denied_total` 指标。

## 8. 实施顺序

1. 三步核心改造：`targetacl` + `session_serve.go` 按 connID 拒绝 + `client/main.go` 暴露配置（含 SIGHUP 热加载与 IP 二次校验）。
2. 集成验收通过后，按 metrics 观察被拒流量；若拒绝开销成为瓶颈，再补 server 侧同策略快速失败。
3. 与 T2（调用方身份与按 client 授权）、T8（审计日志）组合形成完整的最小权限闭环：谁、能通过哪个 client、访问哪些目标。

## 相关文档

- [todo.zh.md](./todo.zh.md)：改造项总览与优先级
- [usecases.zh.md](./usecases.zh.md) / [usecases.md](./usecases.md)：无需项目自身代码改造的场景清单
- [proxy-sso-auth-design.md](./proxy-sso-auth-design.md)：OIDC/JWT 与授权映射详细设计稿
- [p0-p1-landing-plan.md](./p0-p1-landing-plan.md)：P0/P1 场景部署与验收方案
