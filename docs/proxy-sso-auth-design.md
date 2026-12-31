# Proxy 入口调用方鉴权 + 平台 SSO 集成方案

## 文档信息

| 字段 | 内容 |
| --- | --- |
| 状态 | 方案设计稿，未实施 |
| 日期 | 2026-10-27 |
| 范围 | `/client/...` HTTP/WS 代理入口；SOCKS5 仅预留设计，不随本期实施 |
| 决策 | SSO 形态选定 OIDC/JWT 本地验证（JWKS 验签），SOCKS5 本期不改 |

## 1. 背景与目标

当前代理入口的调用方鉴权是静态 token 模式：配置 `-proxy-auth-file` 后，调用方通过 `X-Proxy-Token` 请求头携带共享 token（`authStore.authorizeProxyToken` 常量时间比较），保护 `/client/...`、SOCKS5 以及同一 listener 上的 `/metrics`；未配置时仅依赖网络边界（`-production` 预检要求必须配置）。该模式无法识别调用方身份，也无法按调用方限制可访问的 client。

本方案在保留现有 token 模式的前提下，新增基于平台 SSO 的认证与授权：

1. **认证**：验证调用方身份（平台 SSO 签发的 JWT）。
2. **授权**：控制调用方可以通过哪些 client 访问内网（不只是"能不能进"，还有"能通过谁访问"）。

鉴权模式（`-proxy-auth-mode`）：

| 模式 | 认证方式 | 说明 |
| --- | --- | --- |
| `token` | `X-Proxy-Token` + `-proxy-auth-file` | 现有行为，默认值 |
| `oidc` | `Authorization: Bearer <JWT>`（§3）+ 可选授权映射（§4） | 本方案新增 |
| `none` | 无 | 仅依赖网络边界，输出告警；`-production` 下拒绝 |

`-proxy-auth-file` 在 `token` 模式下保持现有语义，`oidc` 模式下不使用；`-production` 预检需同步调整：`token` 模式要求 `-proxy-auth-file`，`oidc` 模式要求 `-proxy-oidc-issuer` 与 `-proxy-oidc-audience`，`none` 仍拒绝。

不变项：

- `/connect` 的 client 隧道鉴权（`X-Tunnel-ID`/`X-Tunnel-Token` + authStore）完全不动。
- `/metrics` 与 SOCKS5 本期不接入 SSO：配置了 `-proxy-auth-file` 时继续沿用现有调用方 token 校验，否则依赖内网 listener 保护；`/metrics` 的 SSO 接入为后续可选（见 §7.3）。
- SOCKS5 行为不变，仅预留凭据打通设计（见 §7）。

## 2. 总体架构

```
调用方 ──Authorization: Bearer <JWT>──▶ proxy listener
                                          │
                                          ▼
                                   proxyAuthMiddleware
                                          │ 1. 验签+校验 claim（本地，JWKS 公钥缓存）
                                          │ 2. 授权映射：principal → 允许的 client ID
                                          ▼
                                   /client/{id}/{scheme}/{host}/...（现有 dispatch 不变）
```

中间件挂在 `proxyRouter`（及 single 模式的共用 router）的 `/client/...` handler 外层。**鉴权失败在进入并发槽位（`tryAcquire`）之前拒绝**，不占用 `httpLimit` 资源。`/connect` 路由不经过该中间件。

## 3. 认证层：OIDC/JWT 本地验证

### 3.1 参数

| 新参数 | 说明 | 默认值 |
| --- | --- | --- |
| `-proxy-auth-mode` | `token` / `oidc` / `none`；`token` 为现有 `X-Proxy-Token` 行为，`none` 关闭调用方认证并输出告警（与 client auth 的兼容模式策略对齐） | `token` |
| `-proxy-oidc-issuer` | OIDC issuer URL，启动时请求 `/.well-known/openid-configuration` 发现 `jwks_uri` | 空（oidc 模式必填） |
| `-proxy-oidc-audience` | 期望的 `aud` 值，必填；不匹配拒绝 | 空（oidc 模式必填） |
| `-proxy-authz-file` | 授权映射文件（§4） | 空（仅认证不授权） |

注意：`-proxy-authz-file` 是 OIDC 模式的授权映射文件，与现有的 `-proxy-auth-file`（token 模式的调用方 token 列表）职责不同，README 与参数说明中需同时写清，避免混淆。

### 3.2 校验规则（fail closed）

- 提取 `Authorization: Bearer <token>`，缺失或格式错误返回 `401`，带 `WWW-Authenticate: Bearer` 头。
- 库选型：`github.com/lestrrat-go/jwx/v2`（`jwk.Cache` 提供 JWKS 定时刷新与按需强制刷新）。该依赖当前不在 `go.mod` 中，实施 P1 时需确认引入（新增第三方依赖）。
- **算法白名单**：仅允许 `RS256/RS384/RS512/ES256/ES384/ES512`，显式拒绝 `none` 与 HMAC 系列（防算法混淆攻击）。
- 标准校验：`exp`、`nbf`、`iat`（允许 60s 时钟偏移 leeway）；`iss` 必须等于 `-proxy-oidc-issuer`；`aud` 必须包含 `-proxy-oidc-audience`。
- JWKS 中找不到对应 `kid` 时触发一次限频的强制刷新（应对 SSO 换钥），刷新后仍找不到则拒绝。
- 启动时 JWKS 拉取失败：服务照常启动，但在首个请求前持续重试；拉取成功前所有请求 401（**fail closed**），日志告警。
- 校验通过后将 principal 写入 request context（`proxyAuthPrincipal`），供授权层与日志使用。

### 3.3 浏览器 WebSocket 的已知限制

浏览器 JS 的 `WebSocket` 无法自定义 `Authorization` 头。本期明确范围：**代理调用方是程序（curl、SDK、服务端 WS 客户端），必须能设置请求头**；浏览器场景通过前置网关（已做 SSO 登录并注入头的反代）或后续的短期 ticket 机制解决（§7 预留）。本期不做 query 参数传 token（会进访问日志，明确排除）。

## 4. 授权层：principal → client 映射

### 4.1 文件格式 `-proxy-authz-file`

```json
{
  "claim": "roles",
  "map": {
    "alice@example.com": ["foo", "bar"],
    "ci-runner@example.com": ["foo"],
    "platform-admin": ["*"]
  }
}
```

- `claim`：决定用 JWT 里哪个 claim 的值去匹配 `map` 的键。默认 `sub`；设为 `roles` 等数组 claim 时，任一命中即通过。
- `map` 值为允许的 client ID 列表；`*` 表示全部。
- **默认拒绝**：文件已配置但 principal 无任何命中 → `403`。
- 未配置 `-proxy-authz-file` 时：只要认证通过即可访问任意 client（仅做认证，不做 client 级授权）。
- `*` 是列表元素而非文件级开关，允许"多数人限定、管理员全通"混合。

### 4.2 热加载

`-proxy-authz-file` 纳入现有 SIGHUP reload 路径（与 `-client-auth-file`、`-origin-allowlist-file` 同一批次）：全部解析成功才替换快照，失败保留旧快照。JWT 本身有过期时间，不需要额外吊销机制；紧急吊销依赖 SSO 侧使 token 过期/签发新 JWKS。

### 4.3 转发行为

- 默认**保留** `Authorization` 头转发给上游（部分内网服务自身也接受同一 SSO token，属于有用行为）。
- 新增 `-proxy-strip-auth-header`（默认 `false`）：设为 true 时转发前剥离，防止 SSO token 泄露给非预期的内网目标。文档需写明两者取舍。
- 与现有 `X-Proxy-Token` 的处理对照：`applyRewrite` 会无条件剥离 `X-Proxy-Token`，而 `Authorization` 默认保留，二者策略不同，属有意设计。

## 5. 错误响应与可观测性

- `401`：缺 token / 验签失败 / 过期 / iss、aud 不符。响应体不含具体失败原因（避免给攻击者探测信息），原因写 server 日志。
- `403`：认证通过但无该 client 的授权。日志记录 principal、clientKey、目标 scheme/host。
- `503`：认证层不可用（JWKS 未就绪且 refresh 持续失败）。
- 可选指标（对齐现有 metrics 包风格）：`proxy_auth_requests_total{result=ok|unauthenticated|unauthorized}`、`proxy_auth_jwks_refresh_total{result}`。本期至少落日志，指标随现有 metrics 框架加。

## 6. 测试计划

单元测试（`server/proxy_test.go` / 新 `proxy_auth_test.go`）：

1. 无 token → 401；`Authorization` 非 Bearer → 401。
2. 本地内嵌 JWKS 测试 server：合法签名 → 通过；错误签名 → 401；`exp` 过期 → 401；`aud` 不符 → 401；`iss` 不符 → 401。
3. 算法混淆：`alg: none`、`HS256` token → 401。
4. 未知 `kid` → 触发强制刷新 → 二次请求通过；刷新后仍未知 → 401。
5. 授权映射：命中 client → 通过；未命中 client → 403；`*` 通配；数组 claim 任一命中；默认拒绝。
6. authz 文件 SIGHUP：合法 reload 生效、解析失败保留旧快照。
7. `-proxy-strip-auth-header` 剥离行为。
8. 认证失败发生在并发槽位获取之前（用满槽后仍能快速 401）。

端到端（人工/后续集成）：真实 Keycloak 签发 token 走完整链路；浏览器场景不做本期验收。

## 7. 预留设计（本期不实施）

### 7.1 SOCKS5 凭据打通

RFC 1929 的 username/password 各限 255 字节，**JWT 通常超长，不能直接塞进 SOCKS5 密码字段**。预留方案：

1. 新增 HTTP 端点 `POST /ticket`（挂 proxy listener，走同一 OIDC 认证）：校验 JWT 后签发短期不透明 ticket（随机 32 字节，60s 有效、单 client 绑定，内存表，容量上限防滥用）。
2. SOCKS5 username 仍为 client ID，password 字段填 ticket；`startSocks5Listener` 校验 ticket 有效性。
3. 这样两个入口共用一套 SSO 凭据，SOCKS5 侧不引入长 token 也不引入对 SSO 的同步调用。

### 7.2 浏览器 WebSocket

同一 ticket 机制可扩展为 `?ticket=` 一次性参数（短 TTL + 一次性消费，降低进日志的风险），或由前置网关注入内部头。待真实浏览器场景出现再定。

### 7.3 `/metrics` 鉴权

现状是配置 `-proxy-auth-file` 时 `/metrics` 已与 `/client` 共用 `X-Proxy-Token` 校验；`oidc` 模式本期不接入 `/metrics`，继续由 `-proxy-auth-file`（如配置）或受保护的内网 listener 保护。如需暴露给监控聚合层并接入 SSO，可复用本中间件（monitor 服务账号 → `map: {"metrics-reader": ["*"]}`），独立小改动。

## 8. 实施切分

| 阶段 | 内容 | 产出 |
| --- | --- | --- |
| P1 | OIDC 认证中间件 + 授权映射 + SIGHUP + 单测 | 代码 + 用例 + README 同步更新（参数、鉴权模式兼容矩阵、部署说明） |
| P2 | SOCKS5 ticket 端点与校验（§7.1） | 独立 PR，依赖 P1 的 principal 验证逻辑 |
| P3（按需） | 浏览器 ticket / metrics 鉴权 / auth 指标 | 按场景触发 |

## 9. 部署示例（Keycloak）

```shell
./server/server \
  -listener-mode split \
  -client-auth-file ./conf/client-auth.json \
  -connect-listen 127.0.0.1:8123 \
  -proxy-listen 127.0.0.1:8124 \
  -proxy-auth-mode oidc \
  -proxy-oidc-issuer https://sso.example.com/realms/platform \
  -proxy-oidc-audience remotedialer-proxy \
  -proxy-authz-file ./conf/proxy-authz.json
```

`proxy-authz.json`：

```json
{
  "claim": "roles",
  "map": {
    "ops-team": ["*"],
    "data-pipeline": ["etl-client"]
  }
}
```

调用方：

```shell
TOKEN=$(oidc-token --issuer https://sso.example.com/realms/platform --client-id remotedialer-proxy)
curl -H "Authorization: Bearer $TOKEN" \
  'http://127.0.0.1:8124/client/foo/http/10.0.0.20:8080/api/status'
```
