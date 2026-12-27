# rdgw Java 客户端示例

统一维护 Spring `RestTemplate`、Apache HttpClient 4、Hutool 5、OkHttp 3 的 rdgw 接入示例。所有适配器共用 `RdgwUrls`，避免路径编码和 IPv6 规则不一致。

## 环境与依赖版本

- JDK 8（源码与字节码目标为 1.8）
- Maven 3.6.3 或更高版本
- Spring Web 5.3.39
- Apache HttpClient 4.5.14
- Hutool 5.8.40
- OkHttp 3.14.9（纯 Java，无 Kotlin 依赖）
- JUnit 4.13.2（仅测试）

依赖版本集中定义在 `pom.xml` 的 `properties` 中。

## 构建与验证

在本目录执行：

```bash
mvn test
```

测试使用 JDK 内置 `HttpServer` 和随机本地端口模拟 proxy 接收器，不需要启动 Go server/client，也不需要外部 stub。

## 最小可运行示例

```bash
mvn compile exec:java -Dexec.mainClass=com.liuchun2000.rdgw.examples.SimpleExample
```

示例把发往 `https://service.internal:8443/api/a%2Fb?q=1` 的请求改写为本地接收器可验证的 `/client/foo/https/service.internal:8443/api/a%2Fb?q=1`，并打印收到的请求路径。

## Spring RestTemplate

```java
RestTemplate restTemplate = new RestTemplate(
    new RdgwClientHttpRequestFactory(new SimpleClientHttpRequestFactory(), proxyBase, "foo"));
String body = restTemplate.getForObject(
    URI.create("https://service.internal:8443/api/a%2Fb"), String.class);
```

推荐使用 `URI` 重载。使用 String 重载时，将 `DefaultUriBuilderFactory` 的编码模式设为 `NONE`，否则 `%2F` 可能被编码为 `%252F`。

## Apache HttpClient 4

```java
try (RdgwHttpClient4 rdgw = new RdgwHttpClient4(proxyBase, "foo")) {
    String body = rdgw.client().execute(new HttpGet(rdgw.url(targetUrl)),
        HttpClientUtils.createResponseHandler());
}
```

## Hutool 5

```java
RdgwHutool rdgw = new RdgwHutool(proxyBase, "foo");
try (HttpResponse response = rdgw.get(targetUrl)) {
    System.out.println(response.body());
}
```

自定义请求使用 `rdgw.request(targetUrl, Method.POST).body("...").execute()`。

## OkHttp 3

基础 URL 改写使用 `RdgwOkHttpInterceptor`。需要跟随重定向或 WebSocket 时使用 `RdgwInterceptor`：

```java
OkHttpClient client = new OkHttpClient.Builder()
    .addInterceptor(new RdgwInterceptor(proxyBase, "foo"))
    .followRedirects(false)
    .followSslRedirects(false)
    .build();

Request websocketRequest = new Request.Builder()
    .url("https://service.internal/socket")
    .tag(RdgwInterceptor.Opts.class, RdgwInterceptor.Opts.ws("foo", "wss"))
    .build();
```

`Rdgw-Client-Id` 请求头是兼容入口，会在发往 proxy 前剥离；新代码推荐构造默认值、`RdgwContext` 或 `Request.tag`。`RdgwContext` 基于 `ThreadLocal`，不会自动传播到异步线程。

## 安全与适用范围

- `proxyBase` 应为 rdgw 的内部 proxy 入口。
- 示例不包含调用方鉴权；生产环境必须保护 proxy、SOCKS5 和 metrics 监听地址。
- 上游 TLS 是否校验由 Go server 配置决定，示例不会关闭 Java 侧的证书校验。
- OkHttp 3.14.9 是兼容 JDK 8 的旧版本；新项目可参考相同接入方式升级到受维护的 OkHttp 4.x，但需适配 Kotlin 与 API 差异。
- 示例只验证客户端 URL 装配，不替代 Go server/client 的端到端测试。
