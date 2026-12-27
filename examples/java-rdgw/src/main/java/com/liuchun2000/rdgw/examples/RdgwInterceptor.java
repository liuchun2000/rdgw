package com.liuchun2000.rdgw.examples;

import okhttp3.HttpUrl;
import okhttp3.Interceptor;
import okhttp3.Request;
import okhttp3.Response;

import java.io.IOException;

/**
 * OkHttp 3.14 的完整适配器：改写请求并手动处理重定向。
 * OkHttp 的 ws/wss 会转换为 http/https，因此 WebSocket 调用必须通过 Opts.ws 指定内层协议。
 */
public final class RdgwInterceptor implements Interceptor {

    public static final String CLIENT_ID_HEADER = "Rdgw-Client-Id";
    private static final int MAX_REDIRECTS = 20;

    /** 请求级参数放在 Request.tag 中，不进入网络。 */
    public static final class Opts {
        final String clientId;
        final String innerScheme;

        private Opts(String clientId, String innerScheme) {
            this.clientId = clientId;
            this.innerScheme = innerScheme;
        }

        public static Opts of(String clientId) {
            return new Opts(clientId, null);
        }

        public static Opts ws(String clientId, String innerScheme) {
            if (!"ws".equals(innerScheme) && !"wss".equals(innerScheme)) {
                throw new IllegalArgumentException("innerScheme must be ws or wss");
            }
            return new Opts(clientId, innerScheme);
        }
    }

    private final String proxyPrefix;
    private final String defaultClientId;

    public RdgwInterceptor(String proxyBase, String defaultClientId) {
        String base = proxyBase;
        while (base.endsWith("/")) {
            base = base.substring(0, base.length() - 1);
        }
        if (base.isEmpty()) {
            throw new IllegalArgumentException("proxyBase must contain a host");
        }
        this.proxyPrefix = base;
        this.defaultClientId = defaultClientId;
    }

    @Override
    public Response intercept(Chain chain) throws IOException {
        Request original = chain.request();
        Opts opts = original.tag(Opts.class);
        String explicitId = opts == null ? null : opts.clientId;
        String id = explicitId != null ? explicitId
                : RdgwContext.resolve(original.header(CLIENT_ID_HEADER));
        if (id == null) {
            id = defaultClientId;
        }
        if (id == null || id.isEmpty()) {
            return chain.proceed(original);
        }
        String innerScheme = opts == null ? null : opts.innerScheme;
        Request current = original;
        for (int hops = 0; ; hops++) {
            Response response = chain.proceed(rewriteRequest(current, id, innerScheme));
            int code = response.code();
            if (!isRedirect(code)) {
                return response;
            }
            if (hops >= MAX_REDIRECTS) {
                response.close();
                throw new IOException("too many redirects");
            }
            String location = response.header("Location");
            if (location == null) {
                return response;
            }
            // Location 指向原始目标地址，必须先按目标 URL 解析，再重新装配隧道路径。
            HttpUrl next = current.url().resolve(location);
            if (next == null) {
                return response;
            }
            response.close();
            Request.Builder builder = current.newBuilder().url(next);
            if (code == 303 && !"GET".equals(current.method()) && !"HEAD".equals(current.method())) {
                builder.get();
            }
            current = builder.build();
        }
    }

    /** 使用公共 URL 实现；保留给需要直接装配 WebSocket 地址的调用方。 */
    public HttpUrl rewrite(HttpUrl target, String clientId, String innerScheme) {
        return HttpUrl.parse(RdgwUrls.rewrite(target.toString(), clientId, proxyPrefix, innerScheme));
    }

    private Request rewriteRequest(Request request, String clientId, String innerScheme) {
        String url = RdgwUrls.rewrite(request.url().toString(), clientId, proxyPrefix, innerScheme);
        return request.newBuilder().url(url).removeHeader(CLIENT_ID_HEADER).build();
    }

    private static boolean isRedirect(int code) {
        return code == 301 || code == 302 || code == 303 || code == 307 || code == 308;
    }
}
