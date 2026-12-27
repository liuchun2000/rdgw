package com.liuchun2000.rdgw.examples;

import okhttp3.Interceptor;
import okhttp3.Request;
import okhttp3.Response;

import java.io.IOException;

/** OkHttp 3.14 适配器；只负责 URL 改写，不跟随重定向。 */
public final class RdgwOkHttpInterceptor implements Interceptor {

    public static final String HEADER = "Rdgw-Client-Id";

    private final String proxyBase;
    private final String defaultClientId;

    public RdgwOkHttpInterceptor(String proxyBase, String defaultClientId) {
        this.proxyBase = proxyBase;
        this.defaultClientId = defaultClientId;
    }

    @Override
    public Response intercept(Chain chain) throws IOException {
        Request request = chain.request();
        String id = RdgwContext.resolve(request.header(HEADER));
        if (id == null) {
            id = defaultClientId;
        }
        if (id == null || id.isEmpty()) {
            return chain.proceed(request);
        }
        Request outbound = request.newBuilder()
                .url(RdgwUrls.rewrite(request.url().toString(), id, proxyBase, null))
                .removeHeader(HEADER)
                .build();
        return chain.proceed(outbound);
    }
}
