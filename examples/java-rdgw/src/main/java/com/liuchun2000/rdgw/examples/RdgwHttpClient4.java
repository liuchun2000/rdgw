package com.liuchun2000.rdgw.examples;

import org.apache.http.impl.client.CloseableHttpClient;
import org.apache.http.impl.client.HttpClients;

import java.io.IOException;

/** Apache HttpClient 4.5 适配器；关闭自动重定向，避免 Location 绕过隧道改写。 */
public final class RdgwHttpClient4 implements AutoCloseable {

    private final String proxyBase;
    private final String defaultClientId;
    private final CloseableHttpClient client;

    public RdgwHttpClient4(String proxyBase, String defaultClientId) {
        this.proxyBase = proxyBase;
        this.defaultClientId = defaultClientId;
        this.client = HttpClients.custom().disableRedirectHandling().disableAutomaticRetries().build();
    }

    public String url(String targetUrl) {
        String id = RdgwContext.resolve(null);
        if (id == null) {
            id = defaultClientId;
        }
        return RdgwUrls.rewrite(targetUrl, id, proxyBase, null);
    }

    public CloseableHttpClient client() {
        return client;
    }

    @Override
    public void close() throws IOException {
        client.close();
    }
}
