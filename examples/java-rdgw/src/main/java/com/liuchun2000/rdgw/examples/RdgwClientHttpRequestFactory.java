package com.liuchun2000.rdgw.examples;

import org.springframework.http.HttpMethod;
import org.springframework.http.client.ClientHttpRequest;
import java.io.IOException;
import java.net.URI;

/** Spring RestTemplate 适配器；通过 URI 重载可避免 String 重载的模板二次编码。 */
public final class RdgwClientHttpRequestFactory implements org.springframework.http.client.ClientHttpRequestFactory {

    private final org.springframework.http.client.ClientHttpRequestFactory delegate;
    private final String proxyBase;
    private final String defaultClientId;

    public RdgwClientHttpRequestFactory(org.springframework.http.client.ClientHttpRequestFactory delegate,
                                        String proxyBase, String defaultClientId) {
        this.delegate = delegate;
        this.proxyBase = proxyBase;
        this.defaultClientId = defaultClientId;
    }

    @Override
    public ClientHttpRequest createRequest(URI uri, HttpMethod method) throws IOException {
        String id = RdgwContext.resolve(null);
        if (id == null) {
            id = defaultClientId;
        }
        URI target = id == null || id.isEmpty() ? uri : URI.create(RdgwUrls.rewrite(uri.toString(), id, proxyBase, null));
        return delegate.createRequest(target, method);
    }
}
