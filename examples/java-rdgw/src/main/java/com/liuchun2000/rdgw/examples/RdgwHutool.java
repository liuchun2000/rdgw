package com.liuchun2000.rdgw.examples;

import cn.hutool.http.HttpRequest;
import cn.hutool.http.HttpResponse;
import cn.hutool.http.HttpUtil;
import cn.hutool.http.Method;

/** Hutool 5.8 适配器；调用方可通过 request 设置方法、头和请求体。 */
public final class RdgwHutool {

    private final String proxyBase;
    private final String defaultClientId;

    public RdgwHutool(String proxyBase, String defaultClientId) {
        this.proxyBase = proxyBase;
        this.defaultClientId = defaultClientId;
    }

    public String url(String targetUrl) {
        String id = RdgwContext.resolve(null);
        if (id == null) {
            id = defaultClientId;
        }
        return RdgwUrls.rewrite(targetUrl, id, proxyBase, null);
    }

    public HttpResponse get(String targetUrl) {
        return HttpUtil.createGet(url(targetUrl)).execute();
    }

    public HttpRequest request(String targetUrl, Method method) {
        return HttpUtil.createRequest(method, url(targetUrl));
    }
}
