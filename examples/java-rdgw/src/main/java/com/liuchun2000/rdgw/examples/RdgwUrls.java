package com.liuchun2000.rdgw.examples;

import java.net.URI;
import java.net.URISyntaxException;
import java.nio.charset.StandardCharsets;

/**
 * rdgw URL 装配的公共实现，HTTP 与 OkHttp 适配器共用同一套路径规则。
 * 保留原始 path/query 编码，避免 %2F 被二次编码；targetUrl 必须是不带用户信息的绝对 URI。
 */
public final class RdgwUrls {

    private static final char[] HEX = "0123456789ABCDEF".toCharArray();

    private RdgwUrls() {
    }

    /** 将目标地址改写为 proxyBase/client/{id}/{scheme}/{host[:port]}/...；clientId 为空时直连。 */
    public static String rewrite(String targetUrl, String clientId, String proxyBase, String innerScheme) {
        if (clientId == null || clientId.isEmpty()) {
            return targetUrl;
        }
        URI uri = parseAbsolute(targetUrl);
        String scheme = innerScheme != null ? innerScheme : uri.getScheme();
        requireSupportedScheme(scheme);
        String rawPath = uri.getRawPath();
        if (rawPath == null || rawPath.isEmpty()) {
            rawPath = "/";
        }
        String base = trimTrailingSlash(proxyBase);
        StringBuilder result = new StringBuilder(base)
                .append("/client/").append(encodeSegment(clientId))
                .append('/').append(scheme)
                .append('/').append(authority(uri, scheme))
                .append(rawPath);
        if (uri.getRawQuery() != null) {
            result.append('?').append(uri.getRawQuery());
        }
        return result.toString();
    }

    /** 解析上游 Location；调用方需要继续走隧道时必须对结果再次调用 rewrite。 */
    public static String resolveLocation(String targetUrl, String location) {
        if (location == null) {
            return null;
        }
        try {
            return parseAbsolute(targetUrl).resolve(new URI(location.trim())).toString();
        } catch (URISyntaxException | IllegalArgumentException e) {
            return null;
        }
    }

    private static URI parseAbsolute(String value) {
        try {
            URI uri = new URI(value);
            if (!uri.isAbsolute() || uri.getHost() == null || uri.getRawUserInfo() != null) {
                throw new IllegalArgumentException("target URL must be absolute and contain no user info: " + value);
            }
            return uri;
        } catch (URISyntaxException e) {
            throw new IllegalArgumentException("bad target URL: " + value, e);
        }
    }

    private static void requireSupportedScheme(String scheme) {
        if (!"http".equals(scheme) && !"https".equals(scheme)
                && !"ws".equals(scheme) && !"wss".equals(scheme)) {
            throw new IllegalArgumentException("unsupported scheme: " + scheme);
        }
    }

    private static String trimTrailingSlash(String value) {
        if (value == null || value.isEmpty()) {
            throw new IllegalArgumentException("proxyBase must not be empty");
        }
        String result = value;
        while (result.endsWith("/")) {
            result = result.substring(0, result.length() - 1);
        }
        if (result.isEmpty()) {
            throw new IllegalArgumentException("proxyBase must contain a host");
        }
        return result;
    }

    private static String authority(URI uri, String scheme) {
        String host = uri.getHost();
        if (host.indexOf(':') >= 0 && !host.startsWith("[")) {
            host = "[" + host + "]";
        }
        int port = uri.getPort();
        int defaultPort = "https".equals(scheme) || "wss".equals(scheme) ? 443 : 80;
        return port > 0 && port != defaultPort ? host + ":" + port : host;
    }

    /** clientId 是单个 path segment，不能包含路径、查询或片段分隔符。 */
    private static String encodeSegment(String value) {
        if (value.indexOf('/') >= 0 || value.indexOf('\\') >= 0
                || value.indexOf('?') >= 0 || value.indexOf('#') >= 0) {
            throw new IllegalArgumentException("clientId contains unsafe character: " + value);
        }
        StringBuilder result = new StringBuilder();
        for (byte b : value.getBytes(StandardCharsets.UTF_8)) {
            int c = b & 0xff;
            if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
                    || (c >= '0' && c <= '9') || c == '-' || c == '.' || c == '_' || c == '~') {
                result.append((char) c);
            } else {
                result.append('%').append(HEX[c >>> 4]).append(HEX[c & 0x0f]);
            }
        }
        return result.toString();
    }
}
