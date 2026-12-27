package com.liuchun2000.rdgw.examples;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import okhttp3.OkHttpClient;
import okhttp3.Request;
import okhttp3.Response;
import org.apache.http.client.methods.CloseableHttpResponse;
import org.apache.http.client.methods.HttpGet;
import org.apache.http.client.utils.HttpClientUtils;
import org.apache.http.util.EntityUtils;
import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import org.springframework.http.client.SimpleClientHttpRequestFactory;
import org.springframework.web.client.RestTemplate;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

public class RdgwExamplesTest {

    private HttpServer server;
    private String proxyBase;
    private final List<String> requests = new ArrayList<String>();
    private volatile String clientHeader;

    @Before
    public void startReceiver() throws IOException {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", this::handle);
        server.start();
        proxyBase = "http://127.0.0.1:" + server.getAddress().getPort();
    }

    @After
    public void stopReceiver() {
        if (server != null) {
            server.stop(0);
        }
    }

    @Test
    public void rewritesEncodedPathQueryAndIpv6() {
        assertEquals(proxyBase + "/client/foo/https/example.com:8443/a%2Fb?q=a%20b",
                RdgwUrls.rewrite("https://example.com:8443/a%2Fb?q=a%20b", "foo", proxyBase + "/", null));
        assertEquals(proxyBase + "/client/foo/http/[::1]:8080/x",
                RdgwUrls.rewrite("http://[::1]:8080/x", "foo", proxyBase, null));
        assertEquals(proxyBase + "/client/foo/wss/example.com/socket",
                RdgwUrls.rewrite("https://example.com/socket", "foo", proxyBase, "wss"));
        assertEquals("https://example.com/x", RdgwUrls.rewrite("https://example.com/x", null, proxyBase, null));
    }

    @Test
    public void rejectsUnsafeClientIdAndTarget() {
        assertInvalidRewrite("https://example.com", "a/b");
        assertInvalidRewrite("https://user@example.com", "foo");
        assertInvalidRewrite("/relative", "foo");
    }

    @Test
    public void contextRestoresNestedValues() {
        try (RdgwContext.Scope outer = RdgwContext.client("outer")) {
            try (RdgwContext.Scope inner = RdgwContext.client("inner")) {
                assertEquals("inner", RdgwContext.clientId());
            }
            assertEquals("outer", RdgwContext.clientId());
        }
        assertNull(RdgwContext.clientId());
    }

    @Test
    public void allFourClientsUseTheSameRewrite() throws Exception {
        String target = "https://service.internal:8443/api/a%2Fb?q=1";
        String expected = "/client/foo/https/service.internal:8443/api/a%2Fb?q=1";
        try (RdgwContext.Scope ignored = RdgwContext.client("foo")) {
            OkHttpClient ok = new OkHttpClient.Builder()
                    .addInterceptor(new RdgwOkHttpInterceptor(proxyBase, null)).build();
            try (Response response = ok.newCall(new Request.Builder().url(target).build()).execute()) {
                assertEquals("received: " + expected, response.body().string());
            }

            RestTemplate spring = new RestTemplate(new RdgwClientHttpRequestFactory(
                    new SimpleClientHttpRequestFactory(), proxyBase, null));
            assertEquals("received: " + expected, spring.getForObject(URI.create(target), String.class));

            try (RdgwHttpClient4 hc = new RdgwHttpClient4(proxyBase, null);
                 CloseableHttpResponse response = hc.client().execute(new HttpGet(hc.url(target)))) {
                assertEquals("received: " + expected, EntityUtils.toString(response.getEntity(), StandardCharsets.UTF_8));
            }

            RdgwHutool hutool = new RdgwHutool(proxyBase, null);
            try (cn.hutool.http.HttpResponse response = hutool.get(target)) {
                assertEquals("received: " + expected, response.body());
            }
        }
        assertEquals(4, requests.size());
    }

    @Test
    public void fullInterceptorFollowsRedirectAndStripsInternalHeader() throws Exception {
        RdgwInterceptor interceptor = new RdgwInterceptor(proxyBase, null);
        OkHttpClient client = new OkHttpClient.Builder().addInterceptor(interceptor)
                .followRedirects(false).followSslRedirects(false).build();
        Request request = new Request.Builder().url("https://service.internal:8443/start")
                .header(RdgwInterceptor.CLIENT_ID_HEADER, "foo").build();
        try (Response response = client.newCall(request).execute()) {
            assertEquals("received: /client/foo/https/service.internal:8443/api/a%2Fb?q=1", response.body().string());
        }
        assertEquals("/client/foo/https/service.internal:8443/start", requests.get(0));
        assertNull(clientHeader);
    }

    @Test
    public void websocketAndDirectRequestsAreHandled() throws Exception {
        RdgwInterceptor interceptor = new RdgwInterceptor(proxyBase, null);
        assertEquals(proxyBase + "/client/foo/wss/internal.example.com/socket",
                interceptor.rewrite(okhttp3.HttpUrl.parse("https://internal.example.com/socket"), "foo", "wss").toString());

        OkHttpClient client = new OkHttpClient.Builder().addInterceptor(interceptor).build();
        try (Response response = client.newCall(new Request.Builder().url(proxyBase + "/plain").build()).execute()) {
            assertEquals("DIRECT", response.body().string());
        }
        assertEquals("/plain", requests.get(0));
    }

    private void handle(HttpExchange exchange) throws IOException {
        String path = exchange.getRequestURI().toString();
        requests.add(path);
        clientHeader = exchange.getRequestHeaders().getFirst(RdgwInterceptor.CLIENT_ID_HEADER);
        int code = 200;
        byte[] body;
        if ("/plain".equals(path)) {
            body = "DIRECT".getBytes(StandardCharsets.UTF_8);
        } else if (path.contains("/start")) {
            exchange.getResponseHeaders().add("Location", "https://service.internal:8443/api/a%2Fb?q=1");
            code = 302;
            body = new byte[0];
        } else {
            body = ("received: " + path).getBytes(StandardCharsets.UTF_8);
        }
        exchange.sendResponseHeaders(code, body.length == 0 ? -1 : body.length);
        try (OutputStream output = exchange.getResponseBody()) {
            output.write(body);
        }
    }

    private static void assertInvalidRewrite(String target, String clientId) {
        try {
            RdgwUrls.rewrite(target, clientId, "http://proxy:8124", null);
            fail("expected invalid rewrite: " + target + " / " + clientId);
        } catch (IllegalArgumentException expected) {
            assertTrue(expected.getMessage().contains("target") || expected.getMessage().contains("clientId"));
        }
    }
}
