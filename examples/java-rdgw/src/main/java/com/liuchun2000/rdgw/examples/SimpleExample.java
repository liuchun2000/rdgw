package com.liuchun2000.rdgw.examples;

import com.sun.net.httpserver.HttpServer;
import okhttp3.OkHttpClient;
import okhttp3.Request;
import okhttp3.Response;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;

/** 独立可运行示例：内置本地接收器模拟 rdgw proxy，不依赖外部服务。 */
public final class SimpleExample {

    private SimpleExample() {
    }

    public static void main(String[] args) throws IOException {
        HttpServer receiver = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        receiver.createContext("/", exchange -> {
            String requestLine = exchange.getRequestURI().toString();
            byte[] body = ("received: " + requestLine).getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(200, body.length);
            try (OutputStream output = exchange.getResponseBody()) {
                output.write(body);
            }
        });
        receiver.start();
        try {
            String proxyBase = "http://127.0.0.1:" + receiver.getAddress().getPort();
            OkHttpClient client = new OkHttpClient.Builder()
                    .addInterceptor(new RdgwInterceptor(proxyBase, "foo"))
                    .followRedirects(false)
                    .followSslRedirects(false)
                    .build();
            Request request = new Request.Builder()
                    .url("https://service.internal:8443/api/a%2Fb?q=1")
                    .build();
            try (Response response = client.newCall(request).execute()) {
                System.out.println(response.body().string());
            }
        } finally {
            receiver.stop(0);
        }
    }
}
