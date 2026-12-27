package com.liuchun2000.rdgw.examples;

/** 当前线程的 client ID 作用域；退出作用域时恢复之前的值。 */
public final class RdgwContext {

    private static final ThreadLocal<String> CLIENT_ID = new ThreadLocal<String>();

    private RdgwContext() {
    }

    public static Scope client(String clientId) {
        String previous = CLIENT_ID.get();
        CLIENT_ID.set(clientId);
        return new Scope(previous);
    }

    public static String clientId() {
        return CLIENT_ID.get();
    }

    /** 请求级 client ID 优先于 ThreadLocal；构造参数默认值由各适配器补充。 */
    public static String resolve(String requestValue) {
        if (requestValue != null && !requestValue.trim().isEmpty()) {
            return requestValue.trim();
        }
        return clientId();
    }

    public static final class Scope implements AutoCloseable {
        private final String previous;
        private boolean closed;

        Scope(String previous) {
            this.previous = previous;
        }

        @Override
        public void close() {
            if (closed) {
                return;
            }
            closed = true;
            if (previous == null) {
                CLIENT_ID.remove();
            } else {
                CLIENT_ID.set(previous);
            }
        }
    }
}
