package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"time"
)

// proxyHandler 实现标准 HTTP/HTTPS 显式代理（HTTP_PROXY/HTTPS_PROXY/ALL_PROXY）。
// CONNECT 请求按 bypass 规则决定裸 SOCKS5 透传或本地 MITM 终止 TLS。
func (a *agent) proxyHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		release := a.acquire()
		defer release()
		if r.Method == http.MethodConnect {
			a.handleConnect(w, r)
			return
		}
		host := r.Host
		if r.URL.Host != "" {
			host = r.URL.Host
		}
		if host == "" {
			http.Error(w, "missing target host", http.StatusBadRequest)
			return
		}
		scheme := r.URL.Scheme
		if scheme == "" {
			scheme = "http"
		}
		a.serveHTTP(w, r, scheme, host)
	})
}

func (a *agent) handleConnect(w http.ResponseWriter, r *http.Request) {
	target := r.Host
	if target == "" {
		http.Error(w, "missing CONNECT target", http.StatusBadRequest)
		return
	}
	hostOnly := hostWithoutPort(target)
	clientID, ok := a.cfg.resolveClientID(hostOnly, "/")
	if !ok {
		a.logError("connect_no_client_id", "host", hostOnly, "status", http.StatusBadGateway)
		http.Error(w, "no rdgw client ID for "+hostOnly, http.StatusBadGateway)
		return
	}
	a.stats.connectTunnels.Add(1)
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijack unsupported", http.StatusInternalServerError)
		return
	}
	clientConn, buf, err := hj.Hijack()
	if err != nil {
		return
	}
	defer clientConn.Close()
	_ = buf.Flush()

	_, port, _ := net.SplitHostPort(target)
	// clientConn 的读侧使用 buf.Reader，保留 Hijack 前已预读的客户端数据。
	clientSrc := &prefixConn{Conn: clientConn, r: buf.Reader}
	// bypass（例如客户端启用了证书锁定或 CONNECT 明文 80 端口）：不解密，
	// 直接把 CONNECT 后的字节流接到 SOCKS5。
	if port == "80" || a.cfg.shouldBypassMITM(hostOnly) {
		a.stats.socks5Dials.Add(1)
		upstream, err := dialSOCKS5(r.Context(), a.cfg.SOCKS5Addr, clientID, a.cfg.ProxyToken, target)
		if err != nil {
			a.logError("connect_socks5_failed", "host", hostOnly, "client_id", clientID, "error", err.Error())
			_, _ = clientConn.Write([]byte("HTTP/1.1 502 Bad Gateway\r\n\r\n"))
			return
		}
		defer upstream.Close()
		a.logEvent("connect_socks5", "host", hostOnly, "client_id", clientID)
		if _, err := clientConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
			return
		}
		relayConnections(clientSrc, upstream)
		return
	}

	if _, err := clientConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
		return
	}
	a.stats.mitmSessions.Add(1)
	tlsConn := tls.Server(clientSrc, a.ca.tlsConfig(hostOnly))
	handshakeCtx, cancel := context.WithTimeout(r.Context(), agentTLSHandshakeTimeout)
	defer cancel()
	if err := tlsConn.HandshakeContext(handshakeCtx); err != nil {
		a.logError("connect_mitm_failed", "host", hostOnly, "error", err.Error())
		return
	}
	defer tlsConn.Close()
	a.logEvent("connect_mitm", "host", hostOnly, "sni", tlsConn.ConnectionState().ServerName)
	a.serveConnHTTP(tlsConn, bufio.NewReader(tlsConn), "https", target)
}

// runProxy 启动显式代理监听。
func (a *agent) runProxy(ctx context.Context) error {
	ln, err := net.Listen("tcp", a.cfg.Listen)
	if err != nil {
		return fmt.Errorf("listen proxy: %w", err)
	}
	return a.serveProxy(ctx, ln)
}

func (a *agent) serveProxy(ctx context.Context, ln net.Listener) error {
	srv := &http.Server{
		Handler:           a.proxyHandler(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       agentHTTPIdleTimeout,
	}
	go func() {
		<-ctx.Done()
		_ = srv.Close()
	}()
	return srv.Serve(ln)
}
