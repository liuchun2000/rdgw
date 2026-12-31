package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"
)

type prefixConn struct {
	net.Conn
	r io.Reader
}

func (p *prefixConn) Read(b []byte) (int, error) {
	return p.r.Read(b)
}

// CloseWrite 保留底层连接的半关闭语义；不支持时关闭整条连接。
func (p *prefixConn) CloseWrite() error {
	if cw, ok := p.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return p.Conn.Close()
}

// lookupOriginalDst 可在测试中替换；生产环境通过 SO_ORIG_DST 取 REDIRECT 前的原始目的。
var lookupOriginalDst = originalDst

// runTransparent 监听 iptables REDIRECT 过来的连接，自动区分明文 HTTP 与 TLS。
// TLS 连接按 SNI 与 bypass 规则选择本地 MITM 终止 TLS 或裸字节 SOCKS5/直连透传。
func (a *agent) runTransparent(ctx context.Context) error {
	ln, err := net.Listen("tcp", a.cfg.Listen)
	if err != nil {
		return fmt.Errorf("listen transparent: %w", err)
	}
	return a.serveTransparent(ctx, ln)
}

func (a *agent) serveTransparent(ctx context.Context, ln net.Listener) error {
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	for {
		conn, err := ln.Accept()
		if err != nil {
			select {
			case <-ctx.Done():
				return nil
			default:
				return err
			}
		}
		go a.handleTransparentConn(ctx, conn)
	}
}

func (a *agent) handleTransparentConn(ctx context.Context, conn net.Conn) {
	release := a.acquire()
	defer release()
	defer conn.Close()

	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	br := bufio.NewReader(conn)
	head, err := br.Peek(5)
	if err != nil {
		return
	}
	isTLS := head[0] == 0x16 && head[1] == 0x03
	_ = conn.SetReadDeadline(time.Time{})

	origDst, _ := lookupOriginalDst(conn)

	if !isTLS {
		consumed := make([]byte, 5)
		if _, err := io.ReadFull(br, consumed); err != nil {
			return
		}
		pc := &prefixConn{Conn: conn, r: io.MultiReader(bytes.NewReader(consumed), br)}
		if !a.cfg.DirectWithoutClientID {
			a.serveConnHTTP(pc, bufio.NewReader(pc), "http", "")
			return
		}
		// 先读首个明文 HTTP 请求；记录已读字节，解析失败时原样回放给直连目标。
		var seen bytes.Buffer
		rec := &prefixConn{Conn: pc, r: io.TeeReader(pc, &seen)}
		tbr := bufio.NewReader(rec)
		req, err := http.ReadRequest(tbr)
		if err != nil {
			replay := &prefixConn{Conn: conn, r: io.MultiReader(bytes.NewReader(seen.Bytes()), pc)}
			a.directFallback(ctx, "invalid_http", origDst, conn, replay, nil)
			return
		}
		origHost := req.Host
		if _, ok := a.resolveRequestClientID(req.Header, hostWithoutPort(origHost), req.URL.Path); !ok {
			a.stats.directFallback.Add(1)
			if !a.dialDirectHTTP(ctx, origDst, pc, tbr, req, nil) {
				a.logError("transparent_direct_failed", "reason", "no_client_id", "orig_dst", origDst)
			}
			return
		}
		if a.forwardOneHTTPRequest(pc, req, "http", origHost) {
			return
		}
		a.serveConnHTTP(pc, tbr, "http", origHost)
		return
	}

	sni, consumed, err := readClientHello(br)
	if err != nil {
		// 分片或格式异常的 ClientHello 无法提取 SNI；开启直连兜底时按原始目的原样透传已读字节。
		if a.cfg.DirectWithoutClientID {
			a.directFallback(ctx, "invalid_client_hello", origDst, conn, br, consumed)
		} else {
			a.logError("transparent_client_hello_failed", "orig_dst", origDst, "error", err.Error())
		}
		return
	}
	fallback := origDst
	if fallback == "" && sni != "" {
		fallback = net.JoinHostPort(sni, "443")
	}
	hostOnly := sni
	if hostOnly == "" {
		hostOnly = hostWithoutPort(fallback)
	}
	if hostOnly == "" {
		return
	}
	clientID, ok := a.cfg.resolveClientID(hostOnly, "/")
	if !ok {
		if a.cfg.DirectWithoutClientID {
			a.directFallback(ctx, "no_client_id", origDst, conn, br, consumed)
		} else {
			a.logError("transparent_no_client_id", "host", hostOnly, "orig_dst", origDst)
		}
		return
	}

	if a.cfg.shouldBypassMITM(hostOnly) {
		// bypass 分支看不到应用头；没有静态 client ID 时直接连原始目的而非用占位 ID 认证 SOCKS5。
		if clientID == clientIDFromHeader && a.cfg.DirectWithoutClientID {
			a.directFallback(ctx, "no_static_client_id", origDst, conn, br, consumed)
			return
		}
		if fallback == "" {
			return
		}
		a.stats.socks5Dials.Add(1)
		upstream, err := dialSOCKS5(ctx, a.cfg.SOCKS5Addr, clientID, a.cfg.ProxyToken, fallback)
		if err != nil {
			a.logError("transparent_socks5_failed", "host", hostOnly, "client_id", clientID, "error", err.Error())
			return
		}
		defer upstream.Close()
		a.logEvent("transparent_socks5", "host", hostOnly, "client_id", clientID)
		if _, err := upstream.Write(consumed); err != nil {
			return
		}
		// consumed 已先行写入上游，后续中继只读取 br 中尚未消费的字节，避免重复发送 ClientHello。
		pc := &prefixConn{Conn: conn, r: br}
		relayConnections(pc, upstream)
		return
	}

	pc := &prefixConn{Conn: conn, r: io.MultiReader(bytes.NewReader(consumed), br)}
	a.stats.mitmSessions.Add(1)
	tlsConn := tls.Server(pc, a.ca.tlsConfig(hostOnly))
	handshakeCtx, cancel := context.WithTimeout(ctx, agentTLSHandshakeTimeout)
	defer cancel()
	if err := tlsConn.HandshakeContext(handshakeCtx); err != nil {
		a.logError("transparent_mitm_failed", "host", hostOnly, "error", err.Error())
		return
	}
	defer tlsConn.Close()
	a.logEvent("transparent_mitm", "host", hostOnly, "sni", tlsConn.ConnectionState().ServerName)
	tbr := bufio.NewReader(tlsConn)
	if a.cfg.DirectWithoutClientID {
		// 解密后按首个请求头决定走 rdgw 还是重新发起 TLS 直连原始目的。
		req, err := http.ReadRequest(tbr)
		if err != nil {
			return
		}
		origHost := req.Host
		if origHost == "" {
			origHost = fallback
		}
		if _, ok := a.resolveRequestClientID(req.Header, hostWithoutPort(origHost), req.URL.Path); !ok {
			upstreamTLS := &tls.Config{ServerName: hostOnly}
			if a.directTLSConfig != nil {
				upstreamTLS = a.directTLSConfig.Clone()
				if upstreamTLS.ServerName == "" {
					upstreamTLS.ServerName = hostOnly
				}
			}
			a.stats.directFallback.Add(1)
			if !a.dialDirectHTTP(ctx, origDst, tlsConn, tbr, req, upstreamTLS) {
				a.logError("transparent_direct_failed", "reason", "no_client_id", "orig_dst", origDst)
			}
			return
		}
		if a.forwardOneHTTPRequest(tlsConn, req, "https", origHost) {
			return
		}
		a.serveConnHTTP(tlsConn, tbr, "https", origHost)
		return
	}
	a.serveConnHTTP(tlsConn, tbr, "https", fallback)
}

// directFallback 记录一次透明直连兜底的结果，reason 标明触发直连的判定分支。
func (a *agent) directFallback(ctx context.Context, reason, origDst string, conn net.Conn, src io.Reader, prefix []byte) {
	a.stats.directFallback.Add(1)
	if a.dialDirectRaw(ctx, origDst, conn, src, prefix) {
		a.logEvent("transparent_direct", "reason", reason, "orig_dst", origDst)
		return
	}
	a.logError("transparent_direct_failed", "reason", reason, "orig_dst", origDst)
}

// dialDirectTCP 按 SO_ORIG_DST 得到的原始目的建立直连，复用 agent UID 的 iptables 排除规则避免回环。
func (a *agent) dialDirectTCP(ctx context.Context, origDst string) (net.Conn, error) {
	return (&net.Dialer{Timeout: a.dialTimeout, KeepAlive: 30 * time.Second}).DialContext(ctx, "tcp", origDst)
}

// dialDirectRaw 直连原始目的并原样中继字节流，prefix 为已先行发出的握手前缀，
// src 为客户端剩余字节流（已包含需要回放的已读字节）。
func (a *agent) dialDirectRaw(ctx context.Context, origDst string, conn net.Conn, src io.Reader, prefix []byte) bool {
	if origDst == "" {
		return false
	}
	upstream, err := a.dialDirectTCP(ctx, origDst)
	if err != nil {
		return false
	}
	defer upstream.Close()
	if len(prefix) > 0 {
		if _, err := upstream.Write(prefix); err != nil {
			return false
		}
	}
	relayConnections(&prefixConn{Conn: conn, r: src}, upstream)
	return true
}

// dialDirectHTTP 直连原始目的并转发已解析的首个 HTTP 请求，随后中继剩余字节流。
// upstreamTLS 非空时（MITM 解密后的 HTTPS）先向真实目标发起 TLS，再以明文桥接。
func (a *agent) dialDirectHTTP(ctx context.Context, origDst string, conn net.Conn, br *bufio.Reader, req *http.Request, upstreamTLS *tls.Config) bool {
	if origDst == "" {
		return false
	}
	raw, err := a.dialDirectTCP(ctx, origDst)
	if err != nil {
		return false
	}
	defer raw.Close()
	var upstream net.Conn = raw
	if upstreamTLS != nil {
		tlsUp := tls.Client(raw, upstreamTLS)
		if err := tlsUp.HandshakeContext(ctx); err != nil {
			return false
		}
		upstream = tlsUp
	}
	stripDirectHeaders(req.Header)
	if err := req.Write(upstream); err != nil {
		return false
	}
	relayConnections(&prefixConn{Conn: conn, r: br}, upstream)
	return true
}
