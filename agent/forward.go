package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	clientIDHeader   = "Rdgw-Client-Id"
	hostHeader       = "Rdgw-Host"
	schemeHeader     = "Rdgw-Scheme"
	proxyTokenHeader = "X-Proxy-Token"
)

// 空闲与 TLS 握手超时默认值，避免慢连接或空闲 keep-alive 长期占用 max_concurrent 槽位。
const (
	defaultHTTPIdleTimeout     = 60 * time.Second
	defaultTLSHandshakeTimeout = 15 * time.Second
)

// agent 持有到 rdgw server 的复用连接池、MITM CA 与并发闸门。
type agent struct {
	cfg             config
	serverHost      string
	ca              *certAuthority
	transport       *http.Transport
	sem             chan struct{}
	dialTimeout     time.Duration
	directTLSConfig *tls.Config // 直连兜底校验真实目标证书的可选配置，为空使用系统根证书

	httpIdleTimeout     time.Duration
	tlsHandshakeTimeout time.Duration

	logger    *slog.Logger
	stats     *agentStats
	statsStop chan struct{}
	closeOnce sync.Once
}

func newAgent(cfg config) (*agent, error) {
	u, err := url.Parse(cfg.ServerAddr)
	if err != nil || u.Scheme != "http" || u.Host == "" {
		return nil, fmt.Errorf("invalid server_addr %q", cfg.ServerAddr)
	}
	headerTimeout, err := time.ParseDuration(cfg.ResponseHeaderTimeout)
	if err != nil {
		return nil, err
	}
	dialTimeout, err := time.ParseDuration(cfg.DialTimeout)
	if err != nil {
		return nil, err
	}
	var ca *certAuthority
	if cfg.MITM {
		ca, err = loadOrCreateCA(cfg)
		if err != nil {
			return nil, err
		}
	}
	var sem chan struct{}
	if cfg.MaxConcurrent > 0 {
		sem = make(chan struct{}, cfg.MaxConcurrent)
	}
	transport := &http.Transport{
		Proxy:                 nil,
		DisableCompression:    true,
		ForceAttemptHTTP2:     false,
		MaxIdleConns:          512,
		MaxIdleConnsPerHost:   128,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   15 * time.Second,
		ResponseHeaderTimeout: headerTimeout,
	}
	transport.DialContext = (&net.Dialer{Timeout: dialTimeout, KeepAlive: 30 * time.Second}).DialContext
	a := &agent{
		cfg: cfg, serverHost: u.Host, ca: ca, transport: transport, sem: sem, dialTimeout: dialTimeout,
		httpIdleTimeout: defaultHTTPIdleTimeout, tlsHandshakeTimeout: defaultTLSHandshakeTimeout,
		logger: slog.Default(), stats: &agentStats{}, statsStop: make(chan struct{}),
	}
	go a.reportStatsLoop()
	return a, nil
}

func (a *agent) reportStatsLoop() {
	ticker := time.NewTicker(agentStatsInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			a.stats.logSnapshot(a.logger)
		case <-a.statsStop:
			return
		}
	}
}

func (a *agent) close() {
	a.closeOnce.Do(func() {
		close(a.statsStop)
		a.transport.CloseIdleConnections()
	})
}

func (a *agent) acquire() func() {
	if a.sem == nil {
		return func() {}
	}
	a.sem <- struct{}{}
	return func() { <-a.sem }
}

// resolveRequestClientID 决定单个 HTTP 请求走哪条 rdgw client 通道。
// 开启 trust_client_id_header 时优先采用调用方提供的合法单值 Rdgw-Client-Id，
// 缺失或非法才回退静态规则；占位 ID 表示只能直连，不允许发往 server。
func (a *agent) resolveRequestClientID(hdr http.Header, host, path string) (string, bool) {
	if a.cfg.TrustClientIDHeader {
		values := hdr.Values(clientIDHeader)
		if len(values) > 1 {
			return "", false
		}
		if len(values) == 1 {
			return values[0], validClientID(values[0])
		}
	}
	id, ok := a.cfg.resolveClientID(host, path)
	if !ok || id == clientIDFromHeader {
		return "", false
	}
	return id, true
}

// buildRequest 构造发往 rdgw server 明文代理入口的请求。
// URL 只保留目标路径与查询串，client/scheme/host 全部通过路由头传递；
// 四个入口头一律 Set 覆盖，避免调用方伪造或产生重复值（server 要求每头恰好一个值）。
func (a *agent) buildRequest(ctx context.Context, origScheme, origHost, path, rawPath, rawQuery, method string, hdr http.Header, body io.Reader, contentLength int64) (*http.Request, string, error) {
	hostOnly := hostWithoutPort(origHost)
	if hostOnly == "" {
		return nil, "", errors.New("missing original host")
	}
	clientID, ok := a.resolveRequestClientID(hdr, hostOnly, path)
	if !ok {
		return nil, "", fmt.Errorf("no valid rdgw client ID for host %q", hostOnly)
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	target := &url.URL{Scheme: "http", Host: a.serverHost, Path: path, RawPath: rawPath, RawQuery: rawQuery}
	req := &http.Request{
		Method:        method,
		URL:           target,
		Host:          a.serverHost,
		Header:        make(http.Header),
		ContentLength: contentLength,
		Body:          readCloserOf(body),
	}
	req = req.WithContext(ctx)

	isWS := strings.EqualFold(hdr.Get("Upgrade"), "websocket")
	skip := hopByHopHeaders(hdr, isWS)
	for k, values := range hdr {
		if skip[k] || isControlledHeader(k) {
			continue
		}
		for _, v := range values {
			req.Header.Add(k, v)
		}
	}
	req.Header.Set(clientIDHeader, clientID)
	req.Header.Set(schemeHeader, routeScheme(origScheme, isWS))
	req.Header.Set(hostHeader, origHost)
	req.Header.Set(proxyTokenHeader, a.cfg.ProxyToken)
	return req, clientID, nil
}

// routeScheme 保留原始目标协议，并由 Upgrade 头区分 ws/wss；
// server 依据该头决定上游端口、是否发起 TLS 以及 X-Forwarded-Proto。
func routeScheme(origScheme string, isWS bool) string {
	scheme := strings.ToLower(strings.TrimSpace(origScheme))
	switch {
	case isWS && scheme == "https":
		return "wss"
	case isWS && (scheme == "http" || scheme == "ws"):
		return "ws"
	case scheme == "":
		if isWS {
			return "ws"
		}
		return "http"
	default:
		return scheme
	}
}

func isControlledHeader(k string) bool {
	switch http.CanonicalHeaderKey(k) {
	case clientIDHeader, hostHeader, schemeHeader, proxyTokenHeader:
		return true
	default:
		return false
	}
}

// stripDirectHeaders 清除仅用于 rdgw 路由的入口头与 hop-by-hop 头，
// 直连兜底不能把调用方凭据或代理跳头泄露给原始目标。
func stripDirectHeaders(hdr http.Header) {
	skip := hopByHopHeaders(hdr, strings.EqualFold(hdr.Get("Upgrade"), "websocket"))
	for k := range hdr {
		if skip[k] || isControlledHeader(k) {
			hdr.Del(k)
		}
	}
}

// filterResponseHeaders 返回剔除 hop-by-hop 头后的响应头副本，
// 101 升级响应保留 Connection/Upgrade 以维持协议升级语义。
func filterResponseHeaders(hdr http.Header, keepUpgrade bool) http.Header {
	skip := hopByHopHeaders(hdr, keepUpgrade)
	out := hdr.Clone()
	for k := range out {
		if skip[k] {
			out.Del(k)
		}
	}
	return out
}

func hopByHopHeaders(hdr http.Header, keepUpgrade bool) map[string]bool {
	skip := map[string]bool{
		"Connection":          true,
		"Proxy-Connection":    true,
		"Proxy-Authenticate":  true,
		"Proxy-Authorization": true,
		"Keep-Alive":          true,
		"Te":                  true,
		"Trailer":             true,
		"Transfer-Encoding":   true,
	}
	if keepUpgrade {
		delete(skip, "Connection")
		skip["Upgrade"] = false
	} else {
		skip["Upgrade"] = true
	}
	// Connection 中逐项声明的扩展 hop-by-hop 头也需要剔除。
	for _, token := range strings.Split(hdr.Get("Connection"), ",") {
		token = strings.TrimSpace(token)
		if token != "" && !strings.EqualFold(token, "upgrade") {
			skip[http.CanonicalHeaderKey(token)] = true
		}
	}
	return skip
}

// safeError 剥离 net/url.Error 携带的请求 URL，避免把路径与查询串写入日志。
func safeError(err error) string {
	var ue *url.Error
	if errors.As(err, &ue) {
		return ue.Op + ": " + ue.Err.Error()
	}
	return err.Error()
}

func readCloserOf(r io.Reader) io.ReadCloser {
	if r == nil {
		return nil
	}
	if rc, ok := r.(io.ReadCloser); ok {
		return rc
	}
	return io.NopCloser(r)
}

func (a *agent) proxyRoundTrip(ctx context.Context, origScheme, origHost, path, rawPath, rawQuery, method string, hdr http.Header, body io.Reader, contentLength int64) (*http.Response, error) {
	req, _, err := a.buildRequest(ctx, origScheme, origHost, path, rawPath, rawQuery, method, hdr, body, contentLength)
	if err != nil {
		return nil, err
	}
	resp, err := a.transport.RoundTrip(req)
	if err != nil {
		return nil, fmt.Errorf("rdgw proxy round trip: %w", err)
	}
	return resp, nil
}

// serveHTTP 处理标准 net/http 入站请求（显式代理的明文请求）。
func (a *agent) serveHTTP(w http.ResponseWriter, req *http.Request, origScheme, origHost string) {
	start := time.Now()
	resp, err := a.proxyRoundTrip(req.Context(), origScheme, origHost, req.URL.Path, req.URL.RawPath, req.URL.RawQuery,
		req.Method, req.Header, req.Body, req.ContentLength)
	if err != nil {
		a.stats.httpFailures.Add(1)
		a.logError("http_proxy_failed", "mode", a.cfg.Mode, "method", req.Method, "host", origHost,
			"scheme", origScheme, "status", http.StatusBadGateway,
			"duration_ms", time.Since(start).Milliseconds(), "error", safeError(err))
		http.Error(w, "rdgw proxy failed", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	a.stats.httpRequests.Add(1)
	a.logEvent("http_proxy", "mode", a.cfg.Mode, "method", req.Method, "host", origHost,
		"scheme", origScheme, "status", resp.StatusCode, "duration_ms", time.Since(start).Milliseconds())
	writeResponseHTTP(w, req.Header, resp)
}

func writeResponseHTTP(w http.ResponseWriter, origHdr http.Header, resp *http.Response) {
	skip := hopByHopHeaders(resp.Header, resp.StatusCode == http.StatusSwitchingProtocols)
	for k, values := range resp.Header {
		if skip[k] {
			continue
		}
		for _, v := range values {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	if resp.StatusCode == http.StatusSwitchingProtocols {
		if err := relayHTTPUpgrade(w, resp); err != nil {
			return
		}
		return
	}
	// 逐块 flush 保证 SSE 等流式响应不被缓冲。
	_, _ = io.Copy(&flushWriter{w: w}, resp.Body)
}

type flushWriter struct {
	w io.Writer
}

func (f *flushWriter) Write(p []byte) (int, error) {
	n, err := f.w.Write(p)
	if flusher, ok := f.w.(http.Flusher); ok {
		flusher.Flush()
	}
	return n, err
}

func relayHTTPUpgrade(w http.ResponseWriter, resp *http.Response) error {
	rwc, ok := resp.Body.(io.ReadWriteCloser)
	if !ok {
		return errors.New("upstream 101 response body is not bidirectional")
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		return errors.New("response writer does not support hijack")
	}
	conn, buf, err := hj.Hijack()
	if err != nil {
		return err
	}
	_ = buf.Flush()
	// 101 响应头已在 w.WriteHeader 中写入；双向转发 WebSocket 帧。
	// buf.Reader 保留了 Hijack 前已预读的客户端帧，避免升级后的早期数据丢失。
	relayConnections(&prefixConn{Conn: conn, r: buf.Reader}, rwc)
	_ = conn.Close()
	_ = rwc.Close()
	return nil
}

// serveConnHTTP 在原始连接上按 HTTP/1.1 keep-alive 循环读取请求，
// 用于透明拦截的明文连接与 MITM 解密后的 TLS 连接。
func (a *agent) serveConnHTTP(conn net.Conn, br *bufio.Reader, defaultScheme, defaultHost string) {
	for {
		// 等待下一个请求头期间设置空闲超时，读完请求头后清除，避免影响长连接请求体/流式传输。
		if a.httpIdleTimeout > 0 {
			_ = conn.SetReadDeadline(time.Now().Add(a.httpIdleTimeout))
		}
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		_ = conn.SetReadDeadline(time.Time{})
		if a.forwardOneHTTPRequest(conn, req, defaultScheme, defaultHost) {
			return
		}
	}
}

// forwardOneHTTPRequest 转发单个已读出的 HTTP/1.1 请求，返回是否应结束连接。
// 透明模式需要先读出首个请求判断 client ID，再决定走 rdgw 还是直连原目标。
func (a *agent) forwardOneHTTPRequest(conn net.Conn, req *http.Request, defaultScheme, defaultHost string) bool {
	origHost := req.Host
	if origHost == "" {
		origHost = defaultHost
	}
	scheme := defaultScheme
	if scheme == "" {
		scheme = "http"
	}
	start := time.Now()
	resp, err := a.proxyRoundTrip(req.Context(), scheme, origHost, req.URL.Path, req.URL.RawPath, req.URL.RawQuery,
		req.Method, req.Header, req.Body, req.ContentLength)
	if err != nil {
		a.stats.httpFailures.Add(1)
		a.logError("http_proxy_failed", "mode", a.cfg.Mode, "method", req.Method, "host", origHost,
			"scheme", scheme, "status", http.StatusBadGateway,
			"duration_ms", time.Since(start).Milliseconds(), "error", safeError(err))
		_ = writeSimpleResponse(conn, http.StatusBadGateway, "rdgw proxy failed")
		return true
	}
	a.stats.httpRequests.Add(1)
	a.logEvent("http_proxy", "mode", a.cfg.Mode, "method", req.Method, "host", origHost,
		"scheme", scheme, "status", resp.StatusCode, "duration_ms", time.Since(start).Milliseconds())
	done := writeResponseConn(conn, req.Header, resp)
	closeBody := resp.Body.Close
	_ = closeBody()
	return done || req.Close
}

func writeResponseConn(conn net.Conn, origHdr http.Header, resp *http.Response) (upgrade bool) {
	if resp.StatusCode == http.StatusSwitchingProtocols {
		// 101 升级：先写原始响应头，再把连接交给双向转发。
		headerOnly := *resp
		headerOnly.Header = filterResponseHeaders(resp.Header, true)
		headerOnly.Body = nil
		_ = headerOnly.Write(conn)
		rwc, ok := resp.Body.(io.ReadWriteCloser)
		if !ok {
			_ = resp.Body.Close()
			return true
		}
		relayConnections(conn, rwc)
		_ = rwc.Close()
		return true
	}
	// 原始连接必须保留 HTTP 消息分帧；Response.Write 会依据 ContentLength
	// 和 TransferEncoding 自动写出 Content-Length 或 chunked 结束块。
	out := *resp
	out.Header = filterResponseHeaders(resp.Header, false)
	if origHdr.Get("Connection") == "close" {
		out.Header.Set("Connection", "close")
	}
	if err := out.Write(conn); err != nil {
		return true
	}
	return false
}

func writeSimpleResponse(conn net.Conn, status int, msg string) error {
	resp := &http.Response{
		StatusCode: status,
		ProtoMajor: 1,
		ProtoMinor: 1,
		Header:     http.Header{"Content-Type": []string{"text/plain; charset=utf-8"}},
		Body:       io.NopCloser(strings.NewReader(msg + "\n")),
	}
	return resp.Write(conn)
}

func hostWithoutPort(authority string) string {
	authority = strings.TrimSpace(authority)
	if h, _, err := net.SplitHostPort(authority); err == nil {
		return strings.Trim(h, "[]")
	}
	return strings.Trim(authority, "[]")
}
