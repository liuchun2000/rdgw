package main

import (
	"container/list"
	"context"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/liuchun2000/rdgw"
	"github.com/liuchun2000/rdgw/metrics"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"github.com/sirupsen/logrus"
)

var counter int64

const (
	// proxyTokenHeader 是调用方访问代理入口时携带的 token 请求头。
	// 使用独立头而不是 Authorization，避免与上游业务鉴权头冲突；转发前会被剥离。
	proxyTokenHeader = "X-Proxy-Token"
	// 以下三个头齐全时启用头路由模式：URL 只表示目标路径，client/scheme/host 全部来自请求头。
	clientIDHeader = "Rdgw-Client-Id"
	hostHeader     = "Rdgw-Host"
	schemeHeader   = "Rdgw-Scheme"
)

// proxyRouteHeaders 同时用于路由模式判定和转发前剥离，避免两处规则不一致。
var proxyRouteHeaders = []string{clientIDHeader, hostHeader, schemeHeader}

type authStore struct {
	mu            sync.RWMutex
	snapshot      authSnapshot
	authFile      string
	originFile    string
	proxyAuthFile string
}

type authSnapshot struct {
	tokens      map[string][]string
	origins     map[string]struct{}
	proxyTokens []string
}

func (a *authStore) reload() error {
	var raw map[string][]string
	if a.authFile != "" {
		data, err := os.ReadFile(a.authFile)
		if err != nil {
			return err
		}
		if err := json.Unmarshal(data, &raw); err != nil {
			return err
		}
	}
	next := make(map[string][]string, len(raw))
	for id, tokens := range raw {
		if id == "" || len(tokens) == 0 {
			return fmt.Errorf("invalid client auth entry")
		}
		for _, token := range tokens {
			if token == "" {
				return fmt.Errorf("empty client token")
			}
		}
		next[id] = append([]string(nil), tokens...)
	}
	origins := map[string]struct{}{}
	if a.originFile != "" {
		data, err := os.ReadFile(a.originFile)
		if err != nil {
			return err
		}
		var values []string
		if err := json.Unmarshal(data, &values); err != nil {
			return err
		}
		for _, origin := range values {
			if origin != "" {
				origins[origin] = struct{}{}
			}
		}
	}
	// 调用方 token 列表与 client token 分开存放，未配置该文件时入口保持兼容模式
	var proxyTokens []string
	if a.proxyAuthFile != "" {
		data, err := os.ReadFile(a.proxyAuthFile)
		if err != nil {
			return err
		}
		var values []string
		if err := json.Unmarshal(data, &values); err != nil {
			return err
		}
		if len(values) == 0 {
			return fmt.Errorf("proxy auth file contains no tokens")
		}
		for _, token := range values {
			if token == "" {
				return fmt.Errorf("empty proxy token")
			}
			proxyTokens = append(proxyTokens, token)
		}
	}
	a.mu.Lock()
	a.snapshot = authSnapshot{tokens: next, origins: origins, proxyTokens: proxyTokens}
	a.mu.Unlock()
	return nil
}

func (a *authStore) authorize(req *http.Request) (string, bool, error) {
	id, token := req.Header.Get("X-Tunnel-ID"), req.Header.Get("X-Tunnel-Token")
	a.mu.RLock()
	snapshot := a.snapshot
	origin := req.Header.Get("Origin")
	_, originOK := snapshot.origins[origin]
	ok := false
	for _, candidate := range snapshot.tokens[id] {
		if len(candidate) == len(token) && subtle.ConstantTimeCompare([]byte(candidate), []byte(token)) == 1 {
			ok = true
		}
	}
	a.mu.RUnlock()
	if origin != "" && !originOK {
		return id, false, nil
	}
	if a.authFile == "" {
		return id, id != "", nil
	}
	if id == "" || token == "" {
		return id, false, nil
	}
	return id, ok, nil
}

// authorizeProxyToken 校验调用方 token。
// 未配置 -proxy-auth-file 时返回 true，保持仅依赖网络边界的兼容模式；
// 已配置但快照为空（尚未加载或重载失败）时拒绝，避免配置失效时自动放开。
func (a *authStore) authorizeProxyToken(token string) bool {
	if a.proxyAuthFile == "" {
		return true
	}
	a.mu.RLock()
	snapshot := a.snapshot
	a.mu.RUnlock()
	if token == "" {
		return false
	}
	ok := false
	for _, candidate := range snapshot.proxyTokens {
		if len(candidate) == len(token) && subtle.ConstantTimeCompare([]byte(candidate), []byte(token)) == 1 {
			ok = true
		}
	}
	return ok
}

// authorizeProxyRequest 从 HTTP 请求头取出调用方 token 并校验。
func (a *authStore) authorizeProxyRequest(req *http.Request) bool {
	return a.authorizeProxyToken(req.Header.Get(proxyTokenHeader))
}

func normalizeTarget(scheme, rawHost string) (string, string, string, error) {
	if scheme != "http" && scheme != "https" && scheme != "ws" && scheme != "wss" {
		return "", "", "", fmt.Errorf("unsupported scheme")
	}
	if rawHost == "" || strings.ContainsAny(rawHost, "\r\n\x00") {
		return "", "", "", fmt.Errorf("invalid host")
	}
	host, port := rawHost, 80
	hostAuthority := rawHost
	hasExplicitPort := false
	if scheme == "https" || scheme == "wss" {
		port = 443
	}
	if h, p, err := net.SplitHostPort(rawHost); err == nil {
		host = h
		hasExplicitPort = true
		parsed, err := strconv.Atoi(p)
		if err != nil || parsed < 1 || parsed > 65535 {
			return "", "", "", fmt.Errorf("invalid port")
		}
		port = parsed
	} else if strings.Count(rawHost, ":") > 1 {
		host = strings.Trim(rawHost, "[]")
		if net.ParseIP(host) == nil {
			return "", "", "", fmt.Errorf("invalid host")
		}
	} else if strings.Contains(rawHost, ":") {
		return "", "", "", fmt.Errorf("invalid host authority")
	}
	if host == "" {
		return "", "", "", fmt.Errorf("invalid host")
	}
	if strings.ContainsAny(host, "/\\@?#%\x00\r\n\t ") {
		return "", "", "", fmt.Errorf("invalid host")
	}
	if !hasExplicitPort {
		if strings.Contains(host, ":") {
			// IPv6 裸地址缺端口时 Host authority 必须加方括号
			hostAuthority = "[" + host + "]"
		}
	}
	return host, net.JoinHostPort(host, strconv.Itoa(port)), hostAuthority, nil
}

func countFlag(name string) int {
	count := 0
	for i := 1; i < len(os.Args); i++ {
		arg := os.Args[i]
		if arg == "--" {
			break
		}
		if arg == "-"+name || arg == "--"+name || strings.HasPrefix(arg, "-"+name+"=") || strings.HasPrefix(arg, "--"+name+"=") {
			count++
		}
	}
	return count
}

func loadRoots(path string) (*x509.CertPool, error) {
	if path == "" {
		return nil, nil
	}
	data, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return nil, err
	}
	roots, err := x509.SystemCertPool()
	if err != nil || roots == nil {
		roots = x509.NewCertPool()
	}
	if !roots.AppendCertsFromPEM(data) {
		return nil, fmt.Errorf("no certificates found in CA file")
	}
	return roots, nil
}

func validateListenAddress(address string) error {
	_, port, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	parsed, err := strconv.Atoi(port)
	if err != nil || parsed < 1 || parsed > 65535 {
		return fmt.Errorf("invalid port")
	}
	return nil
}

// proxyConfig controls the example proxy's resource, caller auth, and upstream TLS policy.
type proxyConfig struct {
	verify                bool
	roots                 *x509.CertPool
	idleTimeout           time.Duration
	responseHeaderTimeout time.Duration
	httpLimit             chan struct{}
	socksLimit            chan struct{}
	transports            *transportPool
	proxyAuth             *authStore
}

// maxPooledTransports 是 transportPool 默认保留的 client transport 数量上限。
// client ID 可由调用方指定，必须设置上限避免 map 随请求无限增长。
const maxPooledTransports = 1024

type transportPool struct {
	mu      sync.Mutex
	entries map[string]*list.Element // clientKey -> *transportEntry
	lru     *list.List               // 前端为最近使用
	max     int                      // 0 表示使用 maxPooledTransports
}

type transportEntry struct {
	clientKey string
	transport *http.Transport
}

func (p *transportPool) capacity() int {
	if p.max > 0 {
		return p.max
	}
	return maxPooledTransports
}

func (p *transportPool) get(clientKey string, server *rdgw.Server, cfg proxyConfig) *http.Transport {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.entries == nil {
		p.entries = make(map[string]*list.Element)
	}
	if p.lru == nil {
		p.lru = list.New()
	}
	if elem, ok := p.entries[clientKey]; ok {
		p.lru.MoveToFront(elem)
		return elem.Value.(*transportEntry).transport
	}
	dialer := server.Dialer(clientKey)
	transport := newTransport(dialer, cfg)
	elem := p.lru.PushFront(&transportEntry{clientKey: clientKey, transport: transport})
	p.entries[clientKey] = elem
	for p.lru.Len() > p.capacity() {
		oldest := p.lru.Back()
		if oldest == nil {
			break
		}
		p.lru.Remove(oldest)
		evicted := oldest.Value.(*transportEntry)
		delete(p.entries, evicted.clientKey)
		evicted.transport.CloseIdleConnections()
	}
	return transport
}

func (p *transportPool) close() {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, elem := range p.entries {
		elem.Value.(*transportEntry).transport.CloseIdleConnections()
	}
	p.entries = nil
	p.lru = nil
}

func newTransport(dialer rdgw.Dialer, cfg proxyConfig) *http.Transport {
	transport := &http.Transport{
		Proxy:                 nil,
		ForceAttemptHTTP2:     false,
		MaxIdleConns:          64,
		MaxIdleConnsPerHost:   16,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   15 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		ResponseHeaderTimeout: cfg.responseHeaderTimeout,
		TLSClientConfig: &tls.Config{
			RootCAs:            cfg.roots,
			InsecureSkipVerify: !cfg.verify,
			MinVersion:         tls.VersionTLS12,
		},
	}
	transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		return dialer(ctx, network, address)
	}
	return transport
}

type idleTimeoutTransport struct {
	base    http.RoundTripper
	timeout time.Duration
}

func (t idleTimeoutTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := t.base.RoundTrip(req)
	if err != nil || resp == nil || resp.Body == nil || resp.StatusCode == http.StatusSwitchingProtocols {
		return resp, err
	}
	resp.Body = &idleTimeoutBody{ReadCloser: resp.Body, timeout: t.timeout}
	return resp, nil
}

type idleTimeoutBody struct {
	io.ReadCloser
	timeout  time.Duration
	timedOut atomic.Bool
}

func (b *idleTimeoutBody) Read(p []byte) (int, error) {
	if b.timeout <= 0 {
		return b.ReadCloser.Read(p)
	}
	timer := time.AfterFunc(b.timeout, func() {
		b.timedOut.Store(true)
		_ = b.ReadCloser.Close()
	})
	n, err := b.ReadCloser.Read(p)
	timer.Stop()
	if b.timedOut.Load() && n == 0 {
		return 0, fmt.Errorf("upstream response idle timeout after %s", b.timeout)
	}
	return n, err
}

// proxyTarget 是统一解析后的代理路由信息，老格式 URL 与三头格式共用同一套转发流程。
type proxyTarget struct {
	clientKey     string
	scheme        string
	hostAuthority string
	pathEscaped   string
}

// errNoProxyRoute 表示请求未命中任何代理路由（既没有路由头，也不是老格式 /client/... 路径）。
var errNoProxyRoute = errors.New("no proxy route")

// resolveProxyTarget 按路由头是否齐全选择代理入口格式：
// 三个头齐全时 URL 仅表示目标路径（含查询串），路由信息全部取自头；
// 一个都不带时按老格式 /client/{id}/{scheme}/{host}/... 解析且不读取路由头；
// 只带其中一部分时直接拒绝，避免头与路径混搭产生歧义。
func resolveProxyTarget(req *http.Request) (proxyTarget, error) {
	present := 0
	for _, name := range proxyRouteHeaders {
		if len(req.Header.Values(name)) > 0 {
			present++
		}
	}
	switch present {
	case 0:
		clientKey := req.PathValue("id")
		if clientKey == "" {
			return proxyTarget{}, errNoProxyRoute
		}
		if !validProxyClientID(clientKey) {
			return proxyTarget{}, fmt.Errorf("invalid client ID in path")
		}
		scheme := strings.ToLower(strings.TrimSpace(req.PathValue("scheme")))
		pathEscaped, err := targetPath(req)
		if err != nil {
			return proxyTarget{}, fmt.Errorf("invalid proxy path: %w", err)
		}
		_, _, hostAuthority, err := normalizeTarget(scheme, req.PathValue("host"))
		if err != nil {
			return proxyTarget{}, fmt.Errorf("invalid target: %w", err)
		}
		return proxyTarget{
			clientKey:     clientKey,
			scheme:        scheme,
			hostAuthority: hostAuthority,
			pathEscaped:   pathEscaped,
		}, nil
	case len(proxyRouteHeaders):
		for _, name := range proxyRouteHeaders {
			if len(req.Header.Values(name)) != 1 {
				return proxyTarget{}, fmt.Errorf("%s must have exactly one value", name)
			}
		}
		clientKey := req.Header.Get(clientIDHeader)
		if !validProxyClientID(clientKey) {
			return proxyTarget{}, fmt.Errorf("invalid %s", clientIDHeader)
		}
		scheme := strings.ToLower(strings.TrimSpace(req.Header.Get(schemeHeader)))
		_, _, hostAuthority, err := normalizeTarget(scheme, req.Header.Get(hostHeader))
		if err != nil {
			return proxyTarget{}, fmt.Errorf("invalid target: %w", err)
		}
		pathEscaped := req.URL.EscapedPath()
		if !strings.HasPrefix(pathEscaped, "/") {
			pathEscaped = "/" + pathEscaped
		}
		return proxyTarget{
			clientKey:     clientKey,
			scheme:        scheme,
			hostAuthority: hostAuthority,
			pathEscaped:   pathEscaped,
		}, nil
	default:
		return proxyTarget{}, fmt.Errorf("%s, %s and %s must be provided together",
			clientIDHeader, hostHeader, schemeHeader)
	}
}

// validProxyClientID 校验头形式传入的 client ID。
// 上限与 SOCKS5 用户名字段一致（128 字节），使同一 client ID 在 HTTP/WS 与 SOCKS5 入口都能使用。
func validProxyClientID(id string) bool {
	if id == "" || len(id) > 128 {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if c <= ' ' || c == 0x7f || c == '/' || c == '\\' || c == '?' || c == '#' {
			return false
		}
	}
	return true
}

func targetPath(req *http.Request) (string, error) {
	escaped := req.URL.EscapedPath()
	parts := strings.Split(escaped, "/")
	if len(parts) < 5 || parts[1] != "client" {
		return "", fmt.Errorf("invalid proxy path")
	}
	// 保留原始编码：ReverseProxy 的 Rewrite 里直接写回 RawPath，
	// %2F、%3F 这类编码语义不会在转发过程中被二次解码或丢失
	if len(parts) == 5 {
		return "/", nil
	}
	return "/" + strings.Join(parts[5:], "/"), nil
}

// applyRewrite 把内部路径与目标地址写回 ReverseProxy 的出站请求。
//
// X-Forwarded-* 必须按“目标 scheme”推导，不能沿用 SetXForwarded 的入站推导：
// 经 rdgw 的入站请求永远是明文 HTTP（客户端连的是 http://proxy/client/...），
// 若把入站的 X-Forwarded-Proto 原样带给 wss/https 目标，目标侧的 nginx 一类网关
// 会判定“原始请求是 http”并返回 301/308 强制跳转，WebSocket 握手直接失败。
// 同理 X-Forwarded-Host 也改成目标 authority，避免把 proxy 自己的地址泄露给上游，
// 并让网关基于 Host 拼出的跳转地址指向目标而不是 proxy。
func applyRewrite(pr *httputil.ProxyRequest, target *url.URL, hostAuthority, path, pathEscaped, targetScheme string) {
	pr.SetURL(target)
	pr.Out.URL.Path = path
	if path != pathEscaped {
		pr.Out.URL.RawPath = pathEscaped
	}
	pr.Out.Host = hostAuthority
	// 入口鉴权与路由头只用于 proxy 入口，不能透传给任意上游目标
	pr.Out.Header.Del(proxyTokenHeader)
	for _, name := range proxyRouteHeaders {
		pr.Out.Header.Del(name)
	}
	pr.SetXForwarded()
	proto := "http"
	if targetScheme == "https" {
		proto = "https"
	}
	pr.Out.Header.Set("X-Forwarded-Proto", proto)
	pr.Out.Header.Set("X-Forwarded-Host", hostAuthority)
}

func newProxy(server *rdgw.Server, target proxyTarget, cfg proxyConfig) (*httputil.ReverseProxy, error) {
	// Path 存解码值、RawPath 存原始转义值，保证标准库按 RawPath 原样转发
	path, err := url.PathUnescape(target.pathEscaped)
	if err != nil {
		return nil, err
	}
	targetScheme := target.scheme
	if targetScheme == "ws" {
		targetScheme = "http"
	} else if targetScheme == "wss" {
		targetScheme = "https"
	}
	upstream := &url.URL{Scheme: targetScheme, Host: target.hostAuthority}
	pool := cfg.transports
	if pool == nil {
		pool = &transportPool{}
	}
	transport := pool.get(target.clientKey, server, cfg)
	proxy := &httputil.ReverseProxy{
		Transport:     idleTimeoutTransport{base: transport, timeout: cfg.idleTimeout},
		FlushInterval: -1,
		Rewrite: func(pr *httputil.ProxyRequest) {
			applyRewrite(pr, upstream, target.hostAuthority, path, target.pathEscaped, targetScheme)
		},
		ErrorHandler: func(rw http.ResponseWriter, r *http.Request, err error) {
			logrus.Errorf("proxy %s://%s via client %s failed: %v", target.scheme, target.hostAuthority, target.clientKey, err)
			http.Error(rw, "upstream proxy failed: "+err.Error(), http.StatusBadGateway)
		},
	}
	return proxy, nil
}

func proxyRequest(server *rdgw.Server, rw http.ResponseWriter, req *http.Request, target proxyTarget, cfg proxyConfig) string {
	if !tryAcquire(cfg.httpLimit) {
		http.Error(rw, "proxy busy", http.StatusServiceUnavailable)
		return "limit_exceeded"
	}
	metrics.IncProxyHTTPActiveRequests()
	defer metrics.DecProxyHTTPActiveRequests()
	defer release(cfg.httpLimit)
	proxy, err := newProxy(server, target, cfg)
	if err != nil {
		http.Error(rw, "invalid target", http.StatusBadRequest)
		return "invalid_target"
	}
	recorder := &statusRecorder{ResponseWriter: rw}
	proxy.ServeHTTP(recorder, req)
	return httpOutcome(recorder.status)
}

func isWebSocketRequest(req *http.Request) bool {
	return strings.EqualFold(req.Header.Get("Upgrade"), "websocket") &&
		strings.Contains(strings.ToLower(req.Header.Get("Connection")), "upgrade")
}

// proxyAuthHandler 用调用方 token 保护代理监听上的附加端点（如 /metrics）。
func proxyAuthHandler(auth *authStore, next http.Handler) http.Handler {
	return http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
		if auth != nil && !auth.authorizeProxyRequest(req) {
			http.Error(rw, "proxy authentication required", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(rw, req)
	})
}

func dispatch(server *rdgw.Server, rw http.ResponseWriter, req *http.Request, cfg proxyConfig) {
	start := time.Now()
	scheme := strings.ToLower(strings.TrimSpace(req.PathValue("scheme")))
	if scheme == "" {
		scheme = strings.ToLower(strings.TrimSpace(req.Header.Get(schemeHeader)))
	}
	outcome := "unknown"
	defer func() {
		metrics.ObserveProxyHTTPRequest(scheme, outcome, time.Since(start))
	}()
	if cfg.proxyAuth != nil && !cfg.proxyAuth.authorizeProxyRequest(req) {
		outcome = "auth_failed"
		http.Error(rw, "proxy authentication required", http.StatusUnauthorized)
		return
	}
	target, err := resolveProxyTarget(req)
	if err != nil {
		if errors.Is(err, errNoProxyRoute) {
			outcome = "not_found"
			http.NotFound(rw, req)
			return
		}
		outcome = "invalid_target"
		http.Error(rw, err.Error(), http.StatusBadRequest)
		return
	}
	scheme = target.scheme
	if isWebSocketRequest(req) {
		if req.Method != http.MethodGet {
			outcome = "method_not_allowed"
			rw.Header().Set("Allow", http.MethodGet)
			http.Error(rw, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
	}
	outcome = proxyRequest(server, rw, req, target, cfg)
}

// peerSpec 是一条 -peers 配置解析后的 peer 信息。
type peerSpec struct {
	id, token, url string
}

// parsePeers 解析 id:token:url 逗号列表，任何空条目或字段缺失都返回明确错误。
func parsePeers(raw string) ([]peerSpec, error) {
	if raw == "" {
		return nil, nil
	}
	var specs []peerSpec
	for _, entry := range strings.Split(raw, ",") {
		entry = strings.TrimSpace(entry)
		parts := strings.SplitN(entry, ":", 3)
		if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
			return nil, fmt.Errorf("invalid peer entry %q: expected id:token:url", entry)
		}
		specs = append(specs, peerSpec{id: parts[0], token: parts[1], url: parts[2]})
	}
	return specs, nil
}

func main() {
	var (
		addr                  string
		connectAddr           string
		proxyAddr             string
		mode                  string
		rawAddr               string
		httpLimit             int
		socksLimit            int
		idleTimeout           time.Duration
		responseHeaderTimeout time.Duration
		peerID                string
		peerToken             string
		peers                 string
		clientAuthFile        string
		proxyAuthFile         string
		originFile            string
		caFile                string
		peerCAFile            string
		verifyUpstream        bool
		production            bool
		allowInsecureListen   bool
		debug                 bool
	)
	flag.StringVar(&addr, "listen", ":8123", "Listen address")
	flag.StringVar(&connectAddr, "connect-listen", "", "Split mode /connect listen address")
	flag.StringVar(&proxyAddr, "proxy-listen", "", "Split mode /client listen address")
	flag.StringVar(&mode, "listener-mode", "single", "Listener mode: single or split")
	flag.StringVar(&rawAddr, "socks5-listen", "", "SOCKS5 listen address for SSH/any TCP (empty disables)")
	flag.IntVar(&httpLimit, "http-proxy-limit", 256, "Maximum concurrent HTTP/WS proxy requests; 0 means unlimited")
	flag.IntVar(&socksLimit, "socks5-limit", 32, "Maximum concurrent SOCKS5 connections; 0 means unlimited")
	flag.DurationVar(&idleTimeout, "http-idle-timeout", 60*time.Second, "Maximum time without upstream response body data; 0 disables")
	flag.DurationVar(&responseHeaderTimeout, "response-header-timeout", 120*time.Second, "Maximum time to wait for an upstream response header")
	flag.StringVar(&peerID, "id", "", "Peer ID")
	flag.StringVar(&peerToken, "token", "", "Peer Token")
	flag.StringVar(&peers, "peers", "", "Peers format id:token:url,id:token:url")
	flag.StringVar(&clientAuthFile, "client-auth-file", "", "JSON client token file")
	flag.StringVar(&proxyAuthFile, "proxy-auth-file", "", "JSON caller token list for /client and SOCKS5")
	flag.StringVar(&originFile, "origin-allowlist-file", "", "JSON Origin allowlist file")
	flag.StringVar(&caFile, "upstream-ca-file", "", "CA bundle for upstream HTTPS/WSS")
	flag.StringVar(&peerCAFile, "peer-ca-file", "", "CA bundle for verifying peer WSS certificates")
	flag.BoolVar(&verifyUpstream, "upstream-tls-verify", true, "Verify upstream HTTPS/WSS certificates (set =false only for self-signed upstreams)")
	flag.BoolVar(&production, "production", false, "Enable strict production preflight: split mode, client/proxy auth files, upstream TLS verification, no debug")
	flag.BoolVar(&allowInsecureListen, "allow-insecure-listen", false, "Acknowledge insecure non-loopback listener exposure (development only)")
	flag.BoolVar(&debug, "debug", false, "Enable debug logging")
	for _, name := range []string{"listen", "connect-listen", "proxy-listen", "listener-mode"} {
		if countFlag(name) > 1 {
			logrus.Fatalf("duplicate -%s", name)
		}
	}
	flag.Parse()
	// 在启动前注册指标，保证 /metrics 能看到会话/流量计数
	metrics.Register()
	if mode != "single" && mode != "split" {
		logrus.Fatalf("invalid listener mode %q", mode)
	}
	if mode == "split" && (countFlag("listen") > 0 || connectAddr == "" || proxyAddr == "") {
		logrus.Fatal("split mode requires connect-listen and proxy-listen and forbids listen")
	}
	if mode == "single" && (connectAddr != "" || proxyAddr != "") {
		logrus.Fatal("connect-listen and proxy-listen require split mode")
	}
	if mode == "split" && connectAddr == proxyAddr {
		logrus.Fatal("listener addresses must differ")
	}
	addressesToValidate := []string{rawAddr}
	if mode == "single" {
		addressesToValidate = append(addressesToValidate, addr)
	} else {
		addressesToValidate = append(addressesToValidate, connectAddr, proxyAddr)
	}
	for _, address := range addressesToValidate {
		if address != "" && validateListenAddress(address) != nil {
			logrus.Fatalf("invalid listener address %q", address)
		}
	}

	startup := startupConfig{
		production:          production,
		allowInsecureListen: allowInsecureListen,
		mode:                mode,
		listenAddr:          addr,
		connectAddr:         connectAddr,
		proxyAddr:           proxyAddr,
		socksAddr:           rawAddr,
		clientAuthFile:      clientAuthFile,
		proxyAuthFile:       proxyAuthFile,
		originAllowlistFile: originFile,
		upstreamCAFile:      caFile,
		verifyUpstream:      verifyUpstream,
		debug:               debug,
	}
	warnings, err := securityPreflight(startup)
	if err != nil {
		logrus.Fatalf("startup security preflight failed: %v", err)
	}
	for _, line := range startup.startupSummary() {
		logrus.Info(line)
	}
	for _, warning := range warnings {
		logrus.Warn(warning)
	}

	if debug {
		logrus.SetLevel(logrus.DebugLevel)
		// 提醒：-debug 会把隧道明文（含 Cookie/JWT）写入日志，禁止用于生产
		logrus.Warn("debug mode enables PrintTunnelData; tunnel payloads (cookies/JWT) will be logged")
		rdgw.PrintTunnelData = true
	}

	auth := &authStore{authFile: clientAuthFile, originFile: originFile, proxyAuthFile: proxyAuthFile}
	if clientAuthFile != "" || originFile != "" || proxyAuthFile != "" {
		if err := auth.reload(); err != nil {
			logrus.Fatalf("load auth files: %v", err)
		}
	}
	var roots *x509.CertPool
	if caFile != "" {
		var err error
		roots, err = loadRoots(caFile)
		if err != nil {
			logrus.Fatalf("load upstream CA: %v", err)
		}
	}
	var peerRoots *x509.CertPool
	if peerCAFile != "" {
		var err error
		peerRoots, err = loadRoots(peerCAFile)
		if err != nil {
			logrus.Fatalf("load peer CA: %v", err)
		}
	}
	if httpLimit < 0 || socksLimit < 0 {
		logrus.Fatal("proxy limits must be non-negative")
	}
	if idleTimeout < 0 || responseHeaderTimeout < 0 {
		logrus.Fatal("timeouts must be non-negative")
	}
	metrics.SetProxyHTTPLimit(httpLimit)
	metrics.SetProxySOCKS5Limit(socksLimit)
	var httpLimitCh, socksLimitCh chan struct{}
	if httpLimit > 0 {
		httpLimitCh = make(chan struct{}, httpLimit)
	}
	if socksLimit > 0 {
		socksLimitCh = make(chan struct{}, socksLimit)
	}
	proxyCfg := proxyConfig{
		verify:                verifyUpstream,
		roots:                 roots,
		idleTimeout:           idleTimeout,
		responseHeaderTimeout: responseHeaderTimeout,
		httpLimit:             httpLimitCh,
		socksLimit:            socksLimitCh,
		transports:            &transportPool{},
		proxyAuth:             auth,
	}
	handler := rdgw.New(auth.authorize, rdgw.DefaultErrorWriter)
	handler.PeerToken = peerToken
	handler.PeerID = peerID
	if peerRoots != nil {
		// SetPeerTLSConfig 必须在 AddPeer 之前调用
		if err := handler.SetPeerTLSConfig(&tls.Config{RootCAs: peerRoots, MinVersion: tls.VersionTLS12}); err != nil {
			logrus.Fatalf("apply peer TLS config: %v", err)
		}
	}

	peerSpecs, err := parsePeers(peers)
	if err != nil {
		logrus.Fatalf("invalid -peers: %v", err)
	}
	if len(peerSpecs) > 0 && (peerID == "" || peerToken == "") {
		logrus.Fatal("-peers requires -id and -token")
	}
	for _, spec := range peerSpecs {
		handler.AddPeer(spec.url, spec.id, spec.token)
	}

	// 启动 SOCKS5 监听（和 HTTP 监听并行，共用同一个 handler）
	var socks *socks5Listener
	if rawAddr != "" {
		var err error
		socks, err = startSocks5Listener(handler, rawAddr, proxyCfg.socksLimit, auth)
		if err != nil {
			logrus.Fatalf("start socks5 listener failed: %v", err)
		}
	}

	connectRouter := http.NewServeMux()
	connectRouter.HandleFunc("/connect", func(rw http.ResponseWriter, req *http.Request) {
		if req.Method != http.MethodGet || !isWebSocketRequest(req) {
			rw.Header().Set("Allow", http.MethodGet)
			http.Error(rw, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		handler.ServeHTTP(rw, req)
	})
	proxyRouter := http.NewServeMux()
	// 配置 -proxy-auth-file 时 /metrics 与 /client 共用同一调用方 token 校验
	metricsHandler := proxyAuthHandler(auth, promhttp.Handler())
	proxyRouter.HandleFunc("/metrics", func(rw http.ResponseWriter, req *http.Request) {
		metricsHandler.ServeHTTP(rw, req)
	})
	clientHandler := func(rw http.ResponseWriter, req *http.Request) { dispatch(handler, rw, req, proxyCfg) }
	proxyRouter.HandleFunc("/client/{id}/{scheme}/{host}", clientHandler)
	proxyRouter.HandleFunc("/client/{id}/{scheme}/{host}/{path...}", clientHandler)
	// 兜底路由承接三头格式的任意目标路径；/metrics 等具体路由优先级更高，不受影响。
	proxyRouter.HandleFunc("/", clientHandler)
	if mode == "single" {
		// 单监听模式没有独立的内部代理端口，只能与 /connect 共用监听器。
		connectRouter.HandleFunc("/metrics", func(rw http.ResponseWriter, req *http.Request) {
			metricsHandler.ServeHTTP(rw, req)
		})
		connectRouter.HandleFunc("/client/{id}/{scheme}/{host}", clientHandler)
		connectRouter.HandleFunc("/client/{id}/{scheme}/{host}/{path...}", clientHandler)
		connectRouter.HandleFunc("/", clientHandler)
	}
	addresses := []string{addr}
	routers := []*http.ServeMux{connectRouter}
	if mode == "split" {
		addresses = []string{connectAddr, proxyAddr}
		routers = []*http.ServeMux{connectRouter, proxyRouter}
	}
	servers := make([]*http.Server, len(addresses))
	listeners := make([]net.Listener, len(addresses))
	for i, address := range addresses {
		ln, err := net.Listen("tcp", address)
		if err != nil {
			for _, opened := range listeners {
				if opened != nil {
					_ = opened.Close()
				}
			}
			logrus.Fatalf("listen %s: %v", address, err)
		}
		listeners[i] = ln
		servers[i] = &http.Server{Handler: routers[i], ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 1 << 20}
	}
	serveErrors := make(chan error, len(servers))
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if clientAuthFile != "" || originFile != "" || proxyAuthFile != "" {
		hup := make(chan os.Signal, 1)
		signal.Notify(hup, syscall.SIGHUP)
		defer signal.Stop(hup)
		go func() {
			for {
				select {
				case <-ctx.Done():
					return
				case <-hup:
					if err := auth.reload(); err != nil {
						logrus.Errorf("reload auth files: %v", err)
					}
				}
			}
		}()
	}
	for i := range servers {
		go func(i int) {
			if err := servers[i].Serve(listeners[i]); err != nil && err != http.ErrServerClosed {
				serveErrors <- err
			}
		}(i)
	}
	if socks != nil {
		go func() {
			if err := <-socks.Errors(); err != nil {
				serveErrors <- err
			}
		}()
	}
	select {
	case <-ctx.Done():
	case err := <-serveErrors:
		logrus.Errorf("HTTP listener failed: %v", err)
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for _, server := range servers {
		_ = server.Shutdown(shutdownCtx)
	}
	proxyCfg.transports.close()
	if socks != nil {
		_ = socks.Close()
	}
}
