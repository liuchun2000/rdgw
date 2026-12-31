package main

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

type blockingReadCloser struct {
	closed chan struct{}
	once   sync.Once
}

func (b *blockingReadCloser) Read([]byte) (int, error) {
	<-b.closed
	return 0, errors.New("closed")
}

func (b *blockingReadCloser) Close() error {
	b.once.Do(func() { close(b.closed) })
	return nil
}

func TestIdleTimeoutBodyClosesStalledResponse(t *testing.T) {
	body := &blockingReadCloser{closed: make(chan struct{})}
	wrapped := &idleTimeoutBody{ReadCloser: body, timeout: 20 * time.Millisecond}
	_, err := wrapped.Read(make([]byte, 1))
	if err == nil || !strings.Contains(err.Error(), "idle timeout") {
		t.Fatalf("Read error = %v, want idle timeout", err)
	}
	select {
	case <-body.closed:
	default:
		t.Fatal("underlying response body was not closed")
	}
}

func TestIdleTimeoutBodyDisabled(t *testing.T) {
	body := io.NopCloser(strings.NewReader("ok"))
	wrapped := &idleTimeoutBody{ReadCloser: body}
	buf := make([]byte, 2)
	n, err := wrapped.Read(buf)
	if err != nil || n != 2 || string(buf) != "ok" {
		t.Fatalf("Read = (%d, %q, %v), want (2, %q, nil)", n, buf, err, "ok")
	}
}

func TestTransportDialerUsesRequestAddress(t *testing.T) {
	var gotNetwork, gotAddress string
	transport := newTransport(func(_ context.Context, network, address string) (net.Conn, error) {
		gotNetwork, gotAddress = network, address
		return nil, errors.New("stop")
	}, proxyConfig{})
	if transport.TLSClientConfig.ServerName != "" {
		t.Fatalf("shared transport must derive TLS server name from request URL")
	}
	_, err := transport.DialContext(context.Background(), "tcp", "service.internal:443")
	if err == nil || gotNetwork != "tcp" || gotAddress != "service.internal:443" {
		t.Fatalf("DialContext = network %q address %q error %v", gotNetwork, gotAddress, err)
	}
}

// 回归：%2F 等编码路径必须原样转发到上游，不能被解码后丢失语义
func TestTargetPathPreservesEscaping(t *testing.T) {
	cases := map[string]string{
		"/client/foo/https/example.com/api/v1/a%2Fb":     "/api/v1/a%2Fb",
		"/client/foo/https/example.com/x%3Fy/z":          "/x%3Fy/z",
		"/client/foo/https/example.com":                  "/",
		"/client/foo/wss/services.test/exec%20container": "/exec%20container",
	}
	for raw, want := range cases {
		req := httptest.NewRequest(http.MethodGet, raw, nil)
		got, err := targetPath(req)
		if err != nil {
			t.Fatalf("targetPath(%q) error: %v", raw, err)
		}
		if got != want {
			t.Fatalf("targetPath(%q) = %q, want %q", raw, got, want)
		}
	}
	// 模拟真实转发场景：Path 是解码值、RawPath 保留编码语义（如 %2F）
	req := &http.Request{Method: http.MethodGet, URL: &url.URL{Path: "/client/foo/https/host/a/b", RawPath: "/client/foo/https/host/a%2Fb"}}
	got, err := targetPath(req)
	if err != nil {
		t.Fatalf("targetPath error: %v", err)
	}
	if got != "/a%2Fb" {
		t.Fatalf("targetPath = %q, want /a%%2Fb", got)
	}
}

// 回归：IPv6 裸地址缺端口时 Host authority 必须带方括号
func TestNormalizeTargetIPv6Authority(t *testing.T) {
	_, _, authority, err := normalizeTarget("http", "::1")
	if err != nil {
		t.Fatalf("normalizeTarget error: %v", err)
	}
	if authority != "[::1]" {
		t.Fatalf("authority = %q, want [::1]", authority)
	}
	_, _, authority, err = normalizeTarget("https", "[2001:db8::1]:8443")
	if err != nil {
		t.Fatalf("normalizeTarget error: %v", err)
	}
	if authority != "[2001:db8::1]:8443" {
		t.Fatalf("authority = %q, want [2001:db8::1]:8443", authority)
	}
}

// 回归：X-Forwarded-Proto 必须跟随目标 scheme，而不是入站请求。
// 入站永远是明文 HTTP（http://proxy/client/...）；若把它带给 wss/https 目标，
// 目标侧网关会当成 http 请求并返回 301/308 强制跳转，WebSocket 握手报
// InvalidURI: scheme isn't ws or wss。
func TestApplyRewriteForwardedProtoFollowsTargetScheme(t *testing.T) {
	cases := []struct {
		name         string
		targetScheme string
		inboundProto string
		wantProto    string
	}{
		{name: "wss target over plain inbound", targetScheme: "https", inboundProto: "http", wantProto: "https"},
		{name: "https target over plain inbound", targetScheme: "https", inboundProto: "", wantProto: "https"},
		{name: "ws target keeps plain http", targetScheme: "http", inboundProto: "https", wantProto: "http"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			in := httptest.NewRequest(http.MethodGet,
				"http://10.0.0.1:8124/client/foo/wss/service.internal/api/v1/um/execContainer?clusterId=js1", nil)
			in.RemoteAddr = "192.0.2.9:41234"
			if tc.inboundProto != "" {
				in.Header.Set("X-Forwarded-Proto", tc.inboundProto)
			}
			out := in.Clone(context.Background())
			pr := &httputil.ProxyRequest{In: in, Out: out}
			target := &url.URL{Scheme: tc.targetScheme, Host: "service.internal"}
			applyRewrite(pr, target, "service.internal", "/api/v1/um/execContainer", "/api/v1/um/execContainer", tc.targetScheme)

			if got := out.URL.Scheme; got != tc.targetScheme {
				t.Fatalf("out scheme = %q, want %q", got, tc.targetScheme)
			}
			if got := out.URL.Host; got != "service.internal" {
				t.Fatalf("out url host = %q, want service.internal", got)
			}
			if got := out.URL.Path; got != "/api/v1/um/execContainer" {
				t.Fatalf("out path = %q, want /api/v1/um/execContainer", got)
			}
			if got := out.Host; got != "service.internal" {
				t.Fatalf("out Host = %q, want service.internal", got)
			}
			if got := out.Header.Get("X-Forwarded-Proto"); got != tc.wantProto {
				t.Fatalf("X-Forwarded-Proto = %q, want %q", got, tc.wantProto)
			}
			if got := out.Header.Get("X-Forwarded-Host"); got != "service.internal" {
				t.Fatalf("X-Forwarded-Host = %q, want service.internal", got)
			}
			if got := out.Header.Get("X-Forwarded-For"); !strings.Contains(got, "192.0.2.9") {
				t.Fatalf("X-Forwarded-For = %q, want client IP", got)
			}
		})
	}
}

func TestNormalizeTargetRejectsInvalidHostCharacters(t *testing.T) {
	for _, host := range []string{"a/b", `a\\b`, "user@host", "host?query", "host#fragment", "host%2fpath", "host\tname"} {
		if _, _, _, err := normalizeTarget("http", host); err == nil {
			t.Fatalf("normalizeTarget(%q) accepted invalid host", host)
		}
	}
	if _, _, _, err := normalizeTarget("http", "service.internal"); err != nil {
		t.Fatalf("normalizeTarget valid host failed: %v", err)
	}
}

func TestResolveProxyTargetHeaderMode(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "http://proxy:8124/api/v1/a%2Fb?k=1", nil)
	req.Header.Set(clientIDHeader, "foo")
	req.Header.Set(hostHeader, "internal.example.com:8443")
	req.Header.Set(schemeHeader, "HTTPS")

	got, err := resolveProxyTarget(req)
	if err != nil {
		t.Fatalf("resolveProxyTarget error: %v", err)
	}
	want := proxyTarget{
		clientKey:     "foo",
		scheme:        "https",
		hostAuthority: "internal.example.com:8443",
		pathEscaped:   "/api/v1/a%2Fb",
	}
	if got != want {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}

func TestResolveProxyTargetLegacyMode(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet,
		"http://proxy:8124/client/foo/wss/svc.internal:8443/a%2Fb?k=1", nil)
	req.SetPathValue("id", "foo")
	req.SetPathValue("scheme", "wss")
	req.SetPathValue("host", "svc.internal:8443")
	got, err := resolveProxyTarget(req)
	if err != nil {
		t.Fatalf("resolveProxyTarget error: %v", err)
	}
	want := proxyTarget{
		clientKey:     "foo",
		scheme:        "wss",
		hostAuthority: "svc.internal:8443",
		pathEscaped:   "/a%2Fb",
	}
	if got != want {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}

func TestResolveProxyTargetLegacyValidation(t *testing.T) {
	cases := []struct {
		name       string
		id, scheme string
		wantScheme string
		wantErr    string
	}{
		{name: "uppercase scheme", id: "foo", scheme: "HTTPS", wantScheme: "https"},
		{name: "invalid client id with slash", id: "foo/bar", scheme: "http", wantErr: "invalid client ID"},
		{name: "invalid client id too long", id: strings.Repeat("a", 129), scheme: "http", wantErr: "invalid client ID"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet,
				"http://proxy:8124/client/foo/http/svc.internal:8443/a%2Fb?k=1", nil)
			req.SetPathValue("id", tc.id)
			req.SetPathValue("scheme", tc.scheme)
			req.SetPathValue("host", "svc.internal:8443")
			got, err := resolveProxyTarget(req)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("resolveProxyTarget error = %v, want containing %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got.scheme != tc.wantScheme {
				t.Fatalf("scheme = %q, want %q", got.scheme, tc.wantScheme)
			}
			if got.pathEscaped != "/a%2Fb" || got.hostAuthority != "svc.internal:8443" {
				t.Fatalf("unexpected target: %+v", got)
			}
		})
	}
}

func TestParsePeers(t *testing.T) {
	got, err := parsePeers("a:tok-a:wss://peer-a.example/connect, b:tok-b:ws://peer-b.example/connect")
	if err != nil {
		t.Fatal(err)
	}
	want := []peerSpec{
		{id: "a", token: "tok-a", url: "wss://peer-a.example/connect"},
		{id: "b", token: "tok-b", url: "ws://peer-b.example/connect"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("parsePeers = %+v, want %+v", got, want)
	}
	if empty, err := parsePeers(""); err != nil || len(empty) != 0 {
		t.Fatalf("empty peers = %+v, err=%v", empty, err)
	}
	for _, raw := range []string{"a:tok", "a::ws://x", ":tok:ws://x", "a:tok:", "a:tok:ws://x,", ",a:tok:ws://x"} {
		if _, err := parsePeers(raw); err == nil {
			t.Fatalf("parsePeers(%q) should fail", raw)
		}
	}
}

func TestResolveProxyTargetHeaderCountGating(t *testing.T) {
	cases := []struct {
		name    string
		headers map[string]string
		url     string
		wantErr string
	}{
		{
			name:    "only client header",
			headers: map[string]string{clientIDHeader: "foo"},
			url:     "http://proxy:8124/client/foo/http/svc.internal/api",
			wantErr: "must be provided together",
		},
		{
			name:    "client and host headers",
			headers: map[string]string{clientIDHeader: "foo", hostHeader: "svc.internal"},
			url:     "http://proxy:8124/api",
			wantErr: "must be provided together",
		},
		{
			name:    "scheme and host headers",
			headers: map[string]string{schemeHeader: "https", hostHeader: "svc.internal"},
			url:     "http://proxy:8124/api",
			wantErr: "must be provided together",
		},
		{
			name: "duplicate client header",
			headers: map[string]string{
				clientIDHeader: "foo", hostHeader: "svc.internal", schemeHeader: "http",
			},
			wantErr: "exactly one value",
		},
		{
			name: "invalid client id with slash",
			headers: map[string]string{
				clientIDHeader: "foo/bar", hostHeader: "svc.internal", schemeHeader: "http",
			},
			wantErr: "invalid Rdgw-Client-Id",
		},
		{
			name: "invalid client id too long",
			headers: map[string]string{
				clientIDHeader: strings.Repeat("a", 129), hostHeader: "svc.internal", schemeHeader: "http",
			},
			wantErr: "invalid Rdgw-Client-Id",
		},
		{
			name: "invalid scheme",
			headers: map[string]string{
				clientIDHeader: "foo", hostHeader: "svc.internal", schemeHeader: "ftp",
			},
			wantErr: "invalid target",
		},
		{
			name: "invalid host authority",
			headers: map[string]string{
				clientIDHeader: "foo", hostHeader: "user@svc.internal", schemeHeader: "http",
			},
			wantErr: "invalid target",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rawURL := tc.url
			if rawURL == "" {
				rawURL = "http://proxy:8124/api"
			}
			req := httptest.NewRequest(http.MethodGet, rawURL, nil)
			for name, value := range tc.headers {
				req.Header.Set(name, value)
			}
			if tc.name == "duplicate client header" {
				req.Header.Add(clientIDHeader, "bar")
			}
			_, err := resolveProxyTarget(req)
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("resolveProxyTarget error = %v, want containing %q", err, tc.wantErr)
			}
		})
	}
}

func TestValidProxyClientIDLengthLimit(t *testing.T) {
	if !validProxyClientID(strings.Repeat("a", 128)) {
		t.Fatal("128-byte client ID should be accepted")
	}
	if validProxyClientID(strings.Repeat("a", 129)) {
		t.Fatal("129-byte client ID should be rejected")
	}
}

func TestResolveProxyTargetNoRoute(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "http://proxy:8124/api/status", nil)
	if _, err := resolveProxyTarget(req); !errors.Is(err, errNoProxyRoute) {
		t.Fatalf("error = %v, want errNoProxyRoute", err)
	}
}

// 入口路由头与调用方 token 仅用于代理入口，转发时必须一并剥离。
func TestApplyRewriteStripsRoutingHeaders(t *testing.T) {
	in := httptest.NewRequest(http.MethodGet, "http://10.0.0.1:8124/api/status", nil)
	in.RemoteAddr = "192.0.2.9:41234"
	in.Header.Set(proxyTokenHeader, "caller-secret")
	in.Header.Set(clientIDHeader, "foo")
	in.Header.Set(hostHeader, "internal.example.com:8443")
	in.Header.Set(schemeHeader, "https")
	in.Header.Set("Authorization", "Basic dXNlcjpwYXNz")

	out := in.Clone(context.Background())
	pr := &httputil.ProxyRequest{In: in, Out: out}
	applyRewrite(pr, &url.URL{Scheme: "https", Host: "internal.example.com:8443"},
		"internal.example.com:8443", "/api/status", "/api/status", "https")

	for _, name := range append(append([]string(nil), proxyRouteHeaders...), proxyTokenHeader) {
		if got := out.Header.Get(name); got != "" {
			t.Fatalf("%s leaked upstream: %q", name, got)
		}
	}
	if got := out.Header.Get("Authorization"); got != "Basic dXNlcjpwYXNz" {
		t.Fatalf("Authorization header = %q, want preserved", got)
	}
	if got := out.Host; got != "internal.example.com:8443" {
		t.Fatalf("out Host = %q, want internal.example.com:8443", got)
	}
	if got := out.Header.Get("X-Forwarded-Proto"); got != "https" {
		t.Fatalf("X-Forwarded-Proto = %q, want https", got)
	}
}

// 回归：countFlag 必须同时识别 -x 和 --x 形式，且 -- 后停止扫描
func TestCountFlagDoubleDash(t *testing.T) {
	oldArgs := os.Args
	defer func() { os.Args = oldArgs }()
	os.Args = []string{"prog", "--listen", ":1", "-listen=:2", "--", "--listen"}
	if countFlag("listen") != 2 {
		t.Fatalf("countFlag = %d, want 2", countFlag("listen"))
	}
}

// 保证字符串处理函数满足调用假设（避免未来重构静默破坏 SOCKS5 域名校验）
func TestDomainValidation(t *testing.T) {
	invalid := []string{"", strings.Repeat("a", 254), "bad\x00host", "bad\rhost", "bad\nhost"}
	for _, d := range invalid {
		if validDomain(d) {
			t.Fatalf("domain %q should be invalid", d)
		}
	}
	if !validDomain("example.com") {
		t.Fatalf("example.com should be valid")
	}
}
