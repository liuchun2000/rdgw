package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/liuchun2000/rdgw"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

func TestE2EHTTPProxy(t *testing.T) {
	env := startE2EEnv(t, e2eOptions{proxy: proxyConfig{
		idleTimeout:           5 * time.Second,
		responseHeaderTimeout: 5 * time.Second,
		httpLimit:             make(chan struct{}, 4),
	}})
	waitForSession(t, env.tunnel, e2eClientID)

	upstream := httptest.NewServer(newE2EEchoHandler())
	defer upstream.Close()
	authority := authorityOf(upstream)
	client := &http.Client{Timeout: 5 * time.Second}

	req, err := http.NewRequest(http.MethodGet,
		env.proxyURL(e2eClientID, "http", authority, "/api/v1/a%2Fb?k=1&k=2"), nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-Trace-Id", "trace-1")
	req.Header.Set("Authorization", "Basic dXNlcjpwYXNz")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET status = %d, want 200", resp.StatusCode)
	}
	if resp.Header.Get("X-Echo-Upstream") != "yes" {
		t.Fatal("response did not come from upstream")
	}
	var got e2eEchoRequest
	if err := json.NewDecoder(resp.Body).Decode(&got); err != nil {
		t.Fatal(err)
	}
	if got.Method != http.MethodGet || got.EscapedPath != "/api/v1/a%2Fb" || got.RawQuery != "k=1&k=2" {
		t.Fatalf("forwarded request = %+v", got)
	}
	if got.Host != authority {
		t.Fatalf("upstream Host = %q, want %q", got.Host, authority)
	}
	if got.Header.Get("X-Trace-Id") != "trace-1" || got.Header.Get("Authorization") != "Basic dXNlcjpwYXNz" {
		t.Fatalf("application headers not forwarded: %+v", got.Header)
	}
	if got.Header.Get("X-Forwarded-Proto") != "http" || got.Header.Get("X-Forwarded-Host") != authority {
		t.Fatalf("X-Forwarded headers = %q / %q", got.Header.Get("X-Forwarded-Proto"), got.Header.Get("X-Forwarded-Host"))
	}
	if got.Header.Get("X-Forwarded-For") == "" {
		t.Fatal("X-Forwarded-For missing")
	}

	postReq, err := http.NewRequest(http.MethodPost, env.proxyURL(e2eClientID, "http", authority, "/items"),
		strings.NewReader("hello tunnel"))
	if err != nil {
		t.Fatal(err)
	}
	postResp, err := client.Do(postReq)
	if err != nil {
		t.Fatal(err)
	}
	defer postResp.Body.Close()
	if postResp.StatusCode != http.StatusOK {
		t.Fatalf("POST status = %d, want 200", postResp.StatusCode)
	}
	var postGot e2eEchoRequest
	if err := json.NewDecoder(postResp.Body).Decode(&postGot); err != nil {
		t.Fatal(err)
	}
	if postGot.Method != http.MethodPost || postGot.Body != "hello tunnel" || postGot.Path != "/items" {
		t.Fatalf("POST forwarded request = %+v", postGot)
	}
}

func TestE2EHTTPSProxy(t *testing.T) {
	upstream := httptest.NewTLSServer(newE2EEchoHandler())
	defer upstream.Close()
	authority := authorityOf(upstream)
	caFile := writeE2ECAFile(t, upstream)

	cases := []struct {
		name   string
		verify bool
		roots  string
		wantOK bool
	}{
		{name: "verify disabled", verify: false, wantOK: true},
		{name: "verify enabled with custom CA", verify: true, roots: caFile, wantOK: true},
		{name: "verify enabled without CA", verify: true, wantOK: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := proxyConfig{
				verify:                tc.verify,
				responseHeaderTimeout: 5 * time.Second,
			}
			if tc.roots != "" {
				roots, err := loadRoots(tc.roots)
				if err != nil {
					t.Fatal(err)
				}
				cfg.roots = roots
			}
			env := startE2EEnv(t, e2eOptions{proxy: cfg})
			waitForSession(t, env.tunnel, e2eClientID)

			resp, err := (&http.Client{Timeout: 5 * time.Second}).Get(
				env.proxyURL(e2eClientID, "https", authority, "/secure"))
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if !tc.wantOK {
				if resp.StatusCode != http.StatusBadGateway {
					t.Fatalf("status = %d, want 502", resp.StatusCode)
				}
				return
			}
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("status = %d, want 200", resp.StatusCode)
			}
			var got e2eEchoRequest
			if err := json.NewDecoder(resp.Body).Decode(&got); err != nil {
				t.Fatal(err)
			}
			if got.Host != authority || got.Header.Get("X-Forwarded-Proto") != "https" {
				t.Fatalf("HTTPS forwarded request = %+v", got)
			}
		})
	}
}

func TestE2EWebSocketProxy(t *testing.T) {
	wsHandler := newE2EWSHandler()
	plainTarget := httptest.NewServer(wsHandler)
	defer plainTarget.Close()
	tlsTarget := httptest.NewTLSServer(wsHandler)
	defer tlsTarget.Close()

	env := startE2EEnv(t, e2eOptions{proxy: proxyConfig{
		responseHeaderTimeout: 5 * time.Second,
	}})
	waitForSession(t, env.tunnel, e2eClientID)

	for _, tc := range []struct {
		name   string
		scheme string
		target *httptest.Server
		wsURL  string
	}{
		{name: "ws", scheme: "ws", target: plainTarget},
		{name: "wss", scheme: "wss", target: tlsTarget},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dialURL := "ws" + strings.TrimPrefix(env.proxyURL(e2eClientID, tc.scheme, authorityOf(tc.target), "/socket"), "http")
			conn, resp, err := websocket.DefaultDialer.Dial(dialURL, nil)
			if err != nil {
				if resp != nil {
					t.Fatalf("websocket dial failed with status %d: %v", resp.StatusCode, err)
				}
				t.Fatal(err)
			}
			defer conn.Close()
			for _, msg := range []string{"first", "second"} {
				if err := conn.WriteMessage(websocket.TextMessage, []byte(msg)); err != nil {
					t.Fatal(err)
				}
				typ, got, err := conn.ReadMessage()
				if err != nil {
					t.Fatal(err)
				}
				if typ != websocket.TextMessage || string(got) != "echo:"+msg {
					t.Fatalf("echo = (%d, %q), want text %q", typ, got, "echo:"+msg)
				}
			}
		})
	}

	// WebSocket 升级请求必须使用 GET。
	req, err := http.NewRequest(http.MethodPost,
		env.proxyURL(e2eClientID, "ws", authorityOf(plainTarget), "/socket"), nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "websocket")
	resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed || resp.Header.Get("Allow") != http.MethodGet {
		t.Fatalf("non-GET upgrade status = %d, Allow = %q", resp.StatusCode, resp.Header.Get("Allow"))
	}
}

func TestE2EAuthAndOrigin(t *testing.T) {
	dir := t.TempDir()
	authPath := dir + "/auth.json"
	originPath := dir + "/origins.json"
	// 先取得监听地址再构造鉴权快照：Gorilla 默认同源检查要求 Origin 与请求 Host 一致。
	tunnelServer := httptest.NewUnstartedServer(nil)
	defer tunnelServer.Close()
	testOrigin := "http://" + tunnelServer.Listener.Addr().String()
	originJSON, _ := json.Marshal([]string{"https://console.example.com", testOrigin})
	if err := os.WriteFile(authPath, []byte(`{"e2e-client":["token-a"],"other":["token-b"]}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(originPath, originJSON, 0600); err != nil {
		t.Fatal(err)
	}

	store := &authStore{authFile: authPath, originFile: originPath}
	if err := store.reload(); err != nil {
		t.Fatal(err)
	}
	tunnelServer.Config.Handler = rdgw.New(store.authorize, rdgw.DefaultErrorWriter)
	tunnelServer.Start()
	wsURL := "ws" + strings.TrimPrefix(tunnelServer.URL, "http") + "/connect"

	// 尝试用错误 token 或非法 Origin 建立会话，均须被 401 拒绝。
	for _, tc := range []struct {
		name    string
		id      string
		token   string
		origin  string
		want401 bool
	}{
		{name: "valid token and allowlisted origin", id: "e2e-client", token: "token-a", origin: testOrigin},
		{name: "valid token without origin", id: "e2e-client", token: "token-a"},
		{name: "wrong token", id: "e2e-client", token: "token-b", want401: true},
		{name: "unknown client", id: "ghost", token: "token-a", want401: true},
		{name: "origin not allowlisted", id: "e2e-client", token: "token-a", origin: "https://evil.example.com", want401: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			headers := http.Header{"X-Tunnel-ID": []string{tc.id}, "X-Tunnel-Token": []string{tc.token}}
			if tc.origin != "" {
				headers.Set("Origin", tc.origin)
			}
			conn, resp, err := websocket.DefaultDialer.Dial(wsURL, headers)
			if tc.want401 {
				if err == nil {
					conn.Close()
					t.Fatal("unauthorized client was accepted")
				}
				if resp == nil || resp.StatusCode != http.StatusUnauthorized {
					t.Fatalf("status = %v, want 401", resp)
				}
				return
			}
			if err != nil {
				t.Fatalf("authorized client rejected: %v (resp=%v)", err, resp)
			}
			conn.Close()
		})
	}

	// 重载后旧 token 失效、新 token 生效；损坏的重载保留旧快照。
	if err := os.WriteFile(authPath, []byte(`{"e2e-client":["token-c"]}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := store.reload(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(authPath, []byte(`not-json`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := store.reload(); err == nil {
		t.Fatal("malformed auth file reload unexpectedly succeeded")
	}
	good := http.Header{"X-Tunnel-ID": []string{"e2e-client"}, "X-Tunnel-Token": []string{"token-c"}}
	conn, resp, err := websocket.DefaultDialer.Dial(wsURL, good)
	if err != nil {
		t.Fatalf("new token rejected after failed reload: %v (resp=%v)", err, resp)
	}
	conn.Close()
	stale := http.Header{"X-Tunnel-ID": []string{"e2e-client"}, "X-Tunnel-Token": []string{"token-a"}}
	_, resp, err = websocket.DefaultDialer.Dial(wsURL, stale)
	if err == nil || resp == nil || resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("revoked token still accepted: err=%v resp=%v", err, resp)
	}
}

func TestE2EProxyConcurrencyLimit(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	var startedOnce sync.Once
	var first atomic.Bool
	upstream := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
		if first.CompareAndSwap(false, true) {
			startedOnce.Do(func() { close(started) })
			select {
			case <-release:
				rw.WriteHeader(http.StatusOK)
			case <-req.Context().Done():
			}
			return
		}
		rw.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	env := startE2EEnv(t, e2eOptions{proxy: proxyConfig{
		httpLimit:             make(chan struct{}, 1),
		responseHeaderTimeout: 5 * time.Second,
	}})
	waitForSession(t, env.tunnel, e2eClientID)

	targetURL := env.proxyURL(e2eClientID, "http", authorityOf(upstream), "/slow")
	firstDone := make(chan int, 1)
	go func() {
		resp, err := (&http.Client{Timeout: 5 * time.Second}).Get(targetURL)
		if err != nil {
			firstDone <- 0
			return
		}
		defer resp.Body.Close()
		_, _ = io.Copy(io.Discard, resp.Body)
		firstDone <- resp.StatusCode
	}()

	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("first proxied request did not reach upstream")
	}
	busyResp, err := (&http.Client{Timeout: 5 * time.Second}).Get(targetURL)
	if err != nil {
		t.Fatal(err)
	}
	busyResp.Body.Close()
	if busyResp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("concurrent request status = %d, want 503", busyResp.StatusCode)
	}
	close(release)
	if got := <-firstDone; got != http.StatusOK {
		t.Fatalf("first request status = %d, want 200", got)
	}
	afterResp, err := (&http.Client{Timeout: 5 * time.Second}).Get(targetURL)
	if err != nil {
		t.Fatal(err)
	}
	afterResp.Body.Close()
	if afterResp.StatusCode != http.StatusOK {
		t.Fatalf("request after release status = %d, want 200", afterResp.StatusCode)
	}
}

func TestE2EProxyErrorsAndTimeouts(t *testing.T) {
	env := startE2EEnv(t, e2eOptions{proxy: proxyConfig{
		idleTimeout:           50 * time.Millisecond,
		responseHeaderTimeout: 80 * time.Millisecond,
	}})
	waitForSession(t, env.tunnel, e2eClientID)

	client := &http.Client{Timeout: 5 * time.Second}
	for _, path := range []string{
		env.proxyURL(e2eClientID, "ftp", "example.com", "/file"),
		env.proxyURL(e2eClientID, "http", "user@example.com", "/path"),
		env.proxyURL(e2eClientID, "http", "bad:port", "/path"),
		env.proxyServer.URL + "/not-a-proxy",
	} {
		resp, err := client.Get(path)
		if err != nil {
			t.Fatalf("GET %q: %v", path, err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest && resp.StatusCode != http.StatusNotFound {
			t.Fatalf("GET %q status = %d, want 400 or 404", path, resp.StatusCode)
		}
	}

	// 目标不可达由 ReverseProxy ErrorHandler 转成 502。
	resp, err := client.Get(env.proxyURL(e2eClientID, "http", "127.0.0.1:1", "/unreachable"))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("unreachable target status = %d, want 502", resp.StatusCode)
	}

	// 响应头到达后长时间无 body 数据：触发响应体空闲超时。
	stalled := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
		rw.WriteHeader(http.StatusOK)
		if f, ok := rw.(http.Flusher); ok {
			f.Flush()
		}
		select {
		case <-time.After(time.Second):
		case <-req.Context().Done():
		}
	}))
	defer stalled.Close()
	resp, err = client.Get(env.proxyURL(e2eClientID, "http", authorityOf(stalled), "/stalled"))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("stalled body status = %d, want 200", resp.StatusCode)
	}
	// ReverseProxy 在复制响应体时会把底层超时包装成 unexpected EOF，
	// 因此以“读取失败且耗时接近空闲超时”判定超时生效。
	start := time.Now()
	_, err = io.Copy(io.Discard, resp.Body)
	elapsed := time.Since(start)
	if err == nil || elapsed < 30*time.Millisecond || elapsed > time.Second {
		t.Fatalf("stalled body read err = %v, elapsed = %v, want failure near 50ms idle timeout", err, elapsed)
	}

	// 上游响应头迟迟不到：触发 responseHeaderTimeout。
	slowHeader := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
		select {
		case <-time.After(time.Second):
			rw.WriteHeader(http.StatusOK)
		case <-req.Context().Done():
		}
	}))
	defer slowHeader.Close()
	resp, err = client.Get(env.proxyURL(e2eClientID, "http", authorityOf(slowHeader), "/slow-header"))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("slow header status = %d, want 502", resp.StatusCode)
	}
}

func TestE2ESOCKS5(t *testing.T) {
	env := startE2EEnv(t, e2eOptions{})
	waitForSession(t, env.tunnel, e2eClientID)

	ln, err := startSocks5Listener(env.tunnel, "127.0.0.1:0", make(chan struct{}, 4), nil)
	if err != nil {
		t.Fatalf("start socks5 listener: %v", err)
	}
	defer ln.Close()
	socksAddr := ln.ln.Addr().String()
	echoAddr := startE2ETCPEcho(t)

	// 真实 SOCKS5 客户端：双向大数据与空闲后继续传输的长连接。
	conn, err := dialE2ESOCKS5(t, socksAddr, e2eClientID, "ignored-password", echoAddr)
	if err != nil {
		t.Fatalf("dial socks5: %v", err)
	}
	defer conn.Close()
	chunk := bytes.Repeat([]byte("rdgw-socks5-"), 1024) // 12 KiB
	for i := 0; i < 32; i++ {                           // 合计 384 KiB
		if _, err := conn.Write(chunk); err != nil {
			t.Fatalf("write chunk %d: %v", i, err)
		}
		got := make([]byte, len(chunk))
		if _, err := io.ReadFull(conn, got); err != nil {
			t.Fatalf("read chunk %d: %v", i, err)
		}
		if !bytes.Equal(got, chunk) {
			t.Fatalf("chunk %d echoed mismatch", i)
		}
	}
	time.Sleep(150 * time.Millisecond)
	if _, err := conn.Write([]byte("after-idle")); err != nil {
		t.Fatal(err)
	}
	tail := make([]byte, len("after-idle"))
	if _, err := io.ReadFull(conn, tail); err != nil || string(tail) != "after-idle" {
		t.Fatalf("long-lived connection echo = %q, err = %v", tail, err)
	}

	// 不存在的 client ID 被认证拒绝（REP=0x01）。
	if rep := rawSOCKS5AuthRep(t, socksAddr, "unknown-client", "pass"); rep != 0x01 {
		t.Fatalf("unknown client auth reply = 0x%02x, want 0x01", rep)
	}

	// 目标不可达：隧道拨号为异步乐观语义，SOCKS5 握手可能先回 REP=0x00，
	// 客户端实际连接失败在后续读写时才体现；精确 REP=0x05 需改造拨号同步性。
	unreachable, err := dialE2ESOCKS5(t, socksAddr, e2eClientID, "pass", "127.0.0.1:1")
	if err == nil {
		defer unreachable.Close()
		_ = unreachable.SetDeadline(time.Now().Add(2 * time.Second))
		_, err = unreachable.Write([]byte("ping"))
		if err == nil {
			_, err = unreachable.Read(make([]byte, 1))
		}
		if err == nil {
			t.Fatal("unreachable target unexpectedly behaved as connected")
		}
	}

	// 独立的单并发监听：已有一条活跃连接时，新连接须立即收到失败响应。
	limitedLn, err := startSocks5Listener(env.tunnel, "127.0.0.1:0", make(chan struct{}, 1), nil)
	if err != nil {
		t.Fatalf("start limited socks5 listener: %v", err)
	}
	defer limitedLn.Close()
	limitedAddr := limitedLn.ln.Addr().String()
	active, err := dialE2ESOCKS5(t, limitedAddr, e2eClientID, "pass", echoAddr)
	if err != nil {
		t.Fatalf("dial limited listener: %v", err)
	}
	defer active.Close()
	limited, err := net.DialTimeout("tcp", limitedAddr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer limited.Close()
	_ = limited.SetDeadline(time.Now().Add(2 * time.Second))
	limitedResp := make([]byte, 10)
	if _, err := io.ReadFull(limited, limitedResp); err != nil {
		t.Fatalf("read limit rejection: %v", err)
	}
	if limitedResp[0] != 0x05 || limitedResp[1] != 0x01 {
		t.Fatalf("limit rejection reply = %v, want REP=0x01", limitedResp)
	}
}

func TestE2EProxyMetrics(t *testing.T) {
	env := startE2EEnv(t, e2eOptions{proxy: proxyConfig{
		responseHeaderTimeout: 5 * time.Second,
	}})
	waitForSession(t, env.tunnel, e2eClientID)

	upstream := httptest.NewServer(newE2EEchoHandler())
	defer upstream.Close()
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Get(env.proxyURL(e2eClientID, "http", authorityOf(upstream), "/metrics-check"))
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()

	ln, err := startSocks5Listener(env.tunnel, "127.0.0.1:0", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	echoAddr := startE2ETCPEcho(t)
	socksConn, err := dialE2ESOCKS5(t, ln.ln.Addr().String(), e2eClientID, "pass", echoAddr)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := socksConn.Write([]byte("metrics")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len("metrics"))
	if _, err := io.ReadFull(socksConn, buf); err != nil {
		t.Fatal(err)
	}
	socksConn.Close()

	scrape := func() string {
		rec := httptest.NewRecorder()
		promhttp.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
		return rec.Body.String()
	}
	wants := []string{
		`session_server_active_websocket_sessions{clientkey="e2e-client",peer="false"} 1`,
		`session_server_proxy_http_active_requests 0`,
		`session_server_proxy_socks5_active_connections 0`,
		`session_server_total_proxy_http_requests{outcome="2xx",scheme="http"}`,
		`session_server_proxy_http_request_duration_seconds_count{outcome="2xx",scheme="http"}`,
		`session_server_total_proxy_socks5_connections{result="success"}`,
		`session_server_proxy_socks5_handshake_duration_seconds_count{result="success"}`,
		`session_server_proxy_socks5_session_duration_seconds_count`,
	}
	deadline := time.Now().Add(3 * time.Second)
	var body string
	for {
		body = scrape()
		missing := ""
		for _, want := range wants {
			if !strings.Contains(body, want) {
				missing = want
				break
			}
		}
		if missing == "" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("metrics missing %q\n%s", missing, body)
		}
		time.Sleep(20 * time.Millisecond)
	}

	// 失败路径按结果分类记录：非法目标计入 invalid_target。
	badResp, err := client.Get(env.proxyURL(e2eClientID, "ftp", "example.com", "/bad"))
	if err != nil {
		t.Fatal(err)
	}
	badResp.Body.Close()
	if !strings.Contains(scrape(), `session_server_total_proxy_http_requests{outcome="invalid_target",scheme="ftp"}`) {
		t.Fatal("invalid target outcome not recorded")
	}
}

func TestE2ESOCKS5HalfClose(t *testing.T) {
	env := startE2EEnv(t, e2eOptions{})
	waitForSession(t, env.tunnel, e2eClientID)
	ln, err := startSocks5Listener(env.tunnel, "127.0.0.1:0", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	socksAddr := ln.ln.Addr().String()

	// 客户端写完请求后关闭写方向，目标需在收到 FIN 后再返回完整响应。
	targetAddr := startE2EReadUntilEOFServer(t)
	conn := dialE2ESOCKS5TCP(t, socksAddr, e2eClientID, "pass", targetAddr)
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write([]byte("half-close-request")); err != nil {
		t.Fatal(err)
	}
	if err := conn.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("read half-close response: %v", err)
	}
	if want := "reply:half-close-request"; string(got) != want {
		t.Fatalf("half-close response = %q, want %q", got, want)
	}
}

func TestE2ESOCKS5HalfCloseReverse(t *testing.T) {
	env := startE2EEnv(t, e2eOptions{})
	waitForSession(t, env.tunnel, e2eClientID)
	ln, err := startSocks5Listener(env.tunnel, "127.0.0.1:0", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	socksAddr := ln.ln.Addr().String()

	// 目标先发 banner 并关闭写方向，随后继续读取客户端数据，验证反向半关闭。
	targetLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer targetLn.Close()
	received := make(chan string, 1)
	go func() {
		c, err := targetLn.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		tcp := c.(*net.TCPConn)
		if _, err := tcp.Write([]byte("banner")); err == nil {
			_ = tcp.CloseWrite()
		}
		data, err := io.ReadAll(tcp)
		if err == nil {
			received <- string(data)
		}
	}()

	conn := dialE2ESOCKS5TCP(t, socksAddr, e2eClientID, "pass", targetLn.Addr().String())
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	banner, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("read banner: %v", err)
	}
	if string(banner) != "banner" {
		t.Fatalf("banner = %q, want %q", banner, "banner")
	}
	// 收到对端 FIN 后写方向仍可用。
	if _, err := conn.Write([]byte("after-fin")); err != nil {
		t.Fatalf("write after peer half-close: %v", err)
	}
	if err := conn.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-received:
		if got != "after-fin" {
			t.Fatalf("target received = %q, want %q", got, "after-fin")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("target did not receive data after server half-close")
	}
}

// rawSOCKS5AuthRep 执行方法协商与用户名/密码认证，返回认证响应码。
func rawSOCKS5AuthRep(t *testing.T, socksAddr, user, pass string) byte {
	t.Helper()
	c, err := net.DialTimeout("tcp", socksAddr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := c.Write([]byte{0x05, 0x01, 0x02}); err != nil {
		t.Fatal(err)
	}
	method := make([]byte, 2)
	if _, err := io.ReadFull(c, method); err != nil || method[1] != 0x02 {
		t.Fatalf("method reply = %v, err = %v", method, err)
	}
	auth := append([]byte{0x01, byte(len(user))}, []byte(user)...)
	auth = append(auth, byte(len(pass)))
	auth = append(auth, []byte(pass)...)
	if _, err := c.Write(auth); err != nil {
		t.Fatal(err)
	}
	resp := make([]byte, 2)
	if _, err := io.ReadFull(c, resp); err != nil {
		t.Fatal(err)
	}
	return resp[1]
}

// socks5Probe 以原始字节驱动 SOCKS5 握手，用于覆盖异常协议分支。
type socks5Probe struct {
	c net.Conn
}

func newSOCKS5Probe(t *testing.T, addr string) *socks5Probe {
	t.Helper()
	c, err := net.DialTimeout("tcp", addr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	t.Cleanup(func() { _ = c.Close() })
	return &socks5Probe{c: c}
}

func (p *socks5Probe) write(t *testing.T, data []byte) {
	t.Helper()
	if _, err := p.c.Write(data); err != nil {
		t.Fatal(err)
	}
}

func (p *socks5Probe) read(t *testing.T, n int) []byte {
	t.Helper()
	buf := make([]byte, n)
	if _, err := io.ReadFull(p.c, buf); err != nil {
		t.Fatal(err)
	}
	return buf
}

func (p *socks5Probe) negotiateUserPass(t *testing.T) {
	t.Helper()
	p.write(t, []byte{0x05, 0x01, 0x02})
	if got := p.read(t, 2); got[0] != 0x05 || got[1] != 0x02 {
		t.Fatalf("method reply = %v, want [5 2]", got)
	}
}

func (p *socks5Probe) authenticate(t *testing.T, user, pass string) []byte {
	t.Helper()
	auth := append([]byte{0x01, byte(len(user))}, []byte(user)...)
	auth = append(auth, byte(len(pass)))
	auth = append(auth, []byte(pass)...)
	p.write(t, auth)
	return p.read(t, 2)
}

func TestE2ESOCKS5ProtocolBoundary(t *testing.T) {
	env := startE2EEnv(t, e2eOptions{})
	waitForSession(t, env.tunnel, e2eClientID)
	ln, err := startSocks5Listener(env.tunnel, "127.0.0.1:0", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	socksAddr := ln.ln.Addr().String()
	echoAddr := startE2ETCPEcho(t)

	t.Run("truncated method handshake", func(t *testing.T) {
		p := newSOCKS5Probe(t, socksAddr)
		p.write(t, []byte{0x05, 0x01})
		if _, err := p.c.Read(make([]byte, 1)); err == nil {
			t.Fatal("expected connection closed on truncated handshake")
		}
	})
	t.Run("bad socks version", func(t *testing.T) {
		p := newSOCKS5Probe(t, socksAddr)
		p.write(t, []byte{0x04, 0x01, 0x02})
		if _, err := p.c.Read(make([]byte, 1)); err == nil {
			t.Fatal("expected connection closed on unsupported version")
		}
	})
	t.Run("no acceptable method", func(t *testing.T) {
		p := newSOCKS5Probe(t, socksAddr)
		p.write(t, []byte{0x05, 0x01, 0x00})
		if got := p.read(t, 2); got[0] != 0x05 || got[1] != 0xff {
			t.Fatalf("method reply = %v, want [5 255]", got)
		}
	})
	t.Run("bad auth version", func(t *testing.T) {
		p := newSOCKS5Probe(t, socksAddr)
		p.negotiateUserPass(t)
		p.write(t, []byte{0x02, 0x01, 'a', 0x01, 'b'})
		if _, err := p.c.Read(make([]byte, 1)); err == nil {
			t.Fatal("expected connection closed on bad auth version")
		}
	})
	for _, tc := range []struct {
		name, user, pass string
	}{
		{name: "empty username", user: "", pass: "pass"},
		{name: "empty password", user: e2eClientID, pass: ""},
		{name: "oversized username", user: strings.Repeat("u", 129), pass: "pass"},
		{name: "oversized password", user: e2eClientID, pass: strings.Repeat("p", 129)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := newSOCKS5Probe(t, socksAddr)
			p.negotiateUserPass(t)
			if got := p.authenticate(t, tc.user, tc.pass); got[0] != 0x01 || got[1] != 0x01 {
				t.Fatalf("auth reply = %v, want [1 1]", got)
			}
		})
	}

	connectReq := func(cmd, atyp byte) []byte {
		req := []byte{0x05, cmd, 0x00, atyp}
		switch atyp {
		case 0x01:
			req = append(req, 127, 0, 0, 1)
		case 0x03:
			req = append(req, 0)
		}
		return append(req, 0, 1)
	}
	for _, tc := range []struct {
		name              string
		cmdByte, atypByte byte
		wantRep           byte
	}{
		{name: "unsupported command", cmdByte: 0x02, atypByte: 0x01, wantRep: 0x07},
		{name: "unsupported address type", cmdByte: 0x01, atypByte: 0x09, wantRep: 0x08},
		{name: "empty domain", cmdByte: 0x01, atypByte: 0x03, wantRep: 0x01},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := newSOCKS5Probe(t, socksAddr)
			p.negotiateUserPass(t)
			if got := p.authenticate(t, e2eClientID, "pass"); got[1] != 0x00 {
				t.Fatalf("auth reply = %v, want success", got)
			}
			p.write(t, connectReq(tc.cmdByte, tc.atypByte))
			if got := p.read(t, 10); got[0] != 0x05 || got[1] != tc.wantRep {
				t.Fatalf("connect reply = %v, want REP=0x%02x", got, tc.wantRep)
			}
		})
	}

	// 域名目标经由 SOCKS5 代理正常转发。
	_, port, err := net.SplitHostPort(echoAddr)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := dialE2ESOCKS5(t, socksAddr, e2eClientID, "pass", net.JoinHostPort("localhost", port))
	if err != nil {
		t.Fatalf("dial domain target: %v", err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("domain")); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len("domain"))
	if _, err := io.ReadFull(conn, got); err != nil || string(got) != "domain" {
		t.Fatalf("domain echo = %q, err = %v", got, err)
	}
}

func TestE2ELoadRootsErrors(t *testing.T) {
	if _, err := loadRoots(filepath.Join(t.TempDir(), "missing.pem")); err == nil {
		t.Fatal("missing CA file unexpectedly accepted")
	}
	empty := filepath.Join(t.TempDir(), "empty.pem")
	if err := os.WriteFile(empty, []byte("not a certificate"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadRoots(empty); err == nil {
		t.Fatal("CA file without PEM certificates unexpectedly accepted")
	}
}

func TestE2ECompatibilityNoAuthAndListenerClose(t *testing.T) {
	// 未配置 -client-auth-file 时的兼容行为：任意非空 client ID 放行，空 ID 拒绝。
	store := &authStore{}
	req := httptest.NewRequest(http.MethodGet, "http://server/connect", nil)
	req.Header.Set("X-Tunnel-ID", "any-client")
	if _, ok, _ := store.authorize(req); !ok {
		t.Fatal("non-empty client ID rejected in compatibility mode")
	}
	req.Header.Del("X-Tunnel-ID")
	if _, ok, _ := store.authorize(req); ok {
		t.Fatal("empty client ID accepted in compatibility mode")
	}

	env := startE2EEnv(t, e2eOptions{})
	ln, err := startSocks5Listener(env.tunnel, "127.0.0.1:0", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case _, open := <-ln.Errors():
		if open {
			t.Fatal("SOCKS5 error channel should close with the listener")
		}
	case <-time.After(time.Second):
		t.Fatal("SOCKS5 listener did not stop")
	}
}

func TestE2EProxyCallerAuth(t *testing.T) {
	proxyAuthPath := writeE2EJSON(t, "proxy-auth.json", `["caller-secret"]`)
	store := &authStore{proxyAuthFile: proxyAuthPath}
	if err := store.reload(); err != nil {
		t.Fatal(err)
	}
	env := startE2EEnv(t, e2eOptions{proxy: proxyConfig{
		proxyAuth:             store,
		responseHeaderTimeout: 5 * time.Second,
	}})
	waitForSession(t, env.tunnel, e2eClientID)

	upstream := httptest.NewServer(newE2EEchoHandler())
	defer upstream.Close()
	targetURL := env.proxyURL(e2eClientID, "http", authorityOf(upstream), "/caller-auth")
	client := &http.Client{Timeout: 5 * time.Second}
	requestWithToken := func(token string) (int, *e2eEchoRequest) {
		t.Helper()
		req, err := http.NewRequest(http.MethodGet, targetURL, nil)
		if err != nil {
			t.Fatal(err)
		}
		if token != "" {
			req.Header.Set(proxyTokenHeader, token)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			_, _ = io.Copy(io.Discard, resp.Body)
			return resp.StatusCode, nil
		}
		var got e2eEchoRequest
		if err := json.NewDecoder(resp.Body).Decode(&got); err != nil {
			t.Fatal(err)
		}
		return resp.StatusCode, &got
	}

	// 缺少或错误的调用方 token 都返回 401。
	if status, _ := requestWithToken(""); status != http.StatusUnauthorized {
		t.Fatalf("missing token status = %d, want 401", status)
	}
	if status, _ := requestWithToken("wrong"); status != http.StatusUnauthorized {
		t.Fatalf("wrong token status = %d, want 401", status)
	}

	// 正确 token 放行，且 token 头不会透传到上游，Authorization 等业务头照常转发。
	req, err := http.NewRequest(http.MethodGet, targetURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set(proxyTokenHeader, "caller-secret")
	req.Header.Set("Authorization", "Basic dXNlcjpwYXNz")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		t.Fatalf("valid token status = %d, want 200", resp.StatusCode)
	}
	var got e2eEchoRequest
	if err := json.NewDecoder(resp.Body).Decode(&got); err != nil {
		resp.Body.Close()
		t.Fatal(err)
	}
	resp.Body.Close()
	if got.Path != "/caller-auth" {
		t.Fatalf("forwarded path = %q, want /caller-auth", got.Path)
	}
	if got.Header.Get(proxyTokenHeader) != "" {
		t.Fatalf("caller token header leaked upstream: %+v", got.Header)
	}
	if got.Header.Get("Authorization") != "Basic dXNlcjpwYXNz" {
		t.Fatalf("Authorization header not forwarded: %+v", got.Header)
	}

	// 热重载：新 token 生效、旧 token 失效；损坏文件保留旧快照。
	if err := os.WriteFile(proxyAuthPath, []byte(`["caller-next"]`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := store.reload(); err != nil {
		t.Fatal(err)
	}
	if status, _ := requestWithToken("caller-secret"); status != http.StatusUnauthorized {
		t.Fatalf("revoked token status = %d, want 401", status)
	}
	if status, _ := requestWithToken("caller-next"); status != http.StatusOK {
		t.Fatalf("rotated token status = %d, want 200", status)
	}
	if err := os.WriteFile(proxyAuthPath, []byte(`not-json`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := store.reload(); err == nil {
		t.Fatal("malformed proxy auth reload unexpectedly succeeded")
	}
	if status, _ := requestWithToken("caller-next"); status != http.StatusOK {
		t.Fatalf("previous snapshot status = %d, want 200", status)
	}

	// SOCKS5 使用密码承载调用方 token：失效密码拒绝，当前 token 放行。
	ln, err := startSocks5Listener(env.tunnel, "127.0.0.1:0", nil, store)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	socksAddr := ln.ln.Addr().String()
	if rep := rawSOCKS5AuthRep(t, socksAddr, e2eClientID, "caller-secret"); rep != 0x01 {
		t.Fatalf("SOCKS5 revoked password auth reply = 0x%02x, want 0x01", rep)
	}
	echoAddr := startE2ETCPEcho(t)
	conn, err := dialE2ESOCKS5(t, socksAddr, e2eClientID, "caller-next", echoAddr)
	if err != nil {
		t.Fatalf("dial socks5 with caller token: %v", err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("socks-auth")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len("socks-auth"))
	if _, err := io.ReadFull(conn, buf); err != nil || string(buf) != "socks-auth" {
		t.Fatalf("socks5 echo = %q, err = %v", buf, err)
	}
}

func TestE2EClientReconnect(t *testing.T) {
	env := startE2EEnv(t, e2eOptions{proxy: proxyConfig{
		responseHeaderTimeout: 5 * time.Second,
	}})
	waitForSession(t, env.tunnel, e2eClientID)

	upstream := httptest.NewServer(newE2EEchoHandler())
	defer upstream.Close()
	targetURL := env.proxyURL(e2eClientID, "http", authorityOf(upstream), "/reconnect")
	client := &http.Client{Timeout: 5 * time.Second}

	check := func(label string) {
		t.Helper()
		resp, err := client.Get(targetURL)
		if err != nil {
			t.Fatalf("%s: %v", label, err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s: status = %d, want 200", label, resp.StatusCode)
		}
		var got e2eEchoRequest
		if err := json.NewDecoder(resp.Body).Decode(&got); err != nil {
			t.Fatal(err)
		}
		if got.Path != "/reconnect" {
			t.Fatalf("%s: path = %q", label, got.Path)
		}
	}

	check("before disconnect")
	// 关闭服务端已建立的 WS 连接，模拟客户端掉线；ClientConnectWithOpts 应自动重连。
	env.dropConnections()
	deadline := time.Now().Add(5 * time.Second)
	for env.connectCount.Load() < 2 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if env.connectCount.Load() < 2 {
		t.Fatal("client did not reconnect after tunnel drop")
	}
	var lastErr error
	for {
		resp, err := client.Get(targetURL)
		if err == nil && resp.StatusCode == http.StatusOK {
			var got e2eEchoRequest
			decodeErr := json.NewDecoder(resp.Body).Decode(&got)
			resp.Body.Close()
			if decodeErr == nil && got.Path == "/reconnect" {
				return
			}
			lastErr = decodeErr
		} else {
			if resp != nil {
				resp.Body.Close()
			}
			lastErr = err
			if err == nil {
				lastErr = io.EOF
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("proxy did not recover after reconnect: %v", lastErr)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestE2EHeaderModeHTTPProxy(t *testing.T) {
	upstream := httptest.NewServer(newE2EEchoHandler())
	defer upstream.Close()
	authority := authorityOf(upstream)

	env := startE2EEnv(t, e2eOptions{proxy: proxyConfig{
		responseHeaderTimeout: 5 * time.Second,
		httpLimit:             make(chan struct{}, 4),
	}})
	waitForSession(t, env.tunnel, e2eClientID)
	client := &http.Client{Timeout: 5 * time.Second}

	req, err := http.NewRequest(http.MethodGet, env.headerProxyURL("/api/v1/a%2Fb?k=1&k=2"), nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set(clientIDHeader, e2eClientID)
	req.Header.Set(hostHeader, authority)
	req.Header.Set(schemeHeader, "HTTP")
	req.Header.Set(proxyTokenHeader, "caller-secret")
	req.Header.Set("X-Trace-Id", "trace-header-mode")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("header mode status = %d, want 200", resp.StatusCode)
	}
	if resp.Header.Get("X-Echo-Upstream") != "yes" {
		t.Fatal("response did not come from upstream")
	}
	var got e2eEchoRequest
	if err := json.NewDecoder(resp.Body).Decode(&got); err != nil {
		t.Fatal(err)
	}
	if got.Method != http.MethodGet || got.EscapedPath != "/api/v1/a%2Fb" || got.RawQuery != "k=1&k=2" {
		t.Fatalf("forwarded request = %+v", got)
	}
	if got.Host != authority {
		t.Fatalf("upstream Host = %q, want %q", got.Host, authority)
	}
	if got.Header.Get("X-Trace-Id") != "trace-header-mode" {
		t.Fatalf("application header not forwarded: %+v", got.Header)
	}
	if got.Header.Get("X-Forwarded-Proto") != "http" || got.Header.Get("X-Forwarded-Host") != authority ||
		got.Header.Get("X-Forwarded-For") == "" {
		t.Fatalf("X-Forwarded headers = %+v", got.Header)
	}
	for _, name := range append(append([]string(nil), proxyRouteHeaders...), proxyTokenHeader) {
		if got.Header.Get(name) != "" {
			t.Fatalf("%s leaked upstream: %+v", name, got.Header)
		}
	}

	// 部分路由头一律 400；不带路由头且路径不是老格式时返回 404。
	for _, headers := range []map[string]string{
		{clientIDHeader: e2eClientID},
		{clientIDHeader: e2eClientID, hostHeader: authority},
		{schemeHeader: "http", hostHeader: authority},
	} {
		partial, err := http.NewRequest(http.MethodGet, env.headerProxyURL("/api/status"), nil)
		if err != nil {
			t.Fatal(err)
		}
		for name, value := range headers {
			partial.Header.Set(name, value)
		}
		partialResp, err := client.Do(partial)
		if err != nil {
			t.Fatal(err)
		}
		partialResp.Body.Close()
		if partialResp.StatusCode != http.StatusBadRequest {
			t.Fatalf("partial headers %v status = %d, want 400", headers, partialResp.StatusCode)
		}
	}
	notFoundResp, err := client.Get(env.headerProxyURL("/api/status"))
	if err != nil {
		t.Fatal(err)
	}
	notFoundResp.Body.Close()
	if notFoundResp.StatusCode != http.StatusNotFound {
		t.Fatalf("no headers on plain path status = %d, want 404", notFoundResp.StatusCode)
	}

	// 老格式不带路由头仍然可用，且不读取路由头。
	legacyResp, err := client.Get(env.proxyURL(e2eClientID, "http", authority, "/legacy"))
	if err != nil {
		t.Fatal(err)
	}
	defer legacyResp.Body.Close()
	if legacyResp.StatusCode != http.StatusOK {
		t.Fatalf("legacy format status = %d, want 200", legacyResp.StatusCode)
	}
	var legacyGot e2eEchoRequest
	if err := json.NewDecoder(legacyResp.Body).Decode(&legacyGot); err != nil {
		t.Fatal(err)
	}
	if legacyGot.Path != "/legacy" || legacyGot.Host != authority {
		t.Fatalf("legacy forwarded request = %+v", legacyGot)
	}

	rec := httptest.NewRecorder()
	promhttp.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	scrape := rec.Body.String()
	if strings.Contains(scrape, `scheme="HTTP"`) ||
		!strings.Contains(scrape, `session_server_total_proxy_http_requests{outcome="2xx",scheme="http"}`) {
		t.Fatalf("uppercase Rdgw-Scheme must be normalized in metrics:\n%s", scrape)
	}
}

func TestE2EHeaderModeAuthAndWebSocket(t *testing.T) {
	proxyAuthPath := writeE2EJSON(t, "header-proxy-auth.json", `["caller-header-secret"]`)
	store := &authStore{proxyAuthFile: proxyAuthPath}
	if err := store.reload(); err != nil {
		t.Fatal(err)
	}
	env := startE2EEnv(t, e2eOptions{proxy: proxyConfig{
		proxyAuth:             store,
		responseHeaderTimeout: 5 * time.Second,
	}})
	waitForSession(t, env.tunnel, e2eClientID)

	upstream := httptest.NewServer(newE2EEchoHandler())
	defer upstream.Close()
	wsTarget := httptest.NewServer(newE2EWSHandler())
	defer wsTarget.Close()
	client := &http.Client{Timeout: 5 * time.Second}

	headerReq, err := http.NewRequest(http.MethodGet, env.headerProxyURL("/auth-check"), nil)
	if err != nil {
		t.Fatal(err)
	}
	headerReq.Header.Set(clientIDHeader, e2eClientID)
	headerReq.Header.Set(hostHeader, authorityOf(upstream))
	headerReq.Header.Set(schemeHeader, "http")
	unauthed, err := client.Do(headerReq)
	if err != nil {
		t.Fatal(err)
	}
	unauthed.Body.Close()
	if unauthed.StatusCode != http.StatusUnauthorized {
		t.Fatalf("header mode without caller token status = %d, want 401", unauthed.StatusCode)
	}

	headerReq.Header.Set(proxyTokenHeader, "caller-header-secret")
	authed, err := client.Do(headerReq)
	if err != nil {
		t.Fatal(err)
	}
	defer authed.Body.Close()
	if authed.StatusCode != http.StatusOK {
		t.Fatalf("header mode with caller token status = %d, want 200", authed.StatusCode)
	}
	var got e2eEchoRequest
	if err := json.NewDecoder(authed.Body).Decode(&got); err != nil {
		t.Fatal(err)
	}
	if got.Path != "/auth-check" || got.Header.Get(proxyTokenHeader) != "" {
		t.Fatalf("header mode forwarded request = %+v", got)
	}

	wsHeaders := http.Header{
		clientIDHeader:   {e2eClientID},
		hostHeader:       {authorityOf(wsTarget)},
		schemeHeader:     {"ws"},
		proxyTokenHeader: {"caller-header-secret"},
	}
	wsURL := "ws" + strings.TrimPrefix(env.headerProxyURL("/socket"), "http")
	conn, resp, err := websocket.DefaultDialer.Dial(wsURL, wsHeaders)
	if err != nil {
		if resp != nil {
			t.Fatalf("header mode websocket dial failed with status %d: %v", resp.StatusCode, err)
		}
		t.Fatal(err)
	}
	defer conn.Close()
	if err := conn.WriteMessage(websocket.TextMessage, []byte("header-ws")); err != nil {
		t.Fatal(err)
	}
	_, echo, err := conn.ReadMessage()
	if err != nil || string(echo) != "echo:header-ws" {
		t.Fatalf("header mode websocket echo = %q, err = %v", echo, err)
	}
}
