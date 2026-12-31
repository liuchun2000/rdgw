package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

const testToken = "caller-token-test"

// fakeRdgw 在测试内模拟 rdgw server 的三头路由与 SOCKS5 入口，
// 使 agent 的转发结果可以在进程内端到端验证。
type fakeRdgw struct {
	token     string
	mu        sync.Mutex
	seen      []http.Header
	socksSeen []string
	targetMap map[string]string
	httpSrv   *httptest.Server
	socksLn   net.Listener
}

func newFakeRdgw(t *testing.T, targetMap map[string]string) *fakeRdgw {
	t.Helper()
	f := &fakeRdgw{token: testToken, targetMap: targetMap}
	f.httpSrv = httptest.NewServer(http.HandlerFunc(f.dispatch))
	t.Cleanup(f.httpSrv.Close)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f.socksLn = ln
	go f.serveSOCKS5()
	t.Cleanup(func() { _ = ln.Close() })
	return f
}

func (f *fakeRdgw) record(h http.Header) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.seen = append(f.seen, h.Clone())
}

func (f *fakeRdgw) lastHeaders() http.Header {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.seen) == 0 {
		return nil
	}
	return f.seen[len(f.seen)-1]
}

func (f *fakeRdgw) lastSOCKS() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.socksSeen) == 0 {
		return ""
	}
	return f.socksSeen[len(f.socksSeen)-1]
}

func (f *fakeRdgw) requestCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.seen)
}

func (f *fakeRdgw) resolveTarget(scheme, hostAuthority string) (string, string) {
	scheme = strings.ToLower(scheme)
	host, port, err := net.SplitHostPort(hostAuthority)
	if err != nil {
		host = hostAuthority
		port = "80"
		if scheme == "https" || scheme == "wss" {
			port = "443"
		}
	}
	if mapped, ok := f.targetMap[host]; ok {
		if _, _, err := net.SplitHostPort(mapped); err == nil {
			return scheme, mapped
		}
		host = mapped
	}
	return scheme, net.JoinHostPort(host, port)
}

func (f *fakeRdgw) dispatch(w http.ResponseWriter, r *http.Request) {
	f.record(r.Header)
	if r.Header.Get(proxyTokenHeader) != f.token {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	for _, h := range []string{clientIDHeader, hostHeader, schemeHeader} {
		if len(r.Header.Values(h)) != 1 {
			http.Error(w, "invalid "+h, http.StatusBadRequest)
			return
		}
	}
	clientID := r.Header.Get(clientIDHeader)
	scheme := strings.ToLower(r.Header.Get(schemeHeader))
	if scheme != "http" && scheme != "https" && scheme != "ws" && scheme != "wss" {
		http.Error(w, "invalid scheme", http.StatusBadRequest)
		return
	}
	if !validClientID(clientID) {
		http.Error(w, "invalid client ID", http.StatusBadRequest)
		return
	}
	upstreamScheme := scheme
	if scheme == "ws" {
		upstreamScheme = "http"
	} else if scheme == "wss" {
		upstreamScheme = "https"
	}
	_, hostPort := f.resolveTarget(scheme, r.Header.Get(hostHeader))
	upstream := &url.URL{Scheme: upstreamScheme, Host: hostPort}
	proxy := &httputil.ReverseProxy{
		Transport: &http.Transport{
			TLSClientConfig:    &tls.Config{InsecureSkipVerify: true},
			DisableCompression: true,
		},
		FlushInterval: -1,
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(upstream)
			pr.Out.Host = r.Header.Get(hostHeader)
			pr.Out.Header.Del(proxyTokenHeader)
			for _, h := range []string{clientIDHeader, hostHeader, schemeHeader} {
				pr.Out.Header.Del(h)
			}
		},
	}
	proxy.ServeHTTP(w, r)
}

func (f *fakeRdgw) serveSOCKS5() {
	for {
		conn, err := f.socksLn.Accept()
		if err != nil {
			return
		}
		go f.handleSOCKS5(conn)
	}
}

func (f *fakeRdgw) handleSOCKS5(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	head := make([]byte, 3)
	if _, err := io.ReadFull(conn, head); err != nil {
		return
	}
	if head[0] != 0x05 || head[2] != 0x02 {
		return
	}
	_, _ = conn.Write([]byte{0x05, 0x02})
	authHead := make([]byte, 2)
	if _, err := io.ReadFull(conn, authHead); err != nil {
		return
	}
	user := make([]byte, authHead[1])
	if _, err := io.ReadFull(conn, user); err != nil {
		return
	}
	passLen := make([]byte, 1)
	if _, err := io.ReadFull(conn, passLen); err != nil {
		return
	}
	pass := make([]byte, passLen[0])
	if _, err := io.ReadFull(conn, pass); err != nil {
		return
	}
	if string(pass) != f.token {
		_, _ = conn.Write([]byte{0x01, 0x01})
		return
	}
	_, _ = conn.Write([]byte{0x01, 0x00})
	req := make([]byte, 4)
	if _, err := io.ReadFull(conn, req); err != nil {
		return
	}
	var host string
	switch req[3] {
	case 0x01:
		buf := make([]byte, 4)
		if _, err := io.ReadFull(conn, buf); err != nil {
			return
		}
		host = net.IP(buf).String()
	case 0x03:
		l := make([]byte, 1)
		if _, err := io.ReadFull(conn, l); err != nil {
			return
		}
		buf := make([]byte, l[0])
		if _, err := io.ReadFull(conn, buf); err != nil {
			return
		}
		host = string(buf)
	default:
		return
	}
	portBuf := make([]byte, 2)
	if _, err := io.ReadFull(conn, portBuf); err != nil {
		return
	}
	port := binary.BigEndian.Uint16(portBuf)
	target := net.JoinHostPort(host, fmt.Sprint(port))
	f.mu.Lock()
	f.socksSeen = append(f.socksSeen, string(user)+"|"+string(pass)+"|"+target)
	f.mu.Unlock()
	if mapped, ok := f.targetMap[host]; ok {
		target = net.JoinHostPort(mapped, fmt.Sprint(port))
	}
	upstream, err := net.Dial("tcp", target)
	if err != nil {
		_, _ = conn.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer upstream.Close()
	_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
	_ = conn.SetDeadline(time.Time{})
	relayConnections(conn, upstream)
}

func startTestAgent(t *testing.T, cfg config) (*agent, string) {
	t.Helper()
	return startTestAgentWith(t, cfg, nil)
}

func startTestAgentWith(t *testing.T, cfg config, configure func(*agent)) (*agent, string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	cfg.Listen = ln.Addr().String()
	a, err := newAgent(cfg)
	if err != nil {
		_ = ln.Close()
		t.Fatal(err)
	}
	if configure != nil {
		configure(a)
	}
	go func() {
		if cfg.Mode == "transparent" {
			_ = a.serveTransparent(context.Background(), ln)
		} else {
			_ = a.serveProxy(context.Background(), ln)
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		a.close()
	})
	return a, cfg.Listen
}

func baseConfig(f *fakeRdgw) config {
	cfg := defaultConfig()
	cfg.Mode = "proxy"
	cfg.ServerAddr = f.httpSrv.URL
	cfg.SOCKS5Addr = f.socksLn.Addr().String()
	cfg.ProxyToken = testToken
	cfg.DefaultClientID = "region-a"
	cfg.MITM = true
	cfg.AutoCA = true
	return cfg
}

func TestExplicitProxyHTTPHeadersAndSpoofPrevention(t *testing.T) {
	var gotUpstream http.Header
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotUpstream = r.Header.Clone()
		_, _ = w.Write([]byte("hello:" + r.URL.RequestURI()))
	}))
	defer upstream.Close()
	f := newFakeRdgw(t, nil)
	_, listen := startTestAgent(t, baseConfig(f))

	client := &http.Client{Transport: &http.Transport{Proxy: func(*http.Request) (*url.URL, error) {
		return url.Parse("http://" + listen)
	}}}
	req, _ := http.NewRequest(http.MethodGet, upstream.URL+"/api/x?q=1", nil)
	req.Header.Set("Rdgw-Client-Id", "evil-client")
	req.Header.Set("Rdgw-Scheme", "wss")
	req.Header.Set("Rdgw-Host", "evil.example")
	req.Header.Set("X-Proxy-Token", "wrong-token")
	req.Header.Set("Authorization", "Bearer demo")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "hello:/api/x?q=1" {
		t.Fatalf("unexpected response: %d %q", resp.StatusCode, body)
	}
	seen := f.lastHeaders()
	if seen.Get(clientIDHeader) != "region-a" || seen.Get(schemeHeader) != "http" ||
		seen.Get(proxyTokenHeader) != testToken || seen.Get(hostHeader) != strings.TrimPrefix(upstream.URL, "http://") {
		t.Fatalf("unexpected routing headers: %v", seen)
	}
	for _, h := range []string{clientIDHeader, schemeHeader, hostHeader, proxyTokenHeader} {
		if len(seen.Values(h)) != 1 {
			t.Fatalf("header %s must appear exactly once, got %v", h, seen.Values(h))
		}
	}
	if seen.Get("Authorization") != "Bearer demo" {
		t.Fatalf("business header lost: %v", seen)
	}
	for _, h := range []string{clientIDHeader, schemeHeader, hostHeader, proxyTokenHeader} {
		if gotUpstream.Get(h) != "" {
			t.Fatalf("routing header %s leaked to upstream", h)
		}
	}
}

func TestWriteResponseConnChunked(t *testing.T) {
	payload := bytes.Repeat([]byte("large-response-"), 1024)
	serverConn, clientConn := net.Pipe()
	defer serverConn.Close()
	defer clientConn.Close()
	_ = clientConn.SetDeadline(time.Now().Add(2 * time.Second))

	resp := &http.Response{
		StatusCode:       http.StatusOK,
		ProtoMajor:       1,
		ProtoMinor:       1,
		Header:           http.Header{"Content-Type": []string{"application/octet-stream"}},
		ContentLength:    -1,
		TransferEncoding: []string{"chunked"},
		Body:             io.NopCloser(bytes.NewReader(payload)),
	}
	done := make(chan struct{})
	go func() {
		writeResponseConn(serverConn, http.Header{}, resp)
		close(done)
	}()

	got, err := http.ReadResponse(bufio.NewReader(clientConn), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer got.Body.Close()
	body, err := io.ReadAll(got.Body)
	if err != nil {
		t.Fatalf("read chunked response: %v", err)
	}
	if !bytes.Equal(body, payload) {
		t.Fatalf("body length = %d, want %d", len(body), len(payload))
	}
	<-done
}

func TestWriteResponseConnFiltersHopByHopHeaders(t *testing.T) {
	payload := []byte("ok-body")
	serverConn, clientConn := net.Pipe()
	defer serverConn.Close()
	defer clientConn.Close()
	_ = clientConn.SetDeadline(time.Now().Add(2 * time.Second))

	resp := &http.Response{
		StatusCode:    http.StatusOK,
		ProtoMajor:    1,
		ProtoMinor:    1,
		ContentLength: int64(len(payload)),
		Header: http.Header{
			"Content-Type":       []string{"text/plain"},
			"Connection":         []string{"X-Drop-Me, close"},
			"X-Drop-Me":          []string{"secret"},
			"Proxy-Authenticate": []string{"Basic"},
			"Keep-Alive":         []string{"timeout=5"},
		},
		Body: io.NopCloser(bytes.NewReader(payload)),
	}
	done := make(chan struct{})
	go func() {
		writeResponseConn(serverConn, http.Header{}, resp)
		close(done)
	}()

	got, err := http.ReadResponse(bufio.NewReader(clientConn), nil)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(got.Body)
	_ = got.Body.Close()
	if err != nil || !bytes.Equal(body, payload) {
		t.Fatalf("unexpected body %q, err=%v", body, err)
	}
	if got.Header.Get("Content-Type") != "text/plain" {
		t.Fatalf("end-to-end header lost: %v", got.Header)
	}
	for _, h := range []string{"Connection", "X-Drop-Me", "Proxy-Authenticate", "Keep-Alive"} {
		if got.Header.Get(h) != "" {
			t.Fatalf("hop-by-hop header %s leaked: %v", h, got.Header)
		}
	}
	<-done

	upgrade := http.Header{
		"Connection":       []string{"Upgrade"},
		"Upgrade":          []string{"websocket"},
		"Proxy-Connection": []string{"keep-alive"},
		"X-Keep":           []string{"yes"},
	}
	filtered := filterResponseHeaders(upgrade, true)
	if filtered.Get("Connection") != "Upgrade" || filtered.Get("Upgrade") != "websocket" || filtered.Get("X-Keep") != "yes" {
		t.Fatalf("101 upgrade headers damaged: %v", filtered)
	}
	if filtered.Get("Proxy-Connection") != "" {
		t.Fatalf("101 upgrade leaked hop-by-hop header: %v", filtered)
	}
	if upgrade.Get("Proxy-Connection") != "keep-alive" {
		t.Fatalf("filterResponseHeaders must not mutate source headers: %v", upgrade)
	}
}

func TestExplicitProxyHTTPSMITM(t *testing.T) {
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("secure:" + r.Host))
	}))
	defer upstream.Close()
	f := newFakeRdgw(t, nil)
	cfg := baseConfig(f)
	caPath := t.TempDir() + "/agent-ca.pem"
	cfg.CAMirrorFile = caPath
	a, listen := startTestAgent(t, cfg)

	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(a.ca.certPEM)
	client := &http.Client{Transport: &http.Transport{
		Proxy:           func(*http.Request) (*url.URL, error) { return url.Parse("http://" + listen) },
		TLSClientConfig: &tls.Config{RootCAs: roots},
	}}
	resp, err := client.Get(upstream.URL + "/secure/path")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "secure:"+strings.TrimPrefix(upstream.URL, "https://") {
		t.Fatalf("unexpected response: %d %q", resp.StatusCode, body)
	}
	seen := f.lastHeaders()
	if seen.Get(schemeHeader) != "https" || seen.Get(hostHeader) != strings.TrimPrefix(upstream.URL, "https://") {
		t.Fatalf("unexpected routing headers: %v", seen)
	}
	if data, err := os.ReadFile(caPath); err != nil || !bytes.Contains(data, []byte("BEGIN CERTIFICATE")) {
		t.Fatalf("missing CA mirror cert: %v", err)
	}
}

func TestExplicitProxyBypassSOCKS5WithPinnedCert(t *testing.T) {
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("pinned-ok"))
	}))
	defer upstream.Close()
	expectedCert := upstream.Certificate()
	f := newFakeRdgw(t, nil)
	cfg := baseConfig(f)
	cfg.BypassHosts = []string{"127.0.0.1"}
	_, listen := startTestAgent(t, cfg)

	// 客户端只信任真实目标证书（模拟证书锁定），不信任 agent CA。
	roots := x509.NewCertPool()
	roots.AddCert(expectedCert)
	client := &http.Client{Transport: &http.Transport{
		Proxy: func(*http.Request) (*url.URL, error) { return url.Parse("http://" + listen) },
		TLSClientConfig: &tls.Config{
			RootCAs: roots,
			VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
				if len(raw) == 0 || !bytes.Equal(raw[0], expectedCert.Raw) {
					return fmt.Errorf("certificate pin mismatch")
				}
				return nil
			},
		},
	}}
	resp, err := client.Get(upstream.URL + "/pin")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if string(body) != "pinned-ok" {
		t.Fatalf("unexpected body: %q", body)
	}
	want := "region-a|" + testToken + "|" + strings.TrimPrefix(upstream.URL, "https://")
	if f.lastSOCKS() != want {
		t.Fatalf("SOCKS5 target/auth mismatch: got %q want %q", f.lastSOCKS(), want)
	}
}

func TestExplicitProxyWebSocketUpgrade(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
			http.Error(w, "no upgrade", http.StatusBadRequest)
			return
		}
		hj := w.(http.Hijacker)
		conn, buf, err := hj.Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = buf.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
		_ = buf.Flush()
		_, _ = io.Copy(conn, conn)
	}))
	defer upstream.Close()
	f := newFakeRdgw(t, nil)
	_, listen := startTestAgent(t, baseConfig(f))

	conn, err := net.Dial("tcp", listen)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	upstreamHost := strings.TrimPrefix(upstream.URL, "http://")
	_, _ = fmt.Fprintf(conn, "GET %s/ws HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
		upstream.URL, upstreamHost)
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("expected 101, got %d", resp.StatusCode)
	}
	_, _ = conn.Write([]byte("ws-payload"))
	buf := make([]byte, 10)
	if _, err := io.ReadFull(br, buf); err != nil || string(buf) != "ws-payload" {
		t.Fatalf("websocket echo failed: %q %v", buf, err)
	}
	if f.lastHeaders().Get(schemeHeader) != "ws" {
		t.Fatalf("expected Rdgw-Scheme: ws, got %v", f.lastHeaders())
	}
}

func TestExplicitProxyWSSMITMUpgrade(t *testing.T) {
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hj := w.(http.Hijacker)
		conn, buf, err := hj.Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = buf.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
		_ = buf.Flush()
		_, _ = io.Copy(conn, conn)
	}))
	defer upstream.Close()
	f := newFakeRdgw(t, map[string]string{"wss.internal": strings.TrimPrefix(upstream.URL, "https://")})
	a, listen := startTestAgent(t, baseConfig(f))

	conn, err := net.Dial("tcp", listen)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_, _ = fmt.Fprintf(conn, "CONNECT wss.internal:443 HTTP/1.1\r\nHost: wss.internal:443\r\n\r\n")
	br := bufio.NewReader(conn)
	line, _ := br.ReadString('\n')
	if !strings.Contains(line, "200") {
		t.Fatalf("CONNECT failed: %q", line)
	}
	for {
		l, _ := br.ReadString('\n')
		if l == "\r\n" {
			break
		}
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(a.ca.certPEM)
	tlsConn := tls.Client(&prefixConn{Conn: conn, r: br}, &tls.Config{ServerName: "wss.internal", RootCAs: roots})
	if err := tlsConn.Handshake(); err != nil {
		t.Fatal(err)
	}
	defer tlsConn.Close()
	tlsBr := bufio.NewReader(tlsConn)
	_, _ = fmt.Fprintf(tlsConn, "GET /wss HTTP/1.1\r\nHost: wss.internal\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n")
	resp, err := http.ReadResponse(tlsBr, nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("expected 101, got %d", resp.StatusCode)
	}
	_, _ = tlsConn.Write([]byte("wss-payload"))
	buf := make([]byte, 11)
	if _, err := io.ReadFull(tlsBr, buf); err != nil || string(buf) != "wss-payload" {
		t.Fatalf("wss echo failed: %q %v", buf, err)
	}
	if f.lastHeaders().Get(schemeHeader) != "wss" {
		t.Fatalf("expected Rdgw-Scheme: wss, got %v", f.lastHeaders())
	}
}

func TestExplicitProxySSEStreaming(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		for i := 0; i < 3; i++ {
			_, _ = fmt.Fprintf(w, "data: event-%d\n\n", i)
			w.(http.Flusher).Flush()
			time.Sleep(20 * time.Millisecond)
		}
	}))
	defer upstream.Close()
	f := newFakeRdgw(t, nil)
	_, listen := startTestAgent(t, baseConfig(f))

	client := &http.Client{Transport: &http.Transport{Proxy: func(*http.Request) (*url.URL, error) {
		return url.Parse("http://" + listen)
	}}}
	resp, err := client.Get(upstream.URL + "/events")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	br := bufio.NewReader(resp.Body)
	first, err := br.ReadString('\n')
	if err != nil || first != "data: event-0\n" {
		t.Fatalf("first SSE event not streamed: %q %v", first, err)
	}
	rest, _ := io.ReadAll(br)
	if !strings.Contains(string(rest), "data: event-2") {
		t.Fatalf("missing final SSE event: %q", rest)
	}
}

func TestTransparentPlainAndTLS(t *testing.T) {
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("plain:" + r.URL.Path))
	}))
	defer plain.Close()
	tlsUp := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("tls:" + r.URL.Path))
	}))
	defer tlsUp.Close()
	f := newFakeRdgw(t, map[string]string{"svc.internal": strings.TrimPrefix(tlsUp.URL, "https://")})
	cfg := baseConfig(f)
	cfg.Mode = "transparent"
	a, listen := startTestAgent(t, cfg)

	// 模拟 iptables REDIRECT：直接向透明监听端口发送原始 HTTP 请求。
	plainHost := strings.TrimPrefix(plain.URL, "http://")
	conn, err := net.Dial("tcp", listen)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = fmt.Fprintf(conn, "GET /p HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", plainHost)
	raw, _ := io.ReadAll(conn)
	_ = conn.Close()
	if !strings.Contains(string(raw), "plain:/p") {
		t.Fatalf("transparent HTTP failed: %q", raw)
	}
	if f.lastHeaders().Get(schemeHeader) != "http" {
		t.Fatalf("unexpected scheme: %v", f.lastHeaders())
	}

	// 模拟透明 TLS：用 SNI=svc.internal 连接 agent，由 agent 动态签证书。
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(a.ca.certPEM)
	tlsConn, err := tls.Dial("tcp", listen, &tls.Config{
		ServerName: "svc.internal",
		RootCAs:    roots,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer tlsConn.Close()
	_, _ = fmt.Fprintf(tlsConn, "GET /t HTTP/1.1\r\nHost: svc.internal\r\nConnection: close\r\n\r\n")
	raw, _ = io.ReadAll(tlsConn)
	if !strings.Contains(string(raw), "tls:/t") {
		t.Fatalf("transparent TLS failed: %q", raw)
	}
	if f.lastHeaders().Get(schemeHeader) != "https" || f.lastHeaders().Get(hostHeader) != "svc.internal" {
		t.Fatalf("unexpected routing headers: %v", f.lastHeaders())
	}
}

func TestConfigRulesAndHelpers(t *testing.T) {
	cfg := defaultConfig()
	cfg.DefaultClientID = "region-a"
	cfg.ClientIDRules = []clientIDRule{
		{Hosts: []string{"*.bank.internal"}, ClientID: "secure-region"},
		{Hosts: []string{"api.internal"}, PathPrefix: "/v2/", ClientID: "region-b"},
	}
	if id, ok := cfg.resolveClientID("x.bank.internal", "/"); !ok || id != "secure-region" {
		t.Fatalf("suffix rule failed: %q %v", id, ok)
	}
	if id, ok := cfg.resolveClientID("api.internal", "/v2/orders"); !ok || id != "region-b" {
		t.Fatalf("path rule failed: %q %v", id, ok)
	}
	if id, ok := cfg.resolveClientID("api.internal", "/v1/orders"); !ok || id != "region-a" {
		t.Fatalf("default fallback failed: %q %v", id, ok)
	}
	cfg.BypassHosts = []string{"*.pinned.example", "10.0.0.0/8"}
	if !cfg.shouldBypassMITM("a.pinned.example") || !cfg.shouldBypassMITM("10.1.2.3") || cfg.shouldBypassMITM("a.internal") {
		t.Fatal("bypass rules failed")
	}
	if !validClientID("region-a") || validClientID("bad/id") || validClientID("") {
		t.Fatal("validClientID failed")
	}
	if routeScheme("https", true) != "wss" || routeScheme("http", true) != "ws" || routeScheme("https", false) != "https" {
		t.Fatal("routeScheme failed")
	}
}

func TestMatchHostPatternIPv6AndPorts(t *testing.T) {
	cases := []struct {
		pattern string
		host    string
		want    bool
	}{
		{"[::1]:443", "[::1]:443", true},
		{"[::1]:443", "[::1]", true},
		{"[::1]:443", "::1", true},
		{"[::1]:443", "[::2]:443", false},
		{"::1", "[::1]:8443", true},
		{"2001:db8::/32", "[2001:db8::1]:443", true},
		{"2001:db8::/32", "2001:db8::1", true},
		{"2001:db8::/32", "[2001:db9::1]:443", false},
		{"*.example.com:443", "a.example.com:443", true},
		{"*.example.com:443", "a.example.com", true},
		{"*.example.com:443", "example.com", true},
		{"*.example.com:443", "a.other.com:443", false},
		{"api.internal:8080", "api.internal:8080", true},
		{"api.internal:8080", "api.internal:9090", true},
		{"10.0.0.0/8", "10.1.2.3:8080", true},
	}
	for _, tc := range cases {
		if got := matchHostPattern(tc.pattern, tc.host); got != tc.want {
			t.Errorf("matchHostPattern(%q, %q) = %v, want %v", tc.pattern, tc.host, got, tc.want)
		}
	}
	if _, _, ok := parseHostPattern("*.example.com:443:extra"); ok {
		t.Fatal("invalid suffix pattern must be rejected")
	}
}

func TestTrustClientIDHeaderAndValidation(t *testing.T) {
	cfg := defaultConfig()
	cfg.Mode = "transparent"
	cfg.ServerAddr = "http://127.0.0.1:8124"
	cfg.SOCKS5Addr = "127.0.0.1:2222"
	cfg.ProxyToken = testToken
	cfg.AutoCA = true
	cfg.TrustClientIDHeader = true
	cfg.DirectWithoutClientID = true
	if err := cfg.validate(); err != nil {
		t.Fatalf("expected valid config without static client ID: %v", err)
	}
	if id, ok := cfg.resolveClientID("any.internal", "/"); !ok || id != clientIDFromHeader {
		t.Fatalf("expected header placeholder for pre-decryption gate, got %q %v", id, ok)
	}
	a := &agent{cfg: cfg}
	if id, ok := a.resolveRequestClientID(http.Header{clientIDHeader: []string{"foo"}}, "any.internal", "/"); !ok || id != "foo" {
		t.Fatalf("app header not honored: %q %v", id, ok)
	}
	dup := http.Header{clientIDHeader: []string{"foo", "bar"}}
	if _, ok := a.resolveRequestClientID(dup, "any.internal", "/"); ok {
		t.Fatal("duplicate client ID header must be rejected")
	}
	if _, ok := a.resolveRequestClientID(http.Header{clientIDHeader: []string{"bad/id"}}, "any.internal", "/"); ok {
		t.Fatal("invalid client ID header must be rejected")
	}
	if _, ok := a.resolveRequestClientID(http.Header{clientIDHeader: []string{" foo "}}, "any.internal", "/"); ok {
		t.Fatal("client ID header with whitespace must be rejected")
	}
	if _, ok := a.resolveRequestClientID(http.Header{}, "any.internal", "/"); ok {
		t.Fatal("missing client ID must not fall back to header placeholder")
	}

	cfg.TrustClientIDHeader = false
	cfg.DefaultClientID = "region-a"
	a.cfg = cfg
	if id, ok := a.resolveRequestClientID(http.Header{clientIDHeader: []string{"foo"}}, "any.internal", "/"); !ok || id != "region-a" {
		t.Fatalf("forged header must be ignored when trust is disabled: %q %v", id, ok)
	}
	cfg.DefaultClientID = ""
	cfg.DirectWithoutClientID = false
	cfg.TrustClientIDHeader = true
	if err := cfg.validate(); err == nil {
		t.Fatal("expected validation error without static ID or direct fallback")
	}
	cfg.Mode = "proxy"
	cfg.DirectWithoutClientID = true
	if err := cfg.validate(); err == nil {
		t.Fatal("proxy mode must require static client ID for CONNECT")
	}
}

func TestProxyTokenLengthLimit(t *testing.T) {
	cfg := defaultConfig()
	cfg.ServerAddr = "http://127.0.0.1:8124"
	cfg.SOCKS5Addr = "127.0.0.1:2222"
	cfg.DefaultClientID = "region-a"
	cfg.AutoCA = true

	cfg.ProxyToken = strings.Repeat("t", maxSOCKS5CredentialLen)
	if err := cfg.validate(); err != nil {
		t.Fatalf("%d-byte token should be accepted: %v", maxSOCKS5CredentialLen, err)
	}
	cfg.ProxyToken = strings.Repeat("t", maxSOCKS5CredentialLen+1)
	if err := cfg.validate(); err == nil {
		t.Fatalf("token longer than %d bytes must be rejected", maxSOCKS5CredentialLen)
	}
	if _, err := dialSOCKS5(context.Background(), cfg.SOCKS5Addr, "region-a", cfg.ProxyToken, "example.com:443"); err == nil {
		t.Fatal("dialSOCKS5 must reject oversized password")
	}
}

func TestTransparentDirectFallback(t *testing.T) {
	var hdrMu sync.Mutex
	var plainHdr, tlsHdr http.Header
	plainUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hdrMu.Lock()
		plainHdr = r.Header.Clone()
		hdrMu.Unlock()
		_, _ = w.Write([]byte("upstream:" + r.URL.Path))
	}))
	defer plainUpstream.Close()
	tlsUp := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hdrMu.Lock()
		tlsHdr = r.Header.Clone()
		hdrMu.Unlock()
		_, _ = w.Write([]byte("tls-upstream:" + r.URL.Path))
	}))
	defer tlsUp.Close()
	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer rawLn.Close()
	go func() {
		for {
			c, err := rawLn.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}(c)
		}
	}()

	f := newFakeRdgw(t, map[string]string{
		"svc.internal": strings.TrimPrefix(plainUpstream.URL, "http://"),
		"tls.internal": strings.TrimPrefix(tlsUp.URL, "https://"),
	})
	cfg := baseConfig(f)
	cfg.Mode = "transparent"
	cfg.DefaultClientID = ""
	cfg.TrustClientIDHeader = true
	cfg.DirectWithoutClientID = true

	var mu sync.Mutex
	var dst string
	savedLookup := lookupOriginalDst
	lookupOriginalDst = func(net.Conn) (string, bool) {
		mu.Lock()
		defer mu.Unlock()
		return dst, true
	}
	t.Cleanup(func() { lookupOriginalDst = savedLookup })
	setDst := func(d string) {
		mu.Lock()
		dst = d
		mu.Unlock()
	}

	a, listen := startTestAgent(t, cfg)
	agentRoots := x509.NewCertPool()
	agentRoots.AddCert(tlsUp.Certificate())
	a.directTLSConfig = &tls.Config{RootCAs: agentRoots}
	appRoots := x509.NewCertPool()
	appRoots.AppendCertsFromPEM(a.ca.certPEM)

	plainHost := strings.TrimPrefix(plainUpstream.URL, "http://")
	tlsHost := strings.TrimPrefix(tlsUp.URL, "https://")

	// 明文 HTTP 带合法 client ID：仍经 rdgw 三头路由。
	setDst(plainHost)
	conn, err := net.Dial("tcp", listen)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = fmt.Fprintf(conn, "GET /p HTTP/1.1\r\nHost: svc.internal\r\n%s: foo\r\nConnection: close\r\n\r\n", clientIDHeader)
	raw, _ := io.ReadAll(conn)
	_ = conn.Close()
	if !strings.Contains(string(raw), "upstream:/p") || f.lastHeaders().Get(clientIDHeader) != "foo" {
		t.Fatalf("app header routing failed: %q headers=%v", raw, f.lastHeaders())
	}

	// 明文 HTTP 不带 client ID：按 SO_ORIG_DST 直连原始目标。
	count := f.requestCount()
	setDst(plainHost)
	conn, err = net.Dial("tcp", listen)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = fmt.Fprintf(conn, "GET /p HTTP/1.1\r\nHost: %s\r\n"+
		"%s: wss\r\n%s: evil.example\r\n%s: secret-token\r\n"+
		"Proxy-Authorization: Basic c2VjcmV0\r\nAuthorization: Bearer keep\r\n"+
		"Connection: close\r\n\r\n",
		plainHost, schemeHeader, hostHeader, proxyTokenHeader)
	raw, _ = io.ReadAll(conn)
	_ = conn.Close()
	if !strings.Contains(string(raw), "upstream:/p") || f.requestCount() != count {
		t.Fatalf("plain direct fallback failed: %q", raw)
	}
	hdrMu.Lock()
	got := plainHdr
	hdrMu.Unlock()
	for _, h := range []string{clientIDHeader, schemeHeader, hostHeader, proxyTokenHeader, "Proxy-Authorization"} {
		if got.Get(h) != "" {
			t.Fatalf("plain direct fallback leaked %s to upstream: %v", h, got)
		}
	}
	if got.Get("Authorization") != "Bearer keep" {
		t.Fatalf("plain direct fallback lost business header: %v", got)
	}

	// 非 HTTP 字节流：原样直连中继。
	count = f.requestCount()
	setDst(rawLn.Addr().String())
	conn, err = net.Dial("tcp", listen)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = conn.Write([]byte("PING-NON-HTTP"))
	_ = conn.(*net.TCPConn).CloseWrite()
	raw, _ = io.ReadAll(conn)
	_ = conn.Close()
	if string(raw) != "PING-NON-HTTP" || f.requestCount() != count {
		t.Fatalf("raw direct fallback failed: %q", raw)
	}

	// HTTPS 带合法 client ID：MITM 解密后经 rdgw，Rdgw-Scheme 保持 https。
	setDst(tlsHost)
	tlsConn, err := tls.Dial("tcp", listen, &tls.Config{ServerName: "tls.internal", RootCAs: appRoots})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = fmt.Fprintf(tlsConn, "GET /t HTTP/1.1\r\nHost: tls.internal\r\n%s: foo\r\nConnection: close\r\n\r\n", clientIDHeader)
	raw, _ = io.ReadAll(tlsConn)
	_ = tlsConn.Close()
	if !strings.Contains(string(raw), "tls-upstream:/t") || f.lastHeaders().Get(schemeHeader) != "https" || f.lastHeaders().Get(clientIDHeader) != "foo" {
		t.Fatalf("https app header routing failed: %q headers=%v", raw, f.lastHeaders())
	}

	// HTTPS 不带 client ID：MITM 解密后向真实目标重新发起 TLS 并桥接明文。
	count = f.requestCount()
	setDst(tlsHost)
	tlsConn, err = tls.Dial("tcp", listen, &tls.Config{ServerName: "example.com", RootCAs: appRoots})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = fmt.Fprintf(tlsConn, "GET /t HTTP/1.1\r\nHost: example.com\r\n"+
		"%s: secret-token\r\nX-Connection-Token: drop-me\r\nConnection: X-Connection-Token, close\r\n\r\n",
		proxyTokenHeader)
	raw, _ = io.ReadAll(tlsConn)
	_ = tlsConn.Close()
	if !strings.Contains(string(raw), "tls-upstream:/t") || f.requestCount() != count {
		t.Fatalf("https direct fallback failed: %q", raw)
	}
	hdrMu.Lock()
	got = tlsHdr
	hdrMu.Unlock()
	for _, h := range []string{proxyTokenHeader, "X-Connection-Token"} {
		if got.Get(h) != "" {
			t.Fatalf("https direct fallback leaked %s to upstream: %v", h, got)
		}
	}
}

// echoSOCKS5 在测试内提供最小 SOCKS5 服务端，握手完成后交由 onEstablished 处理业务字节；
// onEstablished 为 nil 时默认回显。
func echoSOCKS5(t *testing.T, onEstablished func(net.Conn)) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				head := make([]byte, 3)
				if _, err := io.ReadFull(c, head); err != nil {
					return
				}
				_, _ = c.Write([]byte{0x05, 0x02})
				auth := make([]byte, 2)
				if _, err := io.ReadFull(c, auth); err != nil {
					return
				}
				user := make([]byte, auth[1])
				if _, err := io.ReadFull(c, user); err != nil {
					return
				}
				passLen := make([]byte, 1)
				if _, err := io.ReadFull(c, passLen); err != nil {
					return
				}
				pass := make([]byte, passLen[0])
				if _, err := io.ReadFull(c, pass); err != nil {
					return
				}
				_, _ = c.Write([]byte{0x01, 0x00})
				req := make([]byte, 4)
				if _, err := io.ReadFull(c, req); err != nil {
					return
				}
				domainLen := make([]byte, 1)
				if _, err := io.ReadFull(c, domainLen); err != nil {
					return
				}
				domain := make([]byte, domainLen[0])
				if _, err := io.ReadFull(c, domain); err != nil {
					return
				}
				port := make([]byte, 2)
				if _, err := io.ReadFull(c, port); err != nil {
					return
				}
				_, _ = c.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
				_ = c.SetDeadline(time.Time{})
				if onEstablished != nil {
					onEstablished(c)
					return
				}
				_, _ = io.Copy(c, c)
			}(c)
		}
	}()
	return ln
}

func TestTransparentBypassTLSForwardsClientHelloOnce(t *testing.T) {
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("pinned-transparent-ok"))
	}))
	defer upstream.Close()
	roots := x509.NewCertPool()
	roots.AddCert(upstream.Certificate())

	f := newFakeRdgw(t, nil)
	cfg := baseConfig(f)
	cfg.Mode = "transparent"
	cfg.BypassHosts = []string{"127.0.0.1"}
	origDst := strings.TrimPrefix(upstream.URL, "https://")
	savedLookup := lookupOriginalDst
	lookupOriginalDst = func(net.Conn) (string, bool) { return origDst, true }
	t.Cleanup(func() { lookupOriginalDst = savedLookup })
	_, listen := startTestAgent(t, cfg)

	conn, err := tls.Dial("tcp", listen, &tls.Config{ServerName: "127.0.0.1", RootCAs: roots})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_, _ = fmt.Fprintf(conn, "GET /pin HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
	raw, _ := io.ReadAll(conn)
	if !strings.Contains(string(raw), "pinned-transparent-ok") {
		t.Fatalf("transparent bypass TLS failed: %q", raw)
	}
	want := "region-a|" + testToken + "|" + origDst
	if f.lastSOCKS() != want {
		t.Fatalf("SOCKS5 target/auth mismatch: got %q want %q", f.lastSOCKS(), want)
	}
}

func TestConnectBypassPreservesBufferedEarlyData(t *testing.T) {
	socksLn := echoSOCKS5(t, nil)
	f := newFakeRdgw(t, nil)
	cfg := baseConfig(f)
	cfg.SOCKS5Addr = socksLn.Addr().String()
	cfg.BypassHosts = []string{"pinned.internal"}
	_, listen := startTestAgent(t, cfg)

	conn, err := net.Dial("tcp", listen)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	early := "EARLY-CONNECT-PAYLOAD"
	// 将 CONNECT 头与早期数据合并写入，使 net/http 的读缓冲在 Hijack 前预读到后续字节。
	_, _ = conn.Write([]byte("CONNECT pinned.internal:443 HTTP/1.1\r\nHost: pinned.internal:443\r\n\r\n" + early))
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT status = %d", resp.StatusCode)
	}
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	got := make([]byte, len(early))
	if _, err := io.ReadFull(br, got); err != nil || string(got) != early {
		t.Fatalf("early CONNECT data = %q, err = %v, want %q", got, err, early)
	}
}

func TestExplicitProxyWebSocketUpgradePreservesEarlyData(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hj := w.(http.Hijacker)
		conn, buf, err := hj.Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = buf.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
		_ = buf.Flush()
		_, _ = io.Copy(conn, conn)
	}))
	defer upstream.Close()
	f := newFakeRdgw(t, nil)
	_, listen := startTestAgent(t, baseConfig(f))

	conn, err := net.Dial("tcp", listen)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	early := "EARLY-WS-FRAME"
	upstreamHost := strings.TrimPrefix(upstream.URL, "http://")
	// 升级请求与首个 WebSocket 帧合并写入，验证 Hijack 读缓冲不丢数据。
	_, _ = fmt.Fprintf(conn, "GET %s/ws HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n%s",
		upstream.URL, upstreamHost, early)
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("expected 101, got %d", resp.StatusCode)
	}
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	got := make([]byte, len(early))
	if _, err := io.ReadFull(br, got); err != nil || string(got) != early {
		t.Fatalf("early WebSocket frame = %q, err = %v, want %q", got, err, early)
	}
}

func TestConnectBypassPreservesHalfClose(t *testing.T) {
	secondCh := make(chan string, 1)
	socksLn := echoSOCKS5(t, func(c net.Conn) {
		first := make([]byte, 5)
		if _, err := io.ReadFull(c, first); err == nil {
			_, _ = c.Write(first)
		}
		if tcp, ok := c.(*net.TCPConn); ok {
			_ = tcp.CloseWrite()
		}
		second := make([]byte, 6)
		if _, err := io.ReadFull(c, second); err == nil {
			secondCh <- string(second)
		}
	})
	f := newFakeRdgw(t, nil)
	cfg := baseConfig(f)
	cfg.SOCKS5Addr = socksLn.Addr().String()
	cfg.BypassHosts = []string{"pinned.internal"}
	_, listen := startTestAgent(t, cfg)

	conn, err := net.Dial("tcp", listen)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_, _ = conn.Write([]byte("CONNECT pinned.internal:443 HTTP/1.1\r\nHost: pinned.internal:443\r\n\r\nFIRST"))
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT status = %d", resp.StatusCode)
	}
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	got := make([]byte, 5)
	if _, err := io.ReadFull(br, got); err != nil || string(got) != "FIRST" {
		t.Fatalf("first payload = %q, err = %v, want FIRST", got, err)
	}
	if _, err := io.ReadAll(br); err != nil {
		t.Fatalf("read EOF after upstream half-close: %v", err)
	}
	if _, err := conn.Write([]byte("SECOND")); err != nil {
		t.Fatalf("write after upstream half-close: %v", err)
	}
	select {
	case s := <-secondCh:
		if s != "SECOND" {
			t.Fatalf("upstream got %q, want SECOND", s)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("upstream did not receive data after half-close")
	}
}

func tlsHandshakeRecord(body []byte) []byte {
	rec := []byte{0x16, 0x03, 0x01, byte(len(body) >> 8), byte(len(body))}
	return append(rec, body...)
}

// fragmentClientHelloConn 将当前 TLS 客户端自己发出的首个 ClientHello 拆成多个 TLS record，
// 保持握手消息内容不变，用于模拟分片 ClientHello。
type fragmentClientHelloConn struct {
	net.Conn
	first bool
}

func (c *fragmentClientHelloConn) Write(p []byte) (int, error) {
	if !c.first {
		return c.Conn.Write(p)
	}
	c.first = false
	body := p[5:]
	splits := []int{3, 17, len(body)}
	var fragmented []byte
	prev := 0
	for _, at := range splits {
		fragmented = append(fragmented, tlsHandshakeRecord(body[prev:at])...)
		prev = at
	}
	if _, err := c.Conn.Write(fragmented); err != nil {
		return 0, err
	}
	return len(p), nil
}

func TestTransparentFragmentedClientHelloMITM(t *testing.T) {
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("fragmented:" + r.URL.Path))
	}))
	defer upstream.Close()
	f := newFakeRdgw(t, map[string]string{"frag.internal": strings.TrimPrefix(upstream.URL, "https://")})
	cfg := baseConfig(f)
	cfg.Mode = "transparent"
	savedLookup := lookupOriginalDst
	lookupOriginalDst = func(net.Conn) (string, bool) { return strings.TrimPrefix(upstream.URL, "https://"), true }
	t.Cleanup(func() { lookupOriginalDst = savedLookup })
	a, listen := startTestAgent(t, cfg)

	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(a.ca.certPEM)

	raw, err := net.Dial("tcp", listen)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	tlsConn := tls.Client(&fragmentClientHelloConn{Conn: raw, first: true},
		&tls.Config{ServerName: "frag.internal", RootCAs: roots})
	defer tlsConn.Close()
	_ = tlsConn.SetDeadline(time.Now().Add(3 * time.Second))
	_, _ = fmt.Fprint(tlsConn, "GET /f HTTP/1.1\r\nHost: frag.internal\r\nConnection: close\r\n\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(tlsConn), nil)
	if err != nil {
		t.Fatalf("fragmented ClientHello handshake/request failed: %v", err)
	}
	defer resp.Body.Close()
	payload, _ := io.ReadAll(resp.Body)
	if !strings.Contains(string(payload), "fragmented:/f") {
		t.Fatalf("fragmented ClientHello response = %q", payload)
	}
	if f.lastHeaders().Get(hostHeader) != "frag.internal" {
		t.Fatalf("unexpected routing host: %v", f.lastHeaders())
	}
}

func TestTransparentInvalidClientHelloDirectFallback(t *testing.T) {
	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer rawLn.Close()
	go func() {
		for {
			c, err := rawLn.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}(c)
		}
	}()

	f := newFakeRdgw(t, nil)
	cfg := baseConfig(f)
	cfg.Mode = "transparent"
	cfg.DefaultClientID = ""
	cfg.TrustClientIDHeader = true
	cfg.DirectWithoutClientID = true
	savedLookup := lookupOriginalDst
	lookupOriginalDst = func(net.Conn) (string, bool) { return rawLn.Addr().String(), true }
	t.Cleanup(func() { lookupOriginalDst = savedLookup })
	_, listen := startTestAgent(t, cfg)

	// 首条握手消息不是 ClientHello，且后面跟着额外字节，直连兜底必须原样回放全部字节。
	bad := append(tlsHandshakeRecord([]byte{0x02, 0x00, 0x00, 0x00}), "TRAILING"...)
	conn, err := net.Dial("tcp", listen)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Write(bad); err != nil {
		t.Fatal(err)
	}
	_ = conn.(*net.TCPConn).CloseWrite()
	got, err := io.ReadAll(conn)
	if err != nil || !bytes.Equal(got, bad) {
		t.Fatalf("direct fallback echoed %q (err=%v), want %q", got, err, bad)
	}
	if f.requestCount() != 0 {
		t.Fatal("invalid ClientHello must not reach rdgw")
	}
}

// TestServeConnHTTPClosesIdleConnection 验证 keep-alive 空闲连接会在
// agentHTTPIdleTimeout 后关闭，避免长期占用 max_concurrent 槽位。
func TestServeConnHTTPClosesIdleConnection(t *testing.T) {
	f := newFakeRdgw(t, nil)
	a, err := newAgent(baseConfig(f))
	if err != nil {
		t.Fatal(err)
	}
	a.httpIdleTimeout = 50 * time.Millisecond
	defer a.close()

	serverConn, clientConn := net.Pipe()
	defer clientConn.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer serverConn.Close()
		a.serveConnHTTP(serverConn, bufio.NewReader(serverConn), "http", "example.test")
	}()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("idle connection was not closed after httpIdleTimeout")
	}
}

// TestConnectMITMHandshakeTimeout 验证显式代理 CONNECT 在 MITM TLS 握手阶段
// 超时会主动关闭连接，不会无限占用并发槽位。
func TestConnectMITMHandshakeTimeout(t *testing.T) {
	f := newFakeRdgw(t, nil)
	_, listen := startTestAgentWith(t, baseConfig(f), func(a *agent) {
		a.tlsHandshakeTimeout = 100 * time.Millisecond
	})

	conn, err := net.Dial("tcp", listen)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := fmt.Fprintf(conn, "CONNECT example.test:443 HTTP/1.1\r\nHost: example.test:443\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(conn)
	status, err := br.ReadString('\n')
	if err != nil || !strings.Contains(status, "200") {
		t.Fatalf("CONNECT status = %q (err=%v), want 200", status, err)
	}
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			t.Fatalf("read CONNECT headers: %v", err)
		}
		if line == "\r\n" {
			break
		}
	}

	// 不发送 TLS ClientHello，等待 agent 握手超时关闭连接。
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := br.ReadByte(); err == nil {
		t.Fatal("connection stayed open after MITM TLS handshake timeout")
	} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatal("agent did not close connection after TLS handshake timeout")
	}
}

// TestProxyErrorResponseDoesNotLeakInternalError 验证代理失败时响应体不包含
// 内部错误、目标路径或上游地址，避免信息泄露。
func TestProxyErrorResponseDoesNotLeakInternalError(t *testing.T) {
	f := newFakeRdgw(t, nil)
	cfg := baseConfig(f)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadAddr := ln.Addr().String()
	_ = ln.Close()
	cfg.ServerAddr = "http://" + deadAddr
	_, listen := startTestAgent(t, cfg)

	client := &http.Client{Transport: &http.Transport{Proxy: func(*http.Request) (*url.URL, error) {
		return url.Parse("http://" + listen)
	}}}
	resp, err := client.Get("http://example.test/secret-path?q=1")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502", resp.StatusCode)
	}
	for _, leaked := range []string{"rdgw proxy round trip", deadAddr, "secret-path", "example.test"} {
		if strings.Contains(string(body), leaked) {
			t.Fatalf("error response leaked %q: %q", leaked, body)
		}
	}
}
