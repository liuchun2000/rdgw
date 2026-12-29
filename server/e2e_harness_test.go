package main

import (
	"bufio"
	"context"
	"encoding/json"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/liuchun2000/rdgw"
	"github.com/liuchun2000/rdgw/metrics"
	"golang.org/x/net/proxy"
)

const e2eClientID = "e2e-client"

// e2eOptions 定制端到端环境的鉴权文件与代理策略。
type e2eOptions struct {
	authFile   string
	originFile string
	proxy      proxyConfig
	headers    http.Header
}

// e2eEnv 由真实隧道服务端、隧道客户端和示例代理入口组成。
type e2eEnv struct {
	tunnelServer *httptest.Server
	proxyServer  *httptest.Server
	tunnel       *rdgw.Server
	connectCount atomic.Int32

	connMu  sync.Mutex
	wsConns []net.Conn
}

// trackingHijacker 记录被 Upgrade 劫持的连接，供测试主动模拟掉线。
type trackingHijacker struct {
	http.ResponseWriter
	mu    *sync.Mutex
	conns *[]net.Conn
}

func (w *trackingHijacker) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	c, rw, err := w.ResponseWriter.(http.Hijacker).Hijack()
	if err == nil {
		w.mu.Lock()
		*w.conns = append(*w.conns, c)
		w.mu.Unlock()
	}
	return c, rw, err
}

// dropConnections 关闭所有已建立的隧道 WebSocket 连接。
func (e *e2eEnv) dropConnections() {
	e.connMu.Lock()
	conns := append([]net.Conn(nil), e.wsConns...)
	e.connMu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
}

// startE2EEnv 启动完整的 /connect → 隧道 → /client/... 链路。
// 隧道客户端使用 ClientConnectWithOpts，因此服务端主动断连后会自动重连。
func startE2EEnv(t *testing.T, opts e2eOptions) *e2eEnv {
	t.Helper()
	metrics.Register()

	auth := &authStore{authFile: opts.authFile, originFile: opts.originFile}
	if opts.authFile != "" || opts.originFile != "" {
		if err := auth.reload(); err != nil {
			t.Fatalf("reload auth: %v", err)
		}
	}
	tunnel := rdgw.New(auth.authorize, rdgw.DefaultErrorWriter)
	tunnel.ClientConnectAuthorizer = func(string, string) bool { return true }

	cfg := opts.proxy
	if cfg.transports == nil {
		cfg.transports = &transportPool{}
	}
	env := &e2eEnv{tunnel: tunnel}

	connectMux := http.NewServeMux()
	connectMux.HandleFunc("/connect", func(rw http.ResponseWriter, req *http.Request) {
		env.connectCount.Add(1)
		if req.Method != http.MethodGet || !isWebSocketRequest(req) {
			rw.Header().Set("Allow", http.MethodGet)
			http.Error(rw, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		tunnel.ServeHTTP(&trackingHijacker{ResponseWriter: rw, mu: &env.connMu, conns: &env.wsConns}, req)
	})
	env.tunnelServer = httptest.NewServer(connectMux)

	proxyMux := http.NewServeMux()
	clientHandler := func(rw http.ResponseWriter, req *http.Request) { dispatch(tunnel, rw, req, cfg) }
	proxyMux.HandleFunc("/client/{id}/{scheme}/{host}", clientHandler)
	proxyMux.HandleFunc("/client/{id}/{scheme}/{host}/{path...}", clientHandler)
	proxyMux.HandleFunc("/", clientHandler)
	env.proxyServer = httptest.NewServer(proxyMux)

	headers := opts.headers
	if headers == nil {
		headers = http.Header{"X-Tunnel-ID": []string{e2eClientID}}
	}
	ctx, cancel := context.WithCancel(context.Background())
	wsURL := "ws" + strings.TrimPrefix(env.tunnelServer.URL, "http") + "/connect"
	go func() {
		_ = rdgw.ClientConnectWithOpts(ctx, wsURL, headers, nil,
			func(string, string) bool { return true }, nil,
			&rdgw.ConnectOpts{Backoff: rdgw.Backoff{Min: 10 * time.Millisecond, Max: 50 * time.Millisecond}})
	}()

	t.Cleanup(func() {
		cancel()
		env.dropConnections()
		env.proxyServer.Close()
		env.tunnelServer.Close()
		cfg.transports.close()
	})
	return env
}

// waitForSession 等待服务端完成客户端会话注册。
func waitForSession(t *testing.T, tunnel *rdgw.Server, clientID string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !tunnel.HasSession(clientID) {
		if time.Now().After(deadline) {
			t.Fatalf("server did not register session for %q in time", clientID)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func (e *e2eEnv) proxyURL(clientID, scheme, hostAuthority, pathAndQuery string) string {
	return e.proxyServer.URL + "/client/" + clientID + "/" + scheme + "/" + hostAuthority + pathAndQuery
}

// headerProxyURL 构造三头格式的请求地址：URL 只保留目标路径与查询串。
func (e *e2eEnv) headerProxyURL(pathAndQuery string) string {
	return e.proxyServer.URL + pathAndQuery
}

// e2eEchoRequest 记录上游收到的请求，用于验证代理转发是否保真。
type e2eEchoRequest struct {
	Method      string      `json:"method"`
	Path        string      `json:"path"`
	RawPath     string      `json:"rawPath"`
	EscapedPath string      `json:"escapedPath"`
	RawQuery    string      `json:"rawQuery"`
	Host        string      `json:"host"`
	Header      http.Header `json:"header"`
	Body        string      `json:"body"`
}

// newE2EEchoHandler 返回回显请求元信息与请求体的 HTTP handler。
func newE2EEchoHandler() http.Handler {
	return http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
		body, err := io.ReadAll(req.Body)
		if err != nil {
			http.Error(rw, err.Error(), http.StatusBadRequest)
			return
		}
		rw.Header().Set("Content-Type", "application/json")
		rw.Header().Set("X-Echo-Upstream", "yes")
		_ = json.NewEncoder(rw).Encode(e2eEchoRequest{
			Method:      req.Method,
			Path:        req.URL.Path,
			RawPath:     req.URL.RawPath,
			EscapedPath: req.URL.EscapedPath(),
			RawQuery:    req.URL.RawQuery,
			Host:        req.Host,
			Header:      req.Header.Clone(),
			Body:        string(body),
		})
	})
}

// newE2EWSHandler 返回 WebSocket 回显 handler，用于 WS/WSS 代理验证。
func newE2EWSHandler() http.Handler {
	upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	return http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
		conn, err := upgrader.Upgrade(rw, req, nil)
		if err != nil {
			return
		}
		defer conn.Close()
		for {
			typ, msg, err := conn.ReadMessage()
			if err != nil {
				return
			}
			if err := conn.WriteMessage(typ, append([]byte("echo:"), msg...)); err != nil {
				return
			}
		}
	})
}

// authorityOf 从 httptest.Server.URL 中取出 host[:port] authority。
func authorityOf(server *httptest.Server) string {
	for _, prefix := range []string{"http://", "https://"} {
		if strings.HasPrefix(server.URL, prefix) {
			return strings.TrimPrefix(server.URL, prefix)
		}
	}
	return server.URL
}

// startE2ETCPEcho 启动全双工 TCP 回显服务，用于 SOCKS5 长连接和大流量验证。
func startE2ETCPEcho(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp echo: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}(conn)
		}
	}()
	return ln.Addr().String()
}

// writeE2ECAFile 把测试服务器的自签证书导出为 PEM CA 文件。
func writeE2ECAFile(t *testing.T, server *httptest.Server) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "ca.pem")
	data := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatalf("write CA file: %v", err)
	}
	return path
}

// writeE2EJSON 将内容写入临时 JSON 文件，供鉴权文件加载与热重载测试使用。
func writeE2EJSON(t *testing.T, name, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatalf("write %s: %v", name, err)
	}
	return path
}

// dialE2ESOCKS5 通过 SOCKS5 代理拨号目标 TCP 地址。
func dialE2ESOCKS5(t *testing.T, proxyAddr, user, pass, targetAddr string) (net.Conn, error) {
	t.Helper()
	dialer, err := proxy.SOCKS5("tcp", proxyAddr, &proxy.Auth{User: user, Password: pass}, proxy.Direct)
	if err != nil {
		return nil, err
	}
	return dialer.Dial("tcp", targetAddr)
}

// startE2EReadUntilEOFServer 启动一个等到客户端 FIN 后才回包的 TCP 服务，
// 用于验证 SOCKS5 半关闭能把写方向 EOF 传到目标侧。
func startE2EReadUntilEOFServer(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen half-close target: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				data, err := io.ReadAll(c)
				if err != nil {
					return
				}
				_, _ = c.Write(append([]byte("reply:"), data...))
			}(conn)
		}
	}()
	return ln.Addr().String()
}

// dialE2ESOCKS5TCP 使用原始 SOCKS5 握手返回 *net.TCPConn，便于测试 TCP 半关闭。
func dialE2ESOCKS5TCP(t *testing.T, proxyAddr, user, pass, targetAddr string) *net.TCPConn {
	t.Helper()
	raw, err := net.DialTimeout("tcp", proxyAddr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	conn, ok := raw.(*net.TCPConn)
	if !ok {
		raw.Close()
		t.Fatalf("SOCKS5 listener returned %T, want *net.TCPConn", raw)
	}
	if _, err := conn.Write([]byte{0x05, 0x01, 0x02}); err != nil {
		conn.Close()
		t.Fatal(err)
	}
	method := make([]byte, 2)
	if _, err := io.ReadFull(conn, method); err != nil || method[0] != 0x05 || method[1] != 0x02 {
		conn.Close()
		t.Fatalf("method reply = %v, err = %v", method, err)
	}
	auth := []byte{0x01, byte(len(user))}
	auth = append(auth, user...)
	auth = append(auth, byte(len(pass)))
	auth = append(auth, pass...)
	if _, err := conn.Write(auth); err != nil {
		conn.Close()
		t.Fatal(err)
	}
	authResp := make([]byte, 2)
	if _, err := io.ReadFull(conn, authResp); err != nil || authResp[1] != 0x00 {
		conn.Close()
		t.Fatalf("auth reply = %v, err = %v", authResp, err)
	}
	host, portStr, err := net.SplitHostPort(targetAddr)
	if err != nil {
		conn.Close()
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		conn.Close()
		t.Fatal(err)
	}
	ip := net.ParseIP(host).To4()
	if ip == nil {
		conn.Close()
		t.Fatalf("target %q is not IPv4", targetAddr)
	}
	req := []byte{0x05, 0x01, 0x00, 0x01, ip[0], ip[1], ip[2], ip[3], byte(port >> 8), byte(port)}
	if _, err := conn.Write(req); err != nil {
		conn.Close()
		t.Fatal(err)
	}
	resp := make([]byte, 10)
	if _, err := io.ReadFull(conn, resp); err != nil || resp[0] != 0x05 || resp[1] != 0x00 {
		conn.Close()
		t.Fatalf("connect reply = %v, err = %v", resp, err)
	}
	return conn
}
