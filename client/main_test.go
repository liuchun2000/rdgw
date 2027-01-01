package main

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func TestLoadToken(t *testing.T) {
	dir := t.TempDir()
	for _, tc := range []struct{ name, content, want string }{
		{"plain", "secret", "secret"},
		{"lf", "secret\n", "secret"},
		{"crlf", "secret\r\n", "secret"},
		{"trailing blank lines", "secret\r\n\n", "secret"},
	} {
		path := filepath.Join(dir, tc.name)
		if err := os.WriteFile(path, []byte(tc.content), 0600); err != nil {
			t.Fatal(err)
		}
		got, err := loadToken(path)
		if err != nil || got != tc.want {
			t.Fatalf("loadToken(%q) = %q, %v; want %q", tc.name, got, err, tc.want)
		}
	}
}

func TestLoadTokenErrors(t *testing.T) {
	dir := t.TempDir()
	empty := filepath.Join(dir, "empty")
	blank := filepath.Join(dir, "blank")
	for _, tc := range []struct{ path, content string }{
		{empty, ""},
		{blank, "\r\n"},
	} {
		if err := os.WriteFile(tc.path, []byte(tc.content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct{ name, path, want string }{
		{"missing", filepath.Join(dir, "missing"), "read token file"},
		{"directory", dir, "read token file"},
		{"empty", empty, "client token file is empty"},
		{"blank", blank, "client token file is empty"},
	} {
		_, err := loadToken(tc.path)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("loadToken(%s) error = %v, want containing %q", tc.name, err, tc.want)
		}
	}
}

func TestTunnelHeaders(t *testing.T) {
	headers := tunnelHeaders("client-a", "tok")
	if got := headers["X-Tunnel-ID"]; len(got) != 1 || got[0] != "client-a" {
		t.Fatalf("X-Tunnel-ID = %q, want [client-a]", got)
	}
	if got := headers.Get("X-Tunnel-Token"); got != "tok" {
		t.Fatalf("X-Tunnel-Token = %q, want tok", got)
	}
	headers = tunnelHeaders("client-b", "")
	if _, ok := headers["X-Tunnel-Token"]; ok {
		t.Fatal("X-Tunnel-Token must be absent when token is empty")
	}
}

// buildClientBinary 编译 client 二进制，供进程级启动参数与鉴权头测试复用。
func buildClientBinary(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "rdgw-client")
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("build client binary: %v\n%s", err, out)
	}
	return bin
}

func TestClientMainTokenValidation(t *testing.T) {
	bin := buildClientBinary(t)
	dir := t.TempDir()
	empty := filepath.Join(dir, "empty")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, want string
		args       []string
	}{
		{"missing flag", "-token-file is required", nil},
		{"missing file", "read token file", []string{"-token-file", filepath.Join(dir, "absent")}},
		{"empty file", "client token file is empty", []string{"-token-file", empty}},
	} {
		out, err := exec.Command(bin, tc.args...).CombinedOutput()
		if err == nil {
			t.Fatalf("%s: client exited successfully, want failure", tc.name)
		}
		if !strings.Contains(string(out), tc.want) {
			t.Fatalf("%s: output = %q, want containing %q", tc.name, out, tc.want)
		}
	}
}

func TestClientMainSendsTunnelHeaders(t *testing.T) {
	headersCh := make(chan http.Header, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/connect" {
			http.NotFound(w, r)
			return
		}
		select {
		case headersCh <- r.Header.Clone():
		default:
		}
		http.Error(w, "stop", http.StatusServiceUnavailable)
	}))
	defer srv.Close()

	tokenPath := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenPath, []byte("e2e-token\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	bin := buildClientBinary(t)
	cmd := exec.Command(bin, "-connect", "ws"+strings.TrimPrefix(srv.URL, "http")+"/connect",
		"-id", "e2e-id", "-token-file", tokenPath, "-debug=false")
	var output bytes.Buffer
	cmd.Stdout = &output
	cmd.Stderr = &output
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	var exitErr error
	go func() { exitErr = cmd.Wait(); close(done) }()
	t.Cleanup(func() {
		select {
		case <-done:
			return
		default:
		}
		_ = cmd.Process.Kill()
		<-done
	})

	var received http.Header
	select {
	case received = <-headersCh:
	case <-time.After(5 * time.Second):
		t.Fatal("client did not connect to tunnel endpoint")
	}
	if got := received.Get("X-Tunnel-ID"); got != "e2e-id" {
		t.Fatalf("X-Tunnel-ID = %q, want e2e-id", got)
	}
	if got := received.Get("X-Tunnel-Token"); got != "e2e-token" {
		t.Fatalf("X-Tunnel-Token = %q, want e2e-token", got)
	}

	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("client did not stop on SIGTERM")
	}
	if exitErr != nil {
		t.Fatalf("client exit error = %v, output = %s", exitErr, output.String())
	}
}

func TestClientMainTargetAllowlistValidationAndSIGHUPReload(t *testing.T) {
	bin := buildClientBinary(t)
	dir := t.TempDir()
	tokenPath := filepath.Join(dir, "token")
	aclPath := filepath.Join(dir, "allowlist.json")
	if err := os.WriteFile(tokenPath, []byte("acl-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	valid := []byte(`{"targets": [{"hosts": ["*.svc.internal"], "ports": [443]}]}`)
	if err := os.WriteFile(aclPath, valid, 0o600); err != nil {
		t.Fatal(err)
	}

	// 非法白名单在启动时直接失败。
	if err := os.WriteFile(aclPath, []byte(`{"targets": [`), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(bin, "-token-file", tokenPath, "-target-allowlist-file", aclPath).CombinedOutput()
	if err == nil || !strings.Contains(string(out), "parse target allowlist") {
		t.Fatalf("invalid allowlist should fail startup, err=%v output=%s", err, out)
	}
	if err := os.WriteFile(aclPath, valid, 0o600); err != nil {
		t.Fatal(err)
	}

	connected := make(chan struct{}, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case connected <- struct{}{}:
		default:
		}
		http.Error(w, "stop", http.StatusServiceUnavailable)
	}))
	defer srv.Close()

	cmd := exec.Command(bin, "-connect", "ws"+strings.TrimPrefix(srv.URL, "http")+"/connect",
		"-id", "acl-id", "-token-file", tokenPath, "-target-allowlist-file", aclPath, "-target-dial-log")
	var output lockedBuffer
	cmd.Stdout = &output
	cmd.Stderr = &output
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	var exitErr error
	go func() { exitErr = cmd.Wait(); close(done) }()
	t.Cleanup(func() {
		select {
		case <-done:
			return
		default:
		}
		_ = cmd.Process.Kill()
		<-done
	})

	select {
	case <-connected:
	case <-time.After(5 * time.Second):
		t.Fatal("client did not connect to tunnel endpoint")
	}

	// 非法重载保留旧快照，进程继续运行；合法重载生效。
	if err := os.WriteFile(aclPath, []byte(`{"targets": [`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Process.Signal(syscall.SIGHUP); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for !strings.Contains(output.String(), "keeping previous snapshot") {
		if time.Now().After(deadline) {
			t.Fatalf("SIGHUP invalid reload did not report failure, output=%s", output.String())
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err := os.WriteFile(aclPath, []byte(`{"targets": [{"hosts": ["db.internal"], "ports": [3306]}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Process.Signal(syscall.SIGHUP); err != nil {
		t.Fatal(err)
	}
	deadline = time.Now().Add(5 * time.Second)
	for !strings.Contains(output.String(), "target allowlist reloaded") {
		if time.Now().After(deadline) {
			t.Fatalf("SIGHUP valid reload did not report success, output=%s", output.String())
		}
		time.Sleep(10 * time.Millisecond)
	}

	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("client did not stop on SIGTERM")
	}
	if exitErr != nil {
		t.Fatalf("client exit error = %v, output = %s", exitErr, output.String())
	}
}

func TestClientMainReconnectsAfterDialFailureAndCleanEnd(t *testing.T) {
	attempts := make(chan int, 16)
	var count atomic.Int32
	upgrader := websocket.Upgrader{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempt := int(count.Add(1))
		select {
		case attempts <- attempt:
		default:
		}
		if attempt == 2 {
			ws, err := upgrader.Upgrade(w, r, nil)
			if err != nil {
				return
			}
			_ = ws.Close()
			return
		}
		http.Error(w, "stop", http.StatusServiceUnavailable)
	}))
	defer srv.Close()

	tokenPath := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenPath, []byte("reconnect-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	bin := buildClientBinary(t)
	cmd := exec.Command(bin, "-connect", "ws"+strings.TrimPrefix(srv.URL, "http")+"/connect",
		"-id", "reconnect-id", "-token-file", tokenPath, "-debug=false")
	var output bytes.Buffer
	cmd.Stdout = &output
	cmd.Stderr = &output
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	var exitErr error
	go func() { exitErr = cmd.Wait(); close(done) }()
	t.Cleanup(func() {
		select {
		case <-done:
			return
		default:
		}
		_ = cmd.Process.Kill()
		<-done
	})

	deadline := time.After(10 * time.Second)
	for {
		select {
		case attempt := <-attempts:
			if attempt >= 3 {
				goto connected
			}
		case <-deadline:
			t.Fatalf("client did not reconnect through dial failure and clean tunnel end (attempts=%d), output=%s",
				count.Load(), output.String())
		}
	}
connected:
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("client did not stop on SIGTERM")
	}
	if exitErr != nil {
		t.Fatalf("client exit error = %v, output = %s", exitErr, output.String())
	}
}
