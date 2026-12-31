package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const agentE2EToken = "agent-e2e-caller-token"

// buildAgentBinary 编译独立 agent 模块，供端到端测试启动真实进程。
func buildAgentBinary(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "rdgw-agent")
	cmd := exec.Command("go", "build", "-o", bin, ".")
	cmd.Dir = filepath.Join("..", "agent")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build agent binary: %v\n%s", err, out)
	}
	return bin
}

// startAgentProcess 用配置文件启动真实 agent 进程，并等待其代理端口就绪。
func startAgentProcess(t *testing.T, bin, cfgPath, listen string) {
	t.Helper()
	cmd := exec.Command(bin, "-config", cfgPath)
	var output bytes.Buffer
	cmd.Stdout = &output
	cmd.Stderr = &output
	if err := cmd.Start(); err != nil {
		t.Fatalf("start agent: %v", err)
	}
	done := make(chan struct{})
	go func() {
		_ = cmd.Wait()
		close(done)
	}()
	t.Cleanup(func() {
		_ = cmd.Process.Signal(os.Interrupt)
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			_ = cmd.Process.Kill()
			<-done
		}
	})

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case <-done:
			t.Fatalf("agent exited early: %s", output.String())
		default:
		}
		c, err := net.DialTimeout("tcp", listen, 100*time.Millisecond)
		if err == nil {
			_ = c.Close()
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("agent did not listen on %s: %s", listen, output.String())
}

func writeAgentE2EConfig(t *testing.T, bin, serverAddr, socksAddr, listen string) {
	t.Helper()
	cfg := map[string]any{
		"listen":           listen,
		"mode":             "proxy",
		"server_addr":      serverAddr,
		"socks5_addr":      socksAddr,
		"proxy_token":      agentE2EToken,
		"default_client_id": e2eClientID,
		"mitm":             false,
	}
	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "agent.json")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	startAgentProcess(t, bin, path, listen)
}

// TestAgentWithRealServer 验证真实 agent 进程与真实 server 的 HTTP 三头路由和 SOCKS5 契约。
func TestAgentWithRealServer(t *testing.T) {
	dir := t.TempDir()
	proxyAuthPath := filepath.Join(dir, "proxy-auth.json")
	if err := os.WriteFile(proxyAuthPath, []byte(`["`+agentE2EToken+`"]`), 0o600); err != nil {
		t.Fatal(err)
	}
	auth := &authStore{proxyAuthFile: proxyAuthPath}
	if err := auth.reload(); err != nil {
		t.Fatalf("load proxy auth: %v", err)
	}
	env := startE2EEnv(t, e2eOptions{proxy: proxyConfig{proxyAuth: auth}})
	waitForSession(t, env.tunnel, e2eClientID)
	socksLn, err := startSocks5Listener(env.tunnel, "127.0.0.1:0", nil, auth)
	if err != nil {
		t.Fatalf("start socks5 listener: %v", err)
	}
	defer socksLn.Close()

	bin := buildAgentBinary(t)
	reserve := func() string {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		addr := ln.Addr().String()
		_ = ln.Close()
		return addr
	}
	listen := reserve()
	writeAgentE2EConfig(t, bin, env.proxyServer.URL, socksLn.ln.Addr().String(), listen)
	proxyURL := "http://" + listen

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(w, "real-server:%s:%s", r.Method, r.URL.RequestURI())
	}))
	defer upstream.Close()

	client := &http.Client{Transport: &http.Transport{
		Proxy: func(*http.Request) (*url.URL, error) { return url.Parse(proxyURL) },
	}}
	resp, err := client.Get(upstream.URL + "/agent/e2e?k=v")
	if err != nil {
		t.Fatalf("agent HTTP proxy request: %v", err)
	}
	body, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil || resp.StatusCode != http.StatusOK || string(body) != "real-server:GET:/agent/e2e?k=v" {
		t.Fatalf("agent HTTP proxy = %d %q, err=%v", resp.StatusCode, body, err)
	}

	// MITM=false 时 CONNECT 走裸 SOCKS5，经真实 server 隧道连到 TCP echo。
	echoAddr := startE2ETCPEcho(t)
	conn, err := net.DialTimeout("tcp", listen, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	connectReq := "CONNECT " + echoAddr + " HTTP/1.1\r\nHost: " + echoAddr + "\r\n\r\n"
	if _, err := conn.Write([]byte(connectReq)); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(conn)
	statusLine, err := br.ReadString('\n')
	if err != nil || !strings.Contains(statusLine, "200") {
		buffered, _ := io.ReadAll(br)
		t.Fatalf("CONNECT via real SOCKS5 = %q %q, err=%v", statusLine, buffered, err)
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
	payload := []byte("agent-to-real-socks5")
	if _, err := conn.Write(payload); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(br, got); err != nil || string(got) != string(payload) {
		t.Fatalf("SOCKS5 echo = %q, err=%v", got, err)
	}
}
