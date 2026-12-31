package main

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestNewHandlerServesFilesAndLogsRequests(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "hello.txt"), []byte("hello"), 0600); err != nil {
		t.Fatal(err)
	}
	atomic.StoreInt64(&counter, 0)
	var logs bytes.Buffer
	handler := newHandler(dir, &logs)

	for i := 1; i <= 2; i++ {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/hello.txt", nil))
		if rec.Code != http.StatusOK || rec.Body.String() != "hello" {
			t.Fatalf("request %d: status = %d, body = %q, want 200 / hello", i, rec.Code, rec.Body.String())
		}
		wantLog := fmt.Sprintf("request %d ", i)
		if !strings.Contains(logs.String(), wantLog) {
			t.Fatalf("logs = %q, want containing %q", logs.String(), wantLog)
		}
	}
	if got := atomic.LoadInt64(&counter); got != 2 {
		t.Fatalf("counter = %d, want 2", got)
	}
}

func TestNewHandlerNotFoundIncrementsCounter(t *testing.T) {
	atomic.StoreInt64(&counter, 0)
	var logs bytes.Buffer
	handler := newHandler(t.TempDir(), &logs)

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/missing", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", rec.Code)
	}
	if got := atomic.LoadInt64(&counter); got != 1 {
		t.Fatalf("counter = %d, want 1", got)
	}
	if !strings.Contains(logs.String(), "request 1 ") {
		t.Fatalf("logs = %q, want containing %q", logs.String(), "request 1 ")
	}
}

func TestDummyMainServesDirectory(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "hello.txt"), []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()

	bin := filepath.Join(t.TempDir(), "dummy")
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("build dummy binary: %v\n%s", err, out)
	}
	cmd := exec.Command(bin, "-listen", addr)
	cmd.Dir = dir
	var output bytes.Buffer
	cmd.Stdout = &output
	cmd.Stderr = &output
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { _ = cmd.Wait(); close(done) }()
	t.Cleanup(func() {
		select {
		case <-done:
			return
		default:
		}
		_ = cmd.Process.Kill()
		<-done
	})

	client := &http.Client{Timeout: 500 * time.Millisecond}
	url := "http://" + addr + "/hello.txt"
	var body string
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case <-done:
			t.Fatal("dummy exited early")
		default:
		}
		resp, err := client.Get(url)
		if err == nil {
			b, readErr := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if readErr == nil && resp.StatusCode == http.StatusOK {
				body = string(b)
				break
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	if body != "hello" {
		t.Fatalf("dummy served %q, want hello", body)
	}

	_ = cmd.Process.Kill()
	<-done
	logs := output.String()
	if !strings.Contains(logs, "listening ") || !strings.Contains(logs, "request 1 ") {
		t.Fatalf("dummy output = %q, want listening and request 1", logs)
	}
}
