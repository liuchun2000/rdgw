package main

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestAgentStructuredLoggingAndStats(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer upstream.Close()
	f := newFakeRdgw(t, nil)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	cfg := baseConfig(f)
	cfg.Listen = ln.Addr().String()
	a, err := newAgent(cfg)
	if err != nil {
		_ = ln.Close()
		t.Fatal(err)
	}
	var logs bytes.Buffer
	a.logger = slog.New(slog.NewJSONHandler(&logs, nil))
	go func() { _ = a.serveProxy(context.Background(), ln) }()
	t.Cleanup(func() {
		_ = ln.Close()
		a.close()
	})
	listen := ln.Addr().String()

	client := &http.Client{Transport: &http.Transport{
		Proxy: func(*http.Request) (*url.URL, error) { return url.Parse("http://" + listen) },
	}}
	resp, err := client.Get(upstream.URL + "/obs")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	if a.stats.httpRequests.Load() != 1 || a.stats.httpFailures.Load() != 0 {
		t.Fatalf("unexpected stats: requests=%d failures=%d",
			a.stats.httpRequests.Load(), a.stats.httpFailures.Load())
	}

	// 关闭 rdgw 代理入口后再次请求，触发 agent 侧 RoundTrip 失败与失败事件。
	f.httpSrv.Close()
	resp, err = client.Get(upstream.URL + "/obs-fail")
	if err == nil {
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusBadGateway {
			t.Fatalf("status = %d, want 502", resp.StatusCode)
		}
	}
	if a.stats.httpFailures.Load() != 1 {
		t.Fatalf("httpFailures = %d, want 1", a.stats.httpFailures.Load())
	}
	a.stats.logSnapshot(a.logger)

	lines := strings.Split(strings.TrimSpace(logs.String()), "\n")
	var events []map[string]any
	for _, line := range lines {
		var ev map[string]any
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatalf("non-JSON log line %q: %v", line, err)
		}
		if strings.Contains(line, testToken) || strings.Contains(line, "/obs") {
			t.Fatal("proxy token and request path must not appear in agent logs: " + line)
		}
		events = append(events, ev)
	}
	var success, failure, snapshot bool
	for _, ev := range events {
		switch ev["msg"] {
		case "http_proxy":
			success = ev["status"] == float64(200) && ev["host"] != nil && ev["duration_ms"] != nil
		case "http_proxy_failed":
			failure = ev["status"] == float64(502) && ev["error"] != nil
		case "agent stats":
			snapshot = ev["http_requests"] == float64(1) && ev["http_failures"] == float64(1)
		}
	}
	if !success || !failure || !snapshot {
		t.Fatalf("missing structured events: success=%v failure=%v snapshot=%v events=%v",
			success, failure, snapshot, events)
	}
}
