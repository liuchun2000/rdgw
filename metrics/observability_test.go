package metrics

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

func TestObservabilityMetricsExposed(t *testing.T) {
	Register()

	IncSMActiveWS("obs-client", false)
	DecSMActiveWS("obs-client", false)
	IncSMActiveWS("obs-peer", true)
	DecSMActiveWS("obs-peer", true)
	IncSMActiveConnections("obs-client", "tcp", "example.test:80")
	DecSMActiveConnections("obs-client", "tcp", "example.test:80")
	SetProxyHTTPLimit(8)
	IncProxyHTTPActiveRequests()
	DecProxyHTTPActiveRequests()
	ObserveProxyHTTPRequest("http", "2xx", 20*time.Millisecond)
	SetProxySOCKS5Limit(4)
	IncProxySOCKS5ActiveConnections()
	DecProxySOCKS5ActiveConnections()
	IncProxySOCKS5Connections("success")
	ObserveProxySOCKS5Handshake("success", 10*time.Millisecond)
	ObserveProxySOCKS5Session(time.Second)

	rec := httptest.NewRecorder()
	promhttp.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	body := rec.Body.String()
	for _, want := range []string{
		`session_server_active_websocket_sessions{clientkey="obs-client",peer="false"} 0`,
		`session_server_active_websocket_sessions{clientkey="obs-peer",peer="true"} 0`,
		`session_server_active_connections{addr="example.test:80",clientkey="obs-client",proto="tcp"} 0`,
		`session_server_proxy_http_limit 8`,
		`session_server_proxy_http_active_requests 0`,
		`session_server_total_proxy_http_requests{outcome="2xx",scheme="http"}`,
		`session_server_proxy_http_request_duration_seconds_count{outcome="2xx",scheme="http"}`,
		`session_server_proxy_socks5_limit 4`,
		`session_server_proxy_socks5_active_connections 0`,
		`session_server_total_proxy_socks5_connections{result="success"}`,
		`session_server_proxy_socks5_handshake_duration_seconds_count{result="success"}`,
		`session_server_proxy_socks5_session_duration_seconds_count`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("metrics output missing %q", want)
		}
	}
}

func TestConnectionAddrLabelBoundedCardinality(t *testing.T) {
	Register()
	state := &connectionAddrLabelState
	state.Lock()
	oldLimit := state.limit
	state.admitted = make(map[connectionAddrKey]struct{})
	state.limit = 2
	state.Unlock()
	t.Cleanup(func() {
		state.Lock()
		state.admitted = make(map[connectionAddrKey]struct{})
		state.limit = oldLimit
		state.Unlock()
	})

	if got := connectionAddrLabel("cap-client", "tcp", "a.test:80"); got != "a.test:80" {
		t.Fatalf("first addr label = %q, want original addr", got)
	}
	if got := connectionAddrLabel("cap-client", "tcp", "b.test:80"); got != "b.test:80" {
		t.Fatalf("second addr label = %q, want original addr", got)
	}
	if got := connectionAddrLabel("cap-client", "tcp", "c.test:80"); got != connectionAddrOverflowLabel {
		t.Fatalf("overflow addr label = %q, want %q", got, connectionAddrOverflowLabel)
	}
	if got := connectionAddrLabel("cap-client", "tcp", "a.test:80"); got != "a.test:80" {
		t.Fatalf("admitted addr label changed after cap reached: %q", got)
	}

	IncSMActiveConnections("cap-client", "tcp", "c.test:80")
	IncSMTotalAddConnectionsForWS("cap-client", "tcp", "c.test:80")
	DecSMActiveConnections("cap-client", "tcp", "c.test:80")

	rec := httptest.NewRecorder()
	promhttp.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	body := rec.Body.String()
	for _, want := range []string{
		`session_server_active_connections{addr="__other__",clientkey="cap-client",proto="tcp"} 0`,
		`session_server_total_add_connections{addr="__other__",clientkey="cap-client",proto="tcp"} 1`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("metrics output missing %q", want)
		}
	}
}

func TestConcurrentRegisterAndMetricUpdates(t *testing.T) {
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		MustRegister(prometheus.NewRegistry())
	}()
	for range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			IncSMTotalAddWS("race-client", false)
			AddSMTotalTransmitBytesOnWS("race-client", 1)
			AddSMTotalReceiveBytesOnWS("race-client", 1)
			ObserveProxyHTTPRequest("http", "2xx", time.Millisecond)
		}()
	}
	wg.Wait()
}
