package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
)

func TestValidateListenAddressAllowsWildcard(t *testing.T) {
	for _, address := range []string{":8123", "0.0.0.0:8123", "[::]:8123", "127.0.0.1:8123"} {
		if err := validateListenAddress(address); err != nil {
			t.Errorf("validateListenAddress(%q) = %v", address, err)
		}
	}
}

func TestValidateListenAddressRejectsInvalidPort(t *testing.T) {
	for _, address := range []string{":0", ":65536", "127.0.0.1:bad", "127.0.0.1"} {
		if err := validateListenAddress(address); err == nil {
			t.Errorf("validateListenAddress(%q) unexpectedly succeeded", address)
		}
	}
}

func TestNormalizeTarget(t *testing.T) {
	tests := []struct {
		scheme, host, wantAddr string
		ok                     bool
	}{
		{"http", "example.test", "example.test:80", true},
		{"https", "example.test:8443", "example.test:8443", true},
		{"wss", "[2001:db8::1]:443", "[2001:db8::1]:443", true},
		{"tcp", "example.test", "", false},
		{"http", "example.test:0", "", false},
		{"http", "example.test:bad", "", false},
		{"http", "example.test:80:1", "", false},
	}
	for _, tt := range tests {
		_, addr, _, err := normalizeTarget(tt.scheme, tt.host)
		if tt.ok && (err != nil || addr != tt.wantAddr) {
			t.Errorf("normalizeTarget(%q,%q) = %q, %v", tt.scheme, tt.host, addr, err)
		}
		if !tt.ok && err == nil {
			t.Errorf("normalizeTarget(%q,%q) unexpectedly succeeded", tt.scheme, tt.host)
		}
	}
}

func TestNormalizeTargetPreservesExplicitHTTPPort(t *testing.T) {
	host, addr, authority, err := normalizeTarget("https", "example.test:8443")
	if err != nil {
		t.Fatal(err)
	}
	if host != "example.test" || addr != "example.test:8443" || authority != "example.test:8443" {
		t.Fatalf("got host=%q addr=%q authority=%q", host, addr, authority)
	}
}

func TestAuthStoreTokenAndOriginSnapshot(t *testing.T) {
	store := &authStore{authFile: "configured"}
	store.snapshot = authSnapshot{tokens: map[string][]string{"foo": {"secret"}}, origins: map[string]struct{}{"https://console.test": {}}}
	req, _ := http.NewRequest(http.MethodGet, "http://server/connect", nil)
	req.Header.Set("X-Tunnel-ID", "foo")
	req.Header.Set("X-Tunnel-Token", "secret")
	if _, ok, _ := store.authorize(req); !ok {
		t.Fatal("valid token rejected")
	}
	req.Header.Set("X-Tunnel-Token", "wrong")
	if _, ok, _ := store.authorize(req); ok {
		t.Fatal("invalid token accepted")
	}
	req.Header.Set("X-Tunnel-Token", "secret")
	req.Header.Set("Origin", "https://evil.test")
	if _, ok, _ := store.authorize(req); ok {
		t.Fatal("unapproved origin accepted")
	}
}

func TestAuthStoreProxyToken(t *testing.T) {
	disabled := &authStore{}
	if !disabled.authorizeProxyToken("") {
		t.Fatal("proxy auth disabled should accept missing token")
	}
	// 已配置文件但尚未加载快照时必须拒绝，避免重载失败后自动放开
	unloaded := &authStore{proxyAuthFile: "configured"}
	if unloaded.authorizeProxyToken("anything") {
		t.Fatal("unloaded proxy auth snapshot accepted token")
	}
	loaded := &authStore{proxyAuthFile: "configured"}
	loaded.snapshot = authSnapshot{proxyTokens: []string{"secret"}}
	if !loaded.authorizeProxyToken("secret") {
		t.Fatal("valid proxy token rejected")
	}
	for _, token := range []string{"", "wrong", "secret-longer"} {
		if loaded.authorizeProxyToken(token) {
			t.Fatalf("invalid proxy token %q accepted", token)
		}
	}

	req, _ := http.NewRequest(http.MethodGet, "http://server/client/foo/http/example.test/", nil)
	if loaded.authorizeProxyRequest(req) {
		t.Fatal("request without header accepted")
	}
	req.Header.Set(proxyTokenHeader, "secret")
	if !loaded.authorizeProxyRequest(req) {
		t.Fatal("request with valid header rejected")
	}
}

func TestAuthStoreReloadProxyTokens(t *testing.T) {
	path := t.TempDir() + "/proxy-auth.json"
	store := &authStore{proxyAuthFile: path}
	for _, content := range []string{`[]`, `[""]`, `not-json`} {
		if err := os.WriteFile(path, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
		if err := store.reload(); err == nil {
			t.Fatalf("reload(%s) unexpectedly succeeded", content)
		}
	}
	if err := os.WriteFile(path, []byte(`["first"]`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := store.reload(); err != nil {
		t.Fatal(err)
	}
	// 重载失败保留上一份快照
	if err := os.WriteFile(path, []byte(`[""]`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := store.reload(); err == nil {
		t.Fatal("invalid reload unexpectedly succeeded")
	}
	if !store.authorizeProxyToken("first") {
		t.Fatal("previous snapshot lost after failed reload")
	}
	if err := os.WriteFile(path, []byte(`["second","third"]`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := store.reload(); err != nil {
		t.Fatal(err)
	}
	if store.authorizeProxyToken("first") {
		t.Fatal("old proxy token still accepted after rotation")
	}
	if !store.authorizeProxyToken("second") || !store.authorizeProxyToken("third") {
		t.Fatal("rotated proxy tokens rejected")
	}
}

func TestProxyAuthHandler(t *testing.T) {
	plain := http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
		rw.WriteHeader(http.StatusOK)
	})
	store := &authStore{proxyAuthFile: "configured"}
	store.snapshot = authSnapshot{proxyTokens: []string{"secret"}}
	protected := proxyAuthHandler(store, plain)

	req := httptest.NewRequest(http.MethodGet, "http://server/metrics", nil)
	rec := httptest.NewRecorder()
	protected.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("missing token status = %d, want 401", rec.Code)
	}
	req.Header.Set(proxyTokenHeader, "secret")
	rec = httptest.NewRecorder()
	protected.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("valid token status = %d, want 200", rec.Code)
	}

	disabled := proxyAuthHandler(&authStore{}, plain)
	rec = httptest.NewRecorder()
	disabled.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://server/metrics", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("disabled proxy auth status = %d, want 200", rec.Code)
	}
}
