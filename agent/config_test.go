package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadConfigFileAndOverrides(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "agent.json")
	data := `{
		"listen": "127.0.0.1:19080",
		"mode": "transparent",
		"server_addr": "http://127.0.0.1:18123",
		"socks5_addr": "127.0.0.1:18124",
		"proxy_token": "file-token",
		"default_client_id": "file-client",
		"mitm": false,
		"max_concurrent": 64,
		"response_header_timeout": "45s",
		"dial_timeout": "3s",
		"client_id_rules": [{"hosts": ["*.internal"], "path_prefix": "/api", "client_id": "rule-client"}],
		"bypass_hosts": ["10.0.0.0/8"]
	}`
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("RDGW_PROXY_TOKEN", "env-token")

	cfg, err := loadConfig([]string{"-config", path})
	if err != nil {
		t.Fatalf("loadConfig from file: %v", err)
	}
	if cfg.Listen != "127.0.0.1:19080" || cfg.Mode != "transparent" || cfg.MaxConcurrent != 64 ||
		cfg.ResponseHeaderTimeout != "45s" || cfg.DialTimeout != "3s" || cfg.MITM {
		t.Fatalf("unexpected file config: %+v", cfg)
	}
	if cfg.ProxyToken != "env-token" || cfg.DefaultClientID != "file-client" {
		t.Fatalf("env token should override file: %+v", cfg)
	}
	if len(cfg.ClientIDRules) != 1 || cfg.ClientIDRules[0].ClientID != "rule-client" ||
		cfg.ClientIDRules[0].PathPrefix != "/api" || len(cfg.BypassHosts) != 1 {
		t.Fatalf("rules not loaded: %+v", cfg)
	}

	cfg, err = loadConfig([]string{
		"-config", path,
		"-listen", "127.0.0.1:18081",
		"-mode", "proxy",
		"-server-addr", "http://127.0.0.1:18223",
		"-socks5-addr", "127.0.0.1:18224",
		"-proxy-token", "flag-token",
		"-default-client-id", "flag-client",
		"-mitm", "true",
		"-auto-ca", "true",
		"-trust-client-id-header", "true",
		"-direct-without-client-id", "true",
		"-max-concurrent", "128",
	})
	if err != nil {
		t.Fatalf("loadConfig with overrides: %v", err)
	}
	if cfg.Listen != "127.0.0.1:18081" || cfg.Mode != "proxy" || cfg.ProxyToken != "flag-token" ||
		cfg.DefaultClientID != "flag-client" || !cfg.MITM || !cfg.AutoCA ||
		!cfg.TrustClientIDHeader || !cfg.DirectWithoutClientID || cfg.MaxConcurrent != 128 ||
		cfg.ServerAddr != "http://127.0.0.1:18223" || cfg.SOCKS5Addr != "127.0.0.1:18224" {
		t.Fatalf("flag overrides not applied: %+v", cfg)
	}

	cfg, err = loadConfig([]string{"-config", path, "-max-concurrent", "0"})
	if err != nil {
		t.Fatalf("loadConfig with explicit zero max-concurrent: %v", err)
	}
	if cfg.MaxConcurrent != 0 {
		t.Fatalf("explicit -max-concurrent 0 was ignored: got %d", cfg.MaxConcurrent)
	}
}

func TestLoadConfigErrors(t *testing.T) {
	t.Setenv("RDGW_PROXY_TOKEN", "")
	base := []string{
		"-server-addr", "http://127.0.0.1:18123",
		"-socks5-addr", "127.0.0.1:18124",
		"-proxy-token", testToken,
		"-default-client-id", "region-a",
	}
	cases := []struct {
		name string
		args []string
	}{
		{"unknown flag", append(append([]string{}, base...), "-unknown")},
		{"invalid boolean", append(append([]string{}, base...), "-mitm", "maybe")},
		{"invalid mode", append(append([]string{}, base...), "-mode", "invalid")},
		{"missing token", []string{"-server-addr", "http://127.0.0.1:18123", "-socks5-addr", "127.0.0.1:18124", "-default-client-id", "region-a"}},
		{"invalid server addr", append(append([]string{}, base...), "-server-addr", "https://127.0.0.1:18123")},
		{"missing config file", append(append([]string{}, base...), "-config", filepath.Join(t.TempDir(), "missing.json"))},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := loadConfig(tc.args); err == nil {
				t.Fatal("expected config error")
			}
		})
	}
	badJSON := filepath.Join(t.TempDir(), "bad.json")
	if err := os.WriteFile(badJSON, []byte("{bad"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadConfig(append(base, "-config", badJSON)); err == nil {
		t.Fatal("expected JSON parse error")
	}
}
