package main

import (
	"strings"
	"testing"
)

func TestIsLoopbackListenAddress(t *testing.T) {
	for _, address := range []string{"127.0.0.1:8123", "127.0.0.2:8123", "[::1]:8123", "localhost:8123", "LOCALHOST:8123"} {
		if !isLoopbackListenAddress(address) {
			t.Errorf("isLoopbackListenAddress(%q) = false, want true", address)
		}
	}
	for _, address := range []string{":8123", "0.0.0.0:8123", "[::]:8123", "10.0.0.1:8123", "example.com:8123", "127.0.0.1", "bad"} {
		if isLoopbackListenAddress(address) {
			t.Errorf("isLoopbackListenAddress(%q) = true, want false", address)
		}
	}
}

func TestSecurityPreflight(t *testing.T) {
	loopbackSingle := startupConfig{
		mode:           "single",
		listenAddr:     "127.0.0.1:8123",
		verifyUpstream: true,
	}
	productionValid := startupConfig{
		production:     true,
		mode:           "split",
		connectAddr:    "0.0.0.0:8123",
		proxyAddr:      "0.0.0.0:8124",
		clientAuthFile: "client-auth.json",
		proxyAuthFile:  "proxy-auth.json",
		verifyUpstream: true,
	}

	tests := []struct {
		name           string
		cfg            startupConfig
		wantErr        string
		wantWarnings   []string
		forbidWarnings []string
	}{
		{
			name:         "loopback single without auth allowed in development",
			cfg:          loopbackSingle,
			wantWarnings: []string{"client auth disabled"},
		},
		{
			name:    "non-loopback without client auth rejected",
			cfg:     startupConfig{mode: "single", listenAddr: "0.0.0.0:8123", verifyUpstream: true},
			wantErr: "without -client-auth-file",
		},
		{
			name: "non-loopback single accepted with explicit risk acknowledgement",
			cfg: startupConfig{
				mode:                "single",
				listenAddr:          "0.0.0.0:8123",
				verifyUpstream:      true,
				allowInsecureListen: true,
			},
			wantWarnings: []string{
				"client auth disabled on non-loopback listeners",
				"single listener mode on non-loopback address",
				"no caller authentication",
			},
		},
		{
			name: "non-loopback single with client auth still requires acknowledgement",
			cfg: startupConfig{
				mode:           "single",
				listenAddr:     "0.0.0.0:8123",
				clientAuthFile: "client-auth.json",
				verifyUpstream: true,
			},
			wantErr: "single listener mode on non-loopback address",
		},
		{
			name: "non-loopback split with client and caller auth passes",
			cfg: startupConfig{
				mode:           "split",
				connectAddr:    "0.0.0.0:8123",
				proxyAddr:      "0.0.0.0:8124",
				clientAuthFile: "client-auth.json",
				proxyAuthFile:  "proxy-auth.json",
				verifyUpstream: true,
			},
			forbidWarnings: []string{"client auth disabled", "no caller authentication"},
		},
		{
			name: "non-loopback proxy without caller auth warns",
			cfg: startupConfig{
				mode:           "split",
				connectAddr:    "127.0.0.1:8123",
				proxyAddr:      "0.0.0.0:8124",
				clientAuthFile: "client-auth.json",
				verifyUpstream: true,
			},
			wantWarnings: []string{"no caller authentication"},
		},
		{
			name: "non-loopback socks5 without caller auth warns",
			cfg: startupConfig{
				mode:           "single",
				listenAddr:     "127.0.0.1:8123",
				socksAddr:      "0.0.0.0:2222",
				clientAuthFile: "client-auth.json",
				verifyUpstream: true,
			},
			wantWarnings: []string{"no caller authentication"},
		},
		{
			name: "loopback split without auth allowed with warning",
			cfg: startupConfig{
				mode:           "split",
				connectAddr:    "127.0.0.1:8123",
				proxyAddr:      "[::1]:8124",
				verifyUpstream: true,
			},
			wantWarnings: []string{"client auth disabled"},
		},
		{
			name: "disabled upstream verification warns and ignores CA file",
			cfg: startupConfig{
				mode:           "single",
				listenAddr:     "127.0.0.1:8123",
				upstreamCAFile: "ca.pem",
			},
			wantWarnings: []string{"upstream TLS verification disabled", "-upstream-ca-file has no effect"},
		},
		{
			name: "production valid split configuration passes",
			cfg:  productionValid,
		},
		{
			name: "production requires client auth file",
			cfg: startupConfig{
				production:     true,
				mode:           "split",
				connectAddr:    "0.0.0.0:8123",
				proxyAddr:      "0.0.0.0:8124",
				proxyAuthFile:  "proxy-auth.json",
				verifyUpstream: true,
			},
			wantErr: "-client-auth-file",
		},
		{
			name: "production requires proxy auth file",
			cfg: startupConfig{
				production:     true,
				mode:           "split",
				connectAddr:    "0.0.0.0:8123",
				proxyAddr:      "0.0.0.0:8124",
				clientAuthFile: "client-auth.json",
				verifyUpstream: true,
			},
			wantErr: "-proxy-auth-file",
		},
		{
			name: "production requires split mode",
			cfg: startupConfig{
				production:     true,
				mode:           "single",
				listenAddr:     "127.0.0.1:8123",
				clientAuthFile: "client-auth.json",
				proxyAuthFile:  "proxy-auth.json",
				verifyUpstream: true,
			},
			wantErr: "-listener-mode split",
		},
		{
			name: "production requires upstream TLS verification",
			cfg: startupConfig{
				production:     true,
				mode:           "split",
				connectAddr:    "0.0.0.0:8123",
				proxyAddr:      "0.0.0.0:8124",
				clientAuthFile: "client-auth.json",
				proxyAuthFile:  "proxy-auth.json",
			},
			wantErr: "upstream TLS verification",
		},
		{
			name: "production forbids debug",
			cfg: startupConfig{
				production:     true,
				mode:           "split",
				connectAddr:    "0.0.0.0:8123",
				proxyAddr:      "0.0.0.0:8124",
				clientAuthFile: "client-auth.json",
				proxyAuthFile:  "proxy-auth.json",
				verifyUpstream: true,
				debug:          true,
			},
			wantErr: "-debug",
		},
		{
			name: "production forbids insecure listen acknowledgement",
			cfg: startupConfig{
				production:          true,
				mode:                "split",
				connectAddr:         "0.0.0.0:8123",
				proxyAddr:           "0.0.0.0:8124",
				clientAuthFile:      "client-auth.json",
				proxyAuthFile:       "proxy-auth.json",
				verifyUpstream:      true,
				allowInsecureListen: true,
			},
			wantErr: "-allow-insecure-listen",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			warnings, err := securityPreflight(tc.cfg)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("securityPreflight error = %v, want substring %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("securityPreflight unexpected error: %v", err)
			}
			joined := strings.Join(warnings, "\n")
			for _, want := range tc.wantWarnings {
				if !strings.Contains(joined, want) {
					t.Errorf("warnings %q missing %q", joined, want)
				}
			}
			for _, forbid := range tc.forbidWarnings {
				if strings.Contains(joined, forbid) {
					t.Errorf("warnings %q unexpectedly contain %q", joined, forbid)
				}
			}
		})
	}
}

func TestStartupSummaryReportsExposureAndAuthState(t *testing.T) {
	cfg := startupConfig{
		mode:           "split",
		connectAddr:    "127.0.0.1:8123",
		proxyAddr:      "0.0.0.0:8124",
		socksAddr:      "0.0.0.0:2222",
		clientAuthFile:      "client-auth.json",
		proxyAuthFile:       "proxy-auth.json",
		originAllowlistFile: "origin-allowlist.json",
		verifyUpstream:      true,
	}
	summary := strings.Join(cfg.startupSummary(), "\n")
	for _, want := range []string{
		"connect (/connect) on 127.0.0.1:8123: loopback only",
		"proxy (/client, /metrics) on 0.0.0.0:8124: non-loopback",
		"socks5 on 0.0.0.0:2222: non-loopback",
		"mode=development",
		"client-auth=client-auth.json",
		"proxy-caller-auth=proxy-auth.json",
		"origin-allowlist=origin-allowlist.json",
		"upstream-tls-verify=true",
	} {
		if !strings.Contains(summary, want) {
			t.Errorf("startupSummary missing %q:\n%s", want, summary)
		}
	}

	cfg.production = true
	cfg.clientAuthFile = ""
	cfg.proxyAuthFile = ""
	cfg.originAllowlistFile = ""
	cfg.verifyUpstream = false
	joined := strings.Join(cfg.startupSummary(), "\n")
	for _, want := range []string{"mode=production", "client-auth=disabled", "proxy-caller-auth=disabled", "origin-allowlist=disabled", "upstream-tls-verify=false"} {
		if !strings.Contains(joined, want) {
			t.Errorf("production startupSummary missing %q:\n%s", want, joined)
		}
	}
}
