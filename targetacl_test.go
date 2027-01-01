package rdgw

import (
	"bytes"
	"context"
	"errors"
	"net"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/sirupsen/logrus"
)

func TestParseTargetACL(t *testing.T) {
	cases := []struct {
		name    string
		input   string
		wantErr bool
		allowed []string
		denied  []string
	}{
		{
			name:    "omitted targets allows all",
			input:   `{}`,
			allowed: []string{"tcp/any.example.com:443", "tcp/10.0.0.1:22"},
		},
		{
			name:   "empty targets denies all",
			input:  `{"targets": []}`,
			denied: []string{"tcp/any.example.com:443", "tcp/10.0.0.1:22"},
		},
		{
			name: "exact suffix cidr and port ranges",
			input: `{
				"targets": [
					{"hosts": ["api.prod.internal", "*.svc.internal", "10.20.0.0/16", "fd00:10::/64"], "ports": [80, 443, "8000-8999"]},
					{"hosts": ["db.prod.internal"], "ports": [3306]}
				]
			}`,
			allowed: []string{
				"tcp/api.prod.internal:443",
				"tcp/svc.internal:80",
				"tcp/a.b.svc.internal:8000",
				"tcp/10.20.3.4:8999",
				"tcp/[fd00:10::1]:443",
				"tcp/db.prod.internal:3306",
				"tcp/public.example.com:443", // CIDR 规则存在，交由 Dial 按解析 IP 裁决
			},
			denied: []string{
				"tcp/api.prod.internal:3306",
				"tcp/10.21.0.1:443",
				"udp/api.prod.internal:443",
				"tcp/api.prod.internal",
			},
		},
		{
			name:    "invalid host pattern",
			input:   `{"targets": [{"hosts": ["*.svc.internal/bad"]}]}`,
			wantErr: true,
		},
		{
			name:    "invalid port range",
			input:   `{"targets": [{"hosts": ["a.internal"], "ports": ["9000-8000"]}]}`,
			wantErr: true,
		},
		{
			name:    "port out of range",
			input:   `{"targets": [{"hosts": ["a.internal"], "ports": [70000]}]}`,
			wantErr: true,
		},
		{
			name:    "rule without hosts",
			input:   `{"targets": [{"ports": [443]}]}`,
			wantErr: true,
		},
		{
			name:    "invalid json",
			input:   `{`,
			wantErr: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			acl, err := ParseTargetACL([]byte(tc.input))
			if tc.wantErr {
				if err == nil {
					t.Fatal("expected parse error")
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected parse error: %v", err)
			}
			for _, addr := range tc.allowed {
				parts := splitProtoAddr(t, addr)
				if !acl.Allow(parts[0], parts[1]) {
					t.Errorf("expected %s to be allowed", addr)
				}
			}
			for _, addr := range tc.denied {
				parts := splitProtoAddr(t, addr)
				if acl.Allow(parts[0], parts[1]) {
					t.Errorf("expected %s to be denied", addr)
				}
			}
		})
	}
}

func splitProtoAddr(t *testing.T, s string) [2]string {
	t.Helper()
	for i := 0; i < len(s); i++ {
		if s[i] == '/' {
			return [2]string{s[:i], s[i+1:]}
		}
	}
	t.Fatalf("invalid test address %q", s)
	return [2]string{}
}

func TestTargetACLAllowResolved(t *testing.T) {
	acl, err := ParseTargetACL([]byte(`{
		"targets": [
			{"hosts": ["*.svc.internal"], "ports": [80, 443]},
			{"hosts": ["105.20.0.0/16"], "ports": [443, 8080]}
		]
	}`))
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		host, ip string
		port     int
		want     bool
	}{
		// 域名在白名单、解析 IP 段不在白名单：允许
		{"api.svc.internal", "10.99.1.2", 443, true},
		// 域名在白名单、解析 IP 命中公网段：允许（域名规则表达 DNS 信任）
		{"api.svc.internal", "105.20.1.2", 443, true},
		// 域名不在白名单、解析 IP 命中 CIDR 白名单：允许
		{"public.example.com", "105.20.3.4", 443, true},
		// 域名不在白名单、解析 IP 不在 CIDR 白名单：拒绝
		{"public.example.com", "203.0.113.9", 443, false},
		// 端口不在对应规则内：拒绝
		{"public.example.com", "105.20.3.4", 8081, false},
		{"api.svc.internal", "10.99.1.2", 8080, false},
	}
	for _, tc := range cases {
		if got := acl.AllowResolved("tcp", tc.host, tc.ip, tc.port); got != tc.want {
			t.Errorf("AllowResolved(%q, %q, %d) = %v, want %v", tc.host, tc.ip, tc.port, got, tc.want)
		}
	}
	if acl.AllowResolved("udp", "api.svc.internal", "10.99.1.2", 443) {
		t.Error("non tcp should be denied")
	}
}

func TestTargetACLDialUsesResolvedIP(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	_, portStr, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := strconv.Atoi(portStr); err != nil {
		t.Fatal(err)
	}

	acl, err := ParseTargetACL([]byte(`{"targets": [{"hosts": ["127.0.0.1/32"], "ports": [` + portStr + `]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if !acl.Allow("tcp", "127.0.0.1:"+portStr) {
		t.Fatal("literal IP should be allowed at authorizer stage")
	}
	conn, err := acl.Dial(context.Background(), "tcp", "127.0.0.1:"+portStr)
	if err != nil {
		t.Fatalf("Dial failed: %v", err)
	}
	_ = conn.Close()

	denied, err := ParseTargetACL([]byte(`{"targets": [{"hosts": ["10.99.0.0/16"], "ports": [` + portStr + `]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if denied.Allow("tcp", "127.0.0.1:"+portStr) {
		t.Fatal("literal IP outside CIDR should be denied")
	}
	if _, err := denied.Dial(context.Background(), "tcp", "127.0.0.1:"+portStr); !errors.Is(err, ErrTargetNotAllowed) {
		t.Fatalf("Dial error = %v, want ErrTargetNotAllowed", err)
	}
}

func TestTargetACLDialResolvedClassifiesDecisions(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	portStr := strconv.Itoa(port)
	_ = ln.Close() // 该端口无人监听，用于稳定触发拨号失败。

	acl, err := ParseTargetACL([]byte(`{"targets": [{"hosts": ["127.0.0.1/32"], "ports": [` + portStr + `]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	acl.LogDeny = true
	address := "target.example.com:" + portStr
	allowedIP := net.IPAddr{IP: net.ParseIP("127.0.0.1")}
	deniedIP := net.IPAddr{IP: net.ParseIP("203.0.113.9")}

	cases := []struct {
		name       string
		ips        []net.IPAddr
		wantDeny   bool
		wantDialEr bool
		wantPolicy bool
	}{
		{"all dial failures", []net.IPAddr{allowedIP}, false, true, false},
		{"all policy denials", []net.IPAddr{deniedIP}, true, false, true},
		{"denied then dial failure", []net.IPAddr{deniedIP, allowedIP}, true, true, false},
		{"dial failure then denied", []net.IPAddr{allowedIP, deniedIP}, true, true, false},
		{"no resolved addresses", nil, false, true, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			origOut := logrus.StandardLogger().Out
			origLevel := logrus.GetLevel()
			logrus.SetOutput(&buf)
			logrus.SetLevel(logrus.WarnLevel)
			defer func() {
				logrus.SetOutput(origOut)
				logrus.SetLevel(origLevel)
			}()

			_, err := acl.dialResolved(context.Background(), "tcp", address, "target.example.com", portStr, port, tc.ips)
			if err == nil {
				t.Fatal("expected dial error")
			}
			if got := errors.Is(err, ErrTargetNotAllowed); got != tc.wantPolicy {
				t.Errorf("errors.Is(err, ErrTargetNotAllowed) = %v, want %v (err=%v)", got, tc.wantPolicy, err)
			}
			logs := buf.String()
			if got := strings.Contains(logs, "result=deny"); got != tc.wantDeny {
				t.Errorf("deny log = %v, want %v (logs=%s)", got, tc.wantDeny, logs)
			}
			if got := strings.Contains(logs, "result=dial_error"); got != tc.wantDialEr {
				t.Errorf("dial_error log = %v, want %v (logs=%s)", got, tc.wantDialEr, logs)
			}
		})
	}
}

func TestLoadTargetACL(t *testing.T) {
	path := t.TempDir() + "/allowlist.json"
	data := []byte(`{"targets": [{"hosts": ["*.internal"], "ports": [443]}]}`)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	acl, err := LoadTargetACL(path)
	if err != nil {
		t.Fatal(err)
	}
	if !acl.Allow("tcp", "a.internal:443") {
		t.Fatal("expected loaded policy to allow a.internal:443")
	}
	if err := os.WriteFile(path, []byte(`{"targets": [`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadTargetACL(path); err == nil {
		t.Fatal("expected invalid config to fail reload")
	}
	if !acl.Allow("tcp", "a.internal:443") {
		t.Fatal("old snapshot should remain effective after failed reload")
	}
}
