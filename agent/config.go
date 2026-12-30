package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// clientIDRule 按目标主机与路径前缀把请求映射到某个 rdgw client 所在区域。
// 规则的 ClientID 需满足 server 的 validProxyClientID 约束，否则代理入口会直接返回 400。
type clientIDRule struct {
	Hosts      []string `json:"hosts"`
	PathPrefix string   `json:"path_prefix"`
	ClientID   string   `json:"client_id"`
}

// config 是 side-agent 的静态配置。
// 路由信息（client/scheme/host）由 agent 从原始请求推导并注入，调用方无需改动。
type config struct {
	Listen                string          `json:"listen"`
	Mode                  string          `json:"mode"` // proxy | transparent
	ServerAddr            string          `json:"server_addr"`
	SOCKS5Addr            string          `json:"socks5_addr"`
	ProxyToken            string          `json:"proxy_token"`
	DefaultClientID       string          `json:"default_client_id"`
	ClientIDRules         []clientIDRule  `json:"client_id_rules"`
	BypassHosts           []string        `json:"bypass_hosts"`
	MITM                  bool            `json:"mitm"`
	CAFile                string          `json:"ca_file"`
	CAKeyFile             string          `json:"ca_key_file"`
	AutoCA                bool            `json:"auto_ca"`
	CAMirrorFile          string          `json:"ca_mirror_file"`
	MaxConcurrent         int             `json:"max_concurrent"`
	ResponseHeaderTimeout string          `json:"response_header_timeout"`
	DialTimeout           string          `json:"dial_timeout"`

	ConfigFile string `json:"-"`
}

func defaultConfig() config {
	return config{
		Listen:                "127.0.0.1:18080",
		Mode:                  "proxy",
		MITM:                  true,
		MaxConcurrent:         1024,
		ResponseHeaderTimeout: "120s",
		DialTimeout:           "10s",
	}
}

func loadConfig(args []string) (config, error) {
	cfg := defaultConfig()
	fs := flag.NewFlagSet("rdgw-agent", flag.ContinueOnError)
	fs.StringVar(&cfg.ConfigFile, "config", "", "JSON config file path")
	listen := fs.String("listen", "", "override listen address")
	mode := fs.String("mode", "", "override mode: proxy|transparent")
	serverAddr := fs.String("server-addr", "", "override rdgw server HTTP proxy address")
	socks5Addr := fs.String("socks5-addr", "", "override rdgw server SOCKS5 address")
	proxyToken := fs.String("proxy-token", "", "override caller token (X-Proxy-Token / SOCKS5 password)")
	defaultClientID := fs.String("default-client-id", "", "override default rdgw client ID")
	mitm := fs.String("mitm", "", "override MITM: true|false")
	caFile := fs.String("ca-file", "", "override CA certificate PEM path")
	caKeyFile := fs.String("ca-key-file", "", "override CA private key PEM path")
	autoCA := fs.String("auto-ca", "", "override auto CA generation: true|false")
	caMirrorFile := fs.String("ca-mirror-file", "", "override generated CA certificate output path")
	maxConcurrent := fs.Int("max-concurrent", 0, "override max concurrent connections")
	if err := fs.Parse(args); err != nil {
		return cfg, err
	}
	if cfg.ConfigFile != "" {
		data, err := os.ReadFile(cfg.ConfigFile)
		if err != nil {
			return cfg, fmt.Errorf("read config: %w", err)
		}
		if err := json.Unmarshal(data, &cfg); err != nil {
			return cfg, fmt.Errorf("parse config: %w", err)
		}
	}
	if *listen != "" {
		cfg.Listen = *listen
	}
	if *mode != "" {
		cfg.Mode = *mode
	}
	if *serverAddr != "" {
		cfg.ServerAddr = *serverAddr
	}
	if *socks5Addr != "" {
		cfg.SOCKS5Addr = *socks5Addr
	}
	// 环境变量优先于配置文件中的 proxy_token，便于从 K8s Secret 注入而不写入 ConfigMap。
	if envToken := os.Getenv("RDGW_PROXY_TOKEN"); envToken != "" {
		cfg.ProxyToken = envToken
	}
	if *proxyToken != "" {
		cfg.ProxyToken = *proxyToken
	}
	if *defaultClientID != "" {
		cfg.DefaultClientID = *defaultClientID
	}
	if *mitm != "" {
		v, err := strconv.ParseBool(*mitm)
		if err != nil {
			return cfg, fmt.Errorf("invalid -mitm: %w", err)
		}
		cfg.MITM = v
	}
	if *caFile != "" {
		cfg.CAFile = *caFile
	}
	if *caKeyFile != "" {
		cfg.CAKeyFile = *caKeyFile
	}
	if *autoCA != "" {
		v, err := strconv.ParseBool(*autoCA)
		if err != nil {
			return cfg, fmt.Errorf("invalid -auto-ca: %w", err)
		}
		cfg.AutoCA = v
	}
	if *caMirrorFile != "" {
		cfg.CAMirrorFile = *caMirrorFile
	}
	if *maxConcurrent > 0 {
		cfg.MaxConcurrent = *maxConcurrent
	}
	return cfg, cfg.validate()
}

// validate 校验启动参数，避免把非法 client ID、目标地址或超时带入运行期。
func (c config) validate() error {
	if c.Mode != "proxy" && c.Mode != "transparent" {
		return fmt.Errorf("mode must be proxy or transparent, got %q", c.Mode)
	}
	if c.Listen == "" {
		return errors.New("listen is required")
	}
	if c.ProxyToken == "" {
		return errors.New("proxy_token is required")
	}
	u, err := url.Parse(c.ServerAddr)
	if err != nil || u.Scheme != "http" || u.Host == "" {
		return fmt.Errorf("server_addr must be an http URL, got %q", c.ServerAddr)
	}
	if c.SOCKS5Addr == "" {
		return errors.New("socks5_addr is required")
	}
	if _, _, err := net.SplitHostPort(c.SOCKS5Addr); err != nil {
		return fmt.Errorf("invalid socks5_addr %q: %w", c.SOCKS5Addr, err)
	}
	if c.DefaultClientID == "" && len(c.ClientIDRules) == 0 {
		return errors.New("default_client_id or client_id_rules is required")
	}
	if c.DefaultClientID != "" && !validClientID(c.DefaultClientID) {
		return fmt.Errorf("invalid default_client_id %q", c.DefaultClientID)
	}
	for i, r := range c.ClientIDRules {
		if !validClientID(r.ClientID) {
			return fmt.Errorf("invalid client_id_rules[%d].client_id %q", i, r.ClientID)
		}
		for _, p := range r.Hosts {
			if _, _, ok := parseHostPattern(p); !ok {
				return fmt.Errorf("invalid client_id_rules[%d].hosts entry %q", i, p)
			}
		}
	}
	for i, p := range c.BypassHosts {
		if _, _, ok := parseHostPattern(p); !ok {
			return fmt.Errorf("invalid bypass_hosts[%d] %q", i, p)
		}
	}
	if c.MITM && !c.AutoCA && (c.CAFile == "" || c.CAKeyFile == "") {
		return errors.New("mitm requires ca_file + ca_key_file, or auto_ca: true")
	}
	if !c.MITM && c.CAFile != "" && c.CAKeyFile == "" {
		return errors.New("ca_key_file must be set together with ca_file")
	}
	if c.MaxConcurrent < 0 {
		return errors.New("max_concurrent must be non-negative")
	}
	if _, err := time.ParseDuration(c.ResponseHeaderTimeout); err != nil {
		return fmt.Errorf("invalid response_header_timeout: %w", err)
	}
	if _, err := time.ParseDuration(c.DialTimeout); err != nil {
		return fmt.Errorf("invalid dial_timeout: %w", err)
	}
	return nil
}

// validClientID 与 rdgw server 的 validProxyClientID 保持一致，
// 同时匹配 SOCKS5 用户名 128 字节上限，使同一 client ID 在两条通道通用。
func validClientID(id string) bool {
	if id == "" || len(id) > 128 {
		return false
	}
	for i := 0; i < len(id); i++ {
		b := id[i]
		if b <= ' ' || b == 0x7f || b == '/' || b == '\\' || b == '?' || b == '#' {
			return false
		}
	}
	return true
}

// parseHostPattern 支持精确主机、*.后缀 与 CIDR 三种形式，统一忽略端口。
func parseHostPattern(pattern string) (string, string, bool) {
	p := strings.TrimSpace(pattern)
	if p == "" {
		return "", "", false
	}
	if _, ipNet, err := net.ParseCIDR(p); err == nil {
		return "cidr", ipNet.String(), true
	}
	if strings.HasPrefix(p, "*.") && len(p) > 2 {
		return "suffix", strings.ToLower(strings.TrimSuffix(p[2:], ".")), true
	}
	host := p
	if h, _, err := net.SplitHostPort(p); err == nil {
		host = h
	}
	host = strings.ToLower(strings.Trim(host, "[]"))
	if host == "" || strings.ContainsAny(host, "/\\ \t\r\n") {
		return "", "", false
	}
	return "exact", host, true
}

func matchHostPattern(pattern, host string) bool {
	kind, value, ok := parseHostPattern(pattern)
	if !ok {
		return false
	}
	h := strings.ToLower(host)
	if hIndex := strings.IndexByte(h, ':'); hIndex >= 0 && strings.Count(h, ":") == 1 {
		h = h[:hIndex]
	}
	h = strings.Trim(h, "[]")
	switch kind {
	case "cidr":
		_, ipNet, _ := net.ParseCIDR(value)
		ip := net.ParseIP(h)
		return ip != nil && ipNet.Contains(ip)
	case "suffix":
		return h == value || strings.HasSuffix(h, "."+value)
	default:
		return h == value
	}
}

// resolveClientID 按顺序匹配规则，未命中时使用默认 client ID。
// path 为原始请求路径，用于同域不同业务按需分流到不同区域。
func (c config) resolveClientID(host, path string) (string, bool) {
	for _, r := range c.ClientIDRules {
		if r.PathPrefix != "" && !strings.HasPrefix(path, r.PathPrefix) {
			continue
		}
		for _, p := range r.Hosts {
			if matchHostPattern(p, host) {
				return r.ClientID, true
			}
		}
	}
	return c.DefaultClientID, c.DefaultClientID != ""
}

func (c config) shouldBypassMITM(host string) bool {
	if !c.MITM {
		return true
	}
	for _, p := range c.BypassHosts {
		if matchHostPattern(p, host) {
			return true
		}
	}
	return false
}
