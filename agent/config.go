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

// clientIDFromHeader 是信任应用头模式下的内部占位 ID，
// 仅用于通过 TLS/CONNECT 解密前的静态路由门槛，绝不会发往 rdgw server。
const clientIDFromHeader = "__rdgw_from_header__"

// config 是 side-agent 的静态配置。
// scheme/host 由 agent 从原始请求推导并注入；client ID 默认同样由静态规则推导，
// 仅在 trust_client_id_header 开启时才采用调用方请求中的 Rdgw-Client-Id。
type config struct {
	Listen                string         `json:"listen"`
	Mode                  string         `json:"mode"` // proxy | transparent
	ServerAddr            string         `json:"server_addr"`
	SOCKS5Addr            string         `json:"socks5_addr"`
	ProxyToken            string         `json:"proxy_token"`
	DefaultClientID       string         `json:"default_client_id"`
	ClientIDRules         []clientIDRule `json:"client_id_rules"`
	TrustClientIDHeader   bool           `json:"trust_client_id_header"`
	DirectWithoutClientID bool           `json:"direct_without_client_id"`
	BypassHosts           []string       `json:"bypass_hosts"`
	MITM                  bool           `json:"mitm"`
	CAFile                string         `json:"ca_file"`
	CAKeyFile             string         `json:"ca_key_file"`
	AutoCA                bool           `json:"auto_ca"`
	CAMirrorFile          string         `json:"ca_mirror_file"`
	MaxConcurrent         int            `json:"max_concurrent"`
	ResponseHeaderTimeout string         `json:"response_header_timeout"`
	DialTimeout           string         `json:"dial_timeout"`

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
	trustClientIDHeader := fs.String("trust-client-id-header", "", "override trusting caller Rdgw-Client-Id header: true|false")
	directWithoutClientID := fs.String("direct-without-client-id", "", "override direct connection fallback when no client ID: true|false")
	maxConcurrent := fs.Int("max-concurrent", 0, "override max concurrent connections")
	if err := fs.Parse(args); err != nil {
		return cfg, err
	}
	// 记录显式传入的命令行参数，用于区分「未设置」与「显式设置为 0（不限并发）」。
	explicit := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { explicit[f.Name] = true })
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
	if *trustClientIDHeader != "" {
		v, err := strconv.ParseBool(*trustClientIDHeader)
		if err != nil {
			return cfg, fmt.Errorf("invalid -trust-client-id-header: %w", err)
		}
		cfg.TrustClientIDHeader = v
	}
	if *directWithoutClientID != "" {
		v, err := strconv.ParseBool(*directWithoutClientID)
		if err != nil {
			return cfg, fmt.Errorf("invalid -direct-without-client-id: %w", err)
		}
		cfg.DirectWithoutClientID = v
	}
	if explicit["max-concurrent"] {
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
	// SOCKS5 认证密码上限为 128 字节，与 server/rawtcp.go 一致，避免 HTTP 正常而 SOCKS5 认证失败。
	if len(c.ProxyToken) > maxSOCKS5CredentialLen {
		return fmt.Errorf("proxy_token must be at most %d bytes", maxSOCKS5CredentialLen)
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
	// 信任调用方 Rdgw-Client-Id 时透明模式允许不配静态规则；但 CONNECT 与 TLS
	// 解密前看不到应用请求头，且 proxy 模式始终需要静态规则完成 CONNECT 路由。
	if !c.TrustClientIDHeader && !c.hasStaticClientID() {
		return errors.New("default_client_id or client_id_rules is required (unless trust_client_id_header is true)")
	}
	if !c.hasStaticClientID() && !c.DirectWithoutClientID {
		return errors.New("default_client_id or client_id_rules is required for CONNECT/TLS pre-decryption routing (or enable direct_without_client_id)")
	}
	if c.Mode == "proxy" && !c.hasStaticClientID() {
		return errors.New("proxy mode requires default_client_id or client_id_rules for CONNECT routing")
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

// maxSOCKS5CredentialLen 是 rdgw server SOCKS5 用户名与密码的最大长度（server/rawtcp.go）。
const maxSOCKS5CredentialLen = 128

// validClientID 与 rdgw server 的 validProxyClientID 保持一致，
// 同时匹配 SOCKS5 用户名长度上限，使同一 client ID 在两条通道通用。
func validClientID(id string) bool {
	if id == "" || len(id) > maxSOCKS5CredentialLen {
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

// parseHostPattern 支持精确主机、*.后缀 与 CIDR 三种形式，统一忽略可选端口。
func parseHostPattern(pattern string) (string, string, bool) {
	p := strings.TrimSpace(pattern)
	if p == "" {
		return "", "", false
	}
	if _, ipNet, err := net.ParseCIDR(p); err == nil {
		return "cidr", ipNet.String(), true
	}
	host := p
	if h, _, err := net.SplitHostPort(p); err == nil {
		host = h
	}
	host = strings.ToLower(strings.Trim(host, "[]"))
	if strings.HasPrefix(host, "*.") && len(host) > 2 {
		suffix := strings.TrimSuffix(host[2:], ".")
		if suffix == "" || strings.ContainsAny(suffix, "/\\ \t\r\n:") {
			return "", "", false
		}
		return "suffix", suffix, true
	}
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
	h := strings.ToLower(strings.TrimSpace(host))
	if strings.HasPrefix(h, "[") {
		// 带方括号的 IPv6 可附端口，需先按 host:port 拆分再去掉方括号。
		if hostPart, _, err := net.SplitHostPort(h); err == nil {
			h = hostPart
		}
		h = strings.Trim(h, "[]")
	} else if strings.Count(h, ":") == 1 {
		h = h[:strings.IndexByte(h, ':')]
	}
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

func (c config) hasStaticClientID() bool {
	return c.DefaultClientID != "" || len(c.ClientIDRules) > 0
}

// resolveClientID 按顺序匹配规则，未命中时使用默认 client ID。
// path 为原始请求路径，用于同域不同业务按需分流到不同区域。
// 透明模式下若没有任何静态 ID 且开启应用头信任与直连兜底，返回内部占位值
// 仅用于通过解密前门槛；后续由 forward.go 从解密后的请求头解析真实 client ID，
// 未带合法头时则直连原始目的。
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
	if c.DefaultClientID != "" {
		return c.DefaultClientID, true
	}
	if c.Mode == "transparent" && c.TrustClientIDHeader && c.DirectWithoutClientID {
		return clientIDFromHeader, true
	}
	return "", false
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
