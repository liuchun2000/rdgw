package main

import (
	"fmt"
	"net"
	"strings"
)

// startupConfig 汇总启动安全预检与暴露面摘要所需的配置。
type startupConfig struct {
	production          bool
	allowInsecureListen bool
	mode                string
	listenAddr          string
	connectAddr         string
	proxyAddr           string
	socksAddr           string
	clientAuthFile      string
	proxyAuthFile       string
	originAllowlistFile string
	upstreamCAFile      string
	verifyUpstream      bool
	debug               bool
}

// listenerExposure 描述一个监听地址的角色和暴露范围。
type listenerExposure struct {
	role     string
	address  string
	loopback bool
}

// isLoopbackListenAddress 判断监听地址是否只绑定 loopback。
// 空 host（如 ":8123"）表示监听全部网卡；无法解析或无法确认的主机名按非 loopback 处理，
// 避免把实际暴露的监听误判成安全。
func isLoopbackListenAddress(address string) bool {
	host, _, err := net.SplitHostPort(address)
	if err != nil || host == "" {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func (c startupConfig) listeners() []listenerExposure {
	var listeners []listenerExposure
	if c.mode == "single" {
		listeners = append(listeners, listenerExposure{
			role:     "single (/connect, /client, /metrics)",
			address:  c.listenAddr,
			loopback: isLoopbackListenAddress(c.listenAddr),
		})
	} else {
		listeners = append(listeners,
			listenerExposure{role: "connect (/connect)", address: c.connectAddr, loopback: isLoopbackListenAddress(c.connectAddr)},
			listenerExposure{role: "proxy (/client, /metrics)", address: c.proxyAddr, loopback: isLoopbackListenAddress(c.proxyAddr)},
		)
	}
	if c.socksAddr != "" {
		listeners = append(listeners, listenerExposure{
			role:     "socks5",
			address:  c.socksAddr,
			loopback: isLoopbackListenAddress(c.socksAddr),
		})
	}
	return listeners
}

// startupSummary 输出监听地址暴露范围与当前安全开关，便于启动日志审计配置。
func (c startupConfig) startupSummary() []string {
	lines := make([]string, 0, 4)
	for _, l := range c.listeners() {
		scope := "non-loopback (reachable from other hosts)"
		if l.loopback {
			scope = "loopback only"
		}
		lines = append(lines, fmt.Sprintf("security: listener %s on %s: %s", l.role, l.address, scope))
	}
	mode := "development"
	if c.production {
		mode = "production"
	}
	lines = append(lines, fmt.Sprintf("security: mode=%s client-auth=%s proxy-caller-auth=%s origin-allowlist=%s upstream-tls-verify=%t",
		mode, fileState(c.clientAuthFile), fileState(c.proxyAuthFile), fileState(c.originAllowlistFile), c.verifyUpstream))
	return lines
}

func fileState(path string) string {
	if path == "" {
		return "disabled"
	}
	return path
}

// securityPreflight 在启动前检查监听暴露面与安全配置。
// 返回需要打印的风险提示；存在无法接受的风险时返回 error 阻止启动。
//
// 规则：
//   - 任意非 loopback 监听且未配置 -client-auth-file：拒绝启动，显式 -allow-insecure-listen 可放行
//   - single 模式监听非 loopback：/connect、/client、/metrics 共用端口，需显式 -allow-insecure-listen
//   - 非 loopback 的 proxy/SOCKS5 入口未配置 -proxy-auth-file：开发模式告警，-production 下拒绝
//   - 关闭上游 TLS 校验：开发模式告警，-production 下拒绝
//   - -production 还要求两个鉴权文件齐全、使用 split 模式且禁止 -debug、-allow-insecure-listen
func securityPreflight(cfg startupConfig) ([]string, error) {
	var warnings []string
	exposed := false
	exposedAddr := ""
	for _, l := range cfg.listeners() {
		if !l.loopback {
			exposed = true
			exposedAddr = l.address
			break
		}
	}

	if cfg.production {
		switch {
		case cfg.allowInsecureListen:
			return nil, fmt.Errorf("-production cannot be combined with -allow-insecure-listen")
		case cfg.debug:
			return nil, fmt.Errorf("-production forbids -debug: tunnel payloads would be logged")
		case !cfg.verifyUpstream:
			return nil, fmt.Errorf("-production requires upstream TLS verification (-upstream-tls-verify=true)")
		case cfg.clientAuthFile == "":
			return nil, fmt.Errorf("-production requires -client-auth-file")
		case cfg.proxyAuthFile == "":
			return nil, fmt.Errorf("-production requires -proxy-auth-file")
		case cfg.mode == "single":
			return nil, fmt.Errorf("-production requires -listener-mode split")
		}
		return warnings, nil
	}

	if !cfg.verifyUpstream {
		warnings = append(warnings, "upstream TLS verification disabled (-upstream-tls-verify=false): self-signed upstream certificates are accepted")
		if cfg.upstreamCAFile != "" {
			warnings = append(warnings, "-upstream-ca-file has no effect while -upstream-tls-verify=false")
		}
	}
	if cfg.clientAuthFile == "" && !exposed {
		warnings = append(warnings, "client auth disabled: no -client-auth-file configured")
	}
	if exposed && cfg.clientAuthFile == "" {
		if !cfg.allowInsecureListen {
			return nil, fmt.Errorf("refusing to listen on non-loopback address %q without -client-auth-file; configure client auth or pass -allow-insecure-listen to accept the risk", exposedAddr)
		}
		warnings = append(warnings, "client auth disabled on non-loopback listeners (-allow-insecure-listen): any non-empty X-Tunnel-ID is accepted")
	}
	if cfg.mode == "single" && !isLoopbackListenAddress(cfg.listenAddr) {
		if !cfg.allowInsecureListen {
			return nil, fmt.Errorf("single listener mode on non-loopback address %q exposes /client and /metrics on the /connect port; use -listener-mode split or pass -allow-insecure-listen to accept the risk", cfg.listenAddr)
		}
		warnings = append(warnings, "single listener mode on non-loopback address (-allow-insecure-listen): /connect, /client and /metrics share one port")
	}
	if exposed && cfg.proxyAuthFile == "" {
		warnings = append(warnings, "proxy endpoints (/client, /metrics) and SOCKS5 on non-loopback listeners have no caller authentication; configure -proxy-auth-file or restrict these listeners to trusted networks")
	}
	return warnings, nil
}
