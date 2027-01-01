package rdgw

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/sirupsen/logrus"
)

// TargetACL 定义 client 侧允许拨号的目标集合。
// 未配置策略（nil 或 Targets 为 nil）时全放行；显式空数组表示全拒绝。
type TargetACL struct {
	policy  *targetPolicy
	LogDeny bool
}

type targetPolicy struct {
	Targets *[]targetRule `json:"targets"`
}

type targetRule struct {
	Hosts []string    `json:"hosts"`
	Ports []portRange `json:"ports"`
}

// portRange 接受单个端口数字或 "start-end" 区间字符串。
type portRange struct {
	lo, hi int
}

func (p *portRange) UnmarshalJSON(data []byte) error {
	var n int
	if err := json.Unmarshal(data, &n); err == nil {
		if n < 1 || n > 65535 {
			return fmt.Errorf("port %d out of range", n)
		}
		p.lo, p.hi = n, n
		return nil
	}
	var s string
	if err := json.Unmarshal(data, &s); err != nil {
		return fmt.Errorf("invalid port %s", string(data))
	}
	parts := strings.Split(s, "-")
	if len(parts) > 2 {
		return fmt.Errorf("invalid port range %q", s)
	}
	lo, err := parsePortNumber(strings.TrimSpace(parts[0]))
	if err != nil {
		return err
	}
	hi := lo
	if len(parts) == 2 {
		hi, err = parsePortNumber(strings.TrimSpace(parts[1]))
		if err != nil {
			return err
		}
	}
	if lo > hi {
		return fmt.Errorf("invalid port range %q: start > end", s)
	}
	p.lo, p.hi = lo, hi
	return nil
}

func parsePortNumber(s string) (int, error) {
	n, err := strconv.Atoi(s)
	if err != nil || n < 1 || n > 65535 {
		return 0, fmt.Errorf("invalid port %q", s)
	}
	return n, nil
}

// LoadTargetACL 从文件读取并校验白名单配置，供启动与 SIGHUP 原子重载使用。
func LoadTargetACL(path string) (*TargetACL, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read target allowlist: %w", err)
	}
	return ParseTargetACL(data)
}

// ParseTargetACL 解析并校验白名单配置，非法规则直接返回错误以便启动或重载时拒绝。
func ParseTargetACL(data []byte) (*TargetACL, error) {
	var policy targetPolicy
	if err := json.Unmarshal(data, &policy); err != nil {
		return nil, fmt.Errorf("parse target allowlist: %w", err)
	}
	if policy.Targets != nil {
		for i, rule := range *policy.Targets {
			if len(rule.Hosts) == 0 {
				return nil, fmt.Errorf("targets[%d]: hosts is required", i)
			}
			for _, h := range rule.Hosts {
				if _, _, ok := parseHostPattern(h); !ok {
					return nil, fmt.Errorf("targets[%d]: invalid host pattern %q", i, h)
				}
			}
		}
	}
	return &TargetACL{policy: &policy}, nil
}

// Allow 是 ConnectAuthorizer 实现，决定 Connect 帧是否允许进入拨号阶段。
// 域名未命中精确/后缀规则但存在 CIDR 规则时，放行到 Dial 中按解析后的 IP 做最终裁决。
func (a *TargetACL) Allow(proto, address string) bool {
	if a == nil || a.policy == nil || a.policy.Targets == nil {
		return true
	}
	if proto != "tcp" {
		a.logDeny(proto, address)
		return false
	}
	host, portStr, err := net.SplitHostPort(address)
	if err != nil {
		a.logDeny(proto, address)
		return false
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		a.logDeny(proto, address)
		return false
	}
	if a.policy.allowsByName(host, port) || (net.ParseIP(host) == nil && a.policy.hasCIDR(port)) {
		return true
	}
	a.logDeny(proto, address)
	return false
}

// AllowResolved 在域名解析后按 host 规则与解析 IP 的 CIDR 规则做最终裁决，两者取并集。
func (a *TargetACL) AllowResolved(proto, host, ip string, port int) bool {
	if a == nil || a.policy == nil || a.policy.Targets == nil {
		return true
	}
	if proto != "tcp" || port < 1 || port > 65535 {
		return false
	}
	for _, rule := range *a.policy.Targets {
		if !rule.matchesPort(port) {
			continue
		}
		for _, pattern := range rule.Hosts {
			kind, value, ok := parseHostPattern(pattern)
			if !ok {
				continue
			}
			if matchHostPattern(kind, value, host) || matchHostPattern(kind, value, ip) {
				return true
			}
		}
	}
	return false
}

// Dial 在 client 所在网络解析一次目标并依次尝试各解析 IP，避免策略校验与拨号之间发生 DNS 漂移。
func (a *TargetACL) Dial(ctx context.Context, proto, address string) (net.Conn, error) {
	if a == nil || a.policy == nil || a.policy.Targets == nil {
		var d net.Dialer
		return d.DialContext(ctx, proto, address)
	}
	host, portStr, err := net.SplitHostPort(address)
	if err != nil {
		return nil, fmt.Errorf("invalid target address %q: %w", address, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return nil, fmt.Errorf("invalid target port %q", portStr)
	}
	ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, fmt.Errorf("resolve target host %q: %w", host, err)
	}
	return a.dialResolved(ctx, proto, address, host, portStr, port, ips)
}

// dialResolved 逐 IP 执行策略校验与拨号；策略拒绝与拨号失败分别记录，不共用错误槽位。
// ErrTargetNotAllowed 仅表示所有候选 IP 均被策略拒绝、未发起任何本地拨号。
func (a *TargetACL) dialResolved(ctx context.Context, proto, address, host, portStr string, port int, ips []net.IPAddr) (net.Conn, error) {
	if len(ips) == 0 {
		err := fmt.Errorf("no addresses resolved for target %q", address)
		a.logDialError(proto, address, err)
		return nil, err
	}
	var d net.Dialer
	var deniedIPs []string
	var dialErrs []error
	for _, ipAddr := range ips {
		ip := ipAddr.IP.String()
		if !a.AllowResolved(proto, host, ip, port) {
			deniedIPs = append(deniedIPs, ip)
			continue
		}
		conn, err := d.DialContext(ctx, proto, net.JoinHostPort(ip, portStr))
		if err == nil {
			return conn, nil
		}
		dialErrs = append(dialErrs, err)
	}
	if len(deniedIPs) > 0 {
		a.logDeny(proto, address, deniedIPs...)
	}
	if len(dialErrs) > 0 {
		a.logDialError(proto, address, dialErrs...)
	}
	switch {
	case len(dialErrs) == 0:
		return nil, fmt.Errorf("%w: %s (%s)", ErrTargetNotAllowed, address, strings.Join(deniedIPs, ","))
	case len(deniedIPs) == 0:
		return nil, fmt.Errorf("dial target %s failed: %w", address, dialErrs[0])
	default:
		return nil, fmt.Errorf("dial target %s failed: denied IPs %s; %w", address, strings.Join(deniedIPs, ","), errors.Join(dialErrs...))
	}
}

func (a *TargetACL) logDeny(proto, address string, ips ...string) {
	if a == nil || !a.LogDeny {
		return
	}
	fields := logrus.Fields{
		"proto":   proto,
		"address": address,
		"result":  "deny",
	}
	if len(ips) > 0 {
		fields["denied_ips"] = strings.Join(ips, ",")
	}
	logrus.WithFields(fields).Warn("target access denied")
}

func (a *TargetACL) logDialError(proto, address string, errs ...error) {
	if a == nil || !a.LogDeny {
		return
	}
	fields := logrus.Fields{
		"proto":   proto,
		"address": address,
		"result":  "dial_error",
	}
	if len(errs) > 0 {
		fields["error"] = errors.Join(errs...).Error()
	}
	logrus.WithFields(fields).Warn("target dial failed")
}

func (p *targetPolicy) allowsByName(host string, port int) bool {
	for _, rule := range *p.Targets {
		if !rule.matchesPort(port) {
			continue
		}
		for _, pattern := range rule.Hosts {
			kind, value, ok := parseHostPattern(pattern)
			if !ok {
				continue
			}
			if matchHostPattern(kind, value, host) {
				return true
			}
		}
	}
	return false
}

func (p *targetPolicy) hasCIDR(port int) bool {
	for _, rule := range *p.Targets {
		if !rule.matchesPort(port) {
			continue
		}
		for _, pattern := range rule.Hosts {
			if kind, _, ok := parseHostPattern(pattern); ok && kind == "cidr" {
				return true
			}
		}
	}
	return false
}

func (r targetRule) matchesPort(port int) bool {
	if len(r.Ports) == 0 {
		return true
	}
	for _, p := range r.Ports {
		if port >= p.lo && port <= p.hi {
			return true
		}
	}
	return false
}

// parseHostPattern 与 agent/config.go 的 parseHostPattern 语义一致：
// 支持精确主机、*.suffix 与 CIDR，并忽略主机上可选附带的端口。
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

func matchHostPattern(kind, value, host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if strings.HasPrefix(h, "[") {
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

// ErrTargetNotAllowed 表示目标被 client 侧白名单拒绝。
var ErrTargetNotAllowed = errors.New("connect not allowed")

// controlErrorDeadline 为发送单条连接错误帧的超时上限。
func controlErrorDeadline() time.Time {
	return time.Now().Add(SendErrorTimeout)
}
