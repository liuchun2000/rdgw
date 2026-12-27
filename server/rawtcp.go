package main

import (
	"context"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/liuchun2000/rdgw"
	"github.com/liuchun2000/rdgw/metrics"
	"github.com/sirupsen/logrus"
)

// handleSocks5 处理一条 SOCKS5 连接：
//   - clientKey 从 SOCKS5 用户名（UNAME）拿
//   - 配置 caller auth 时，密码（PASSWD）作为调用方 token 校验
//   - target   从 SOCKS5 CONNECT 请求的 ADDR:PORT 拿
//
// 握手成功后，通过 server.Dialer(clientKey) 拨号，然后裸字节双向透传。
// 透传阶段支持 TCP 半关闭：一侧 FIN 只关闭对端写方向，另一方向继续传输。
func handleSocks5(server *rdgw.Server, c net.Conn, limit chan struct{}, auth *authStore) {
	start := time.Now()
	result := "handshake_error"
	var handshakeDuration time.Duration
	defer func() {
		if handshakeDuration == 0 {
			handshakeDuration = time.Since(start)
		}
		metrics.IncProxySOCKS5Connections(result)
		metrics.ObserveProxySOCKS5Handshake(result, handshakeDuration)
		if result == "success" {
			metrics.ObserveProxySOCKS5Session(time.Since(start))
		}
	}()
	defer c.Close()
	if !tryAcquire(limit) {
		result = "limit_exceeded"
		_, _ = c.Write([]byte{0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	metrics.IncProxySOCKS5ActiveConnections()
	defer metrics.DecProxySOCKS5ActiveConnections()
	defer release(limit)

	id := atomic.AddInt64(&counter, 1)

	// 整个握手与 CONNECT 阶段加个超时，防止恶意连接占着不放。
	// 成功回 SOCKS5 响应后才清除，避免拨号/写响应阶段长期占用连接。
	_ = c.SetDeadline(time.Now().Add(30 * time.Second))

	// ---- 阶段 1：方法协商 ----
	// 客户端发: VER(1) NMETHODS(1) METHODS(N)
	header := make([]byte, 2)
	if _, err := io.ReadFull(c, header); err != nil {
		logrus.Errorf("[%03d] SOCKS5 READ HEADER ERR: %v", id, err)
		return
	}
	if header[0] != 0x05 {
		logrus.Errorf("[%03d] SOCKS5 BAD VER: %d", id, header[0])
		return
	}
	nMethods := int(header[1])
	methods := make([]byte, nMethods)
	if _, err := io.ReadFull(c, methods); err != nil {
		logrus.Errorf("[%03d] SOCKS5 READ METHODS ERR: %v", id, err)
		return
	}
	// 只支持用户名/密码认证（0x02），它承载 clientKey
	supportsUserPass := false
	for _, m := range methods {
		if m == 0x02 {
			supportsUserPass = true
			break
		}
	}
	if !supportsUserPass {
		_, _ = c.Write([]byte{0x05, 0xFF}) // 没有可接受的方法
		logrus.Errorf("[%03d] SOCKS5 NO ACCEPTABLE METHOD", id)
		return
	}
	if _, err := c.Write([]byte{0x05, 0x02}); err != nil {
		logrus.Errorf("[%03d] SOCKS5 WRITE METHOD ERR: %v", id, err)
		return
	}

	// ---- 阶段 2：用户名/密码认证（UNAME = clientKey）----
	authHeader := make([]byte, 2)
	if _, err := io.ReadFull(c, authHeader); err != nil {
		logrus.Errorf("[%03d] SOCKS5 READ AUTH HEADER ERR: %v", id, err)
		return
	}
	if authHeader[0] != 0x01 {
		logrus.Errorf("[%03d] SOCKS5 BAD AUTH VER: %d", id, authHeader[0])
		return
	}
	ulen := int(authHeader[1])
	if ulen == 0 || ulen > 128 {
		result = "auth_failed"
		_, _ = c.Write([]byte{0x01, 0x01})
		return
	}
	uname := make([]byte, ulen)
	if _, err := io.ReadFull(c, uname); err != nil {
		logrus.Errorf("[%03d] SOCKS5 READ UNAME ERR: %v", id, err)
		return
	}
	plenBuf := make([]byte, 1)
	if _, err := io.ReadFull(c, plenBuf); err != nil {
		logrus.Errorf("[%03d] SOCKS5 READ PLEN ERR: %v", id, err)
		return
	}
	plen := int(plenBuf[0])
	if plen > 128 {
		result = "auth_failed"
		_, _ = c.Write([]byte{0x01, 0x01})
		return
	}
	passwd := make([]byte, plen)
	if _, err := io.ReadFull(c, passwd); err != nil {
		logrus.Errorf("[%03d] SOCKS5 READ PASSWD ERR: %v", id, err)
		return
	}

	clientKey := string(uname)
	// 未配置 caller auth 时密码只要求非空；配置后密码必须是有效调用方 token
	if len(passwd) == 0 || !containsClient(server, clientKey) || (auth != nil && !auth.authorizeProxyToken(string(passwd))) {
		result = "auth_failed"
		_, _ = c.Write([]byte{0x01, 0x01})
		return
	}

	// 认证成功
	if _, err := c.Write([]byte{0x01, 0x00}); err != nil {
		logrus.Errorf("[%03d] SOCKS5 WRITE AUTH OK ERR: %v", id, err)
		return
	}

	// ---- 阶段 3：CONNECT 请求（ADDR:PORT = target）----
	reqHeader := make([]byte, 4)
	if _, err := io.ReadFull(c, reqHeader); err != nil {
		logrus.Errorf("[%03d] SOCKS5 READ REQ HEADER ERR: %v", id, err)
		return
	}
	if reqHeader[0] != 0x05 || reqHeader[1] != 0x01 {
		result = "protocol_error"
		logrus.Errorf("[%03d] SOCKS5 BAD REQ: ver=%d cmd=%d", id, reqHeader[0], reqHeader[1])
		// REP=0x07 (Command not supported)
		_, _ = c.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	var host string
	switch reqHeader[3] { // ATYP
	case 0x01: // IPv4
		addr := make([]byte, 4)
		if _, err := io.ReadFull(c, addr); err != nil {
			logrus.Errorf("[%03d] SOCKS5 READ IPV4 ERR: %v", id, err)
			return
		}
		host = net.IP(addr).String()
	case 0x03: // 域名
		l := make([]byte, 1)
		if _, err := io.ReadFull(c, l); err != nil {
			logrus.Errorf("[%03d] SOCKS5 READ DOMAIN LEN ERR: %v", id, err)
			return
		}
		domain := make([]byte, int(l[0]))
		if _, err := io.ReadFull(c, domain); err != nil {
			logrus.Errorf("[%03d] SOCKS5 READ DOMAIN ERR: %v", id, err)
			return
		}
		if !validDomain(string(domain)) {
			result = "protocol_error"
			_, _ = c.Write([]byte{0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
			return
		}
		host = string(domain)
	case 0x04: // IPv6
		addr := make([]byte, 16)
		if _, err := io.ReadFull(c, addr); err != nil {
			logrus.Errorf("[%03d] SOCKS5 READ IPV6 ERR: %v", id, err)
			return
		}
		host = net.IP(addr).String()
	default:
		result = "protocol_error"
		logrus.Errorf("[%03d] SOCKS5 BAD ATYP: %d", id, reqHeader[3])
		_, _ = c.Write([]byte{0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0}) // Address type not supported
		return
	}
	portBuf := make([]byte, 2)
	if _, err := io.ReadFull(c, portBuf); err != nil {
		logrus.Errorf("[%03d] SOCKS5 READ PORT ERR: %v", id, err)
		return
	}
	port := int(portBuf[0])<<8 | int(portBuf[1])
	targetAddr := net.JoinHostPort(host, strconv.Itoa(port))

	logrus.Infof("[%03d] SOCKS5 client=%s target=%s", id, clientKey, targetAddr)

	// ---- 阶段 4：通过隧道拨号 ----
	// 握手 deadline 保留到拨号与 CONNECT 响应写完；只在连接建立后清除。
	dialer := server.Dialer(clientKey)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	remoteConn, err := dialer(ctx, "tcp", targetAddr)
	if err != nil {
		result = "dial_failed"
		logrus.Errorf("[%03d] SOCKS5 DIAL ERR %s: %v", id, targetAddr, err)
		_, _ = c.Write([]byte{0x05, socks5DialReply(err), 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer remoteConn.Close()

	// 回 SOCKS5 成功响应：REP=0x00，BND.ADDR/PORT 填 0
	if _, err := c.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		logrus.Errorf("[%03d] SOCKS5 WRITE OK ERR: %v", id, err)
		return
	}
	// 握手完成，取消 deadline；后续透传不设总超时（由双方自行控制）
	_ = c.SetDeadline(time.Time{})
	handshakeDuration = time.Since(start)
	result = "success"

	// ---- 阶段 5：裸字节双向透传（支持半关闭）----
	relayConnections(c, remoteConn)
	logrus.Infof("[%03d] SOCKS5 CLOSED client=%s target=%s", id, clientKey, targetAddr)
}

// relayConnections 在 SOCKS5 客户端和隧道连接之间双向转发。
// 任一方向 EOF 时只关闭对端写方向，等待另一方向完成；出错时关闭双向。
func relayConnections(clientConn, remoteConn net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)
	copyDir := func(dst, src net.Conn) {
		defer wg.Done()
		if _, err := io.Copy(dst, src); err != nil {
			_ = dst.Close()
			_ = src.Close()
			return
		}
		if err := closeWriteConn(dst); err != nil {
			_ = dst.Close()
			_ = src.Close()
		}
	}
	go copyDir(remoteConn, clientConn)
	go copyDir(clientConn, remoteConn)
	wg.Wait()
}

func closeWriteConn(conn net.Conn) error {
	if cw, ok := conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return conn.Close()
}

// socks5DialReply 将同步拨号错误映射为 SOCKS5 REP。
// 目标侧异步失败仍会先回 0x00，只能在后续读写中感知。
func socks5DialReply(err error) byte {
	if err == nil {
		return 0x00
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return 0x06 // TTL expired / timeout
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return 0x06
	}
	if errors.Is(err, rdgw.ErrNoSession) {
		return 0x04 // Host unreachable: client is offline
	}
	return 0x05 // Connection refused / generic dial failure
}

func tryAcquire(limit chan struct{}) bool {
	if limit == nil {
		return true
	}
	select {
	case limit <- struct{}{}:
		return true
	default:
		return false
	}
}

func release(limit chan struct{}) {
	if limit != nil {
		<-limit
	}
}

// validDomain 校验 SOCKS5 CONNECT 请求里的域名：非空、长度合规、无控制字符
func validDomain(domain string) bool {
	return len(domain) > 0 && len(domain) <= 253 && !strings.ContainsAny(domain, "\x00\r\n")
}

// startSocks5Listener 起一个 SOCKS5 监听，每条连接交给 handleSocks5。
type socks5Listener struct {
	ln    net.Listener
	errCh chan error
	once  sync.Once
}

func (s *socks5Listener) Close() error {
	var err error
	s.once.Do(func() { err = s.ln.Close() })
	return err
}
func (s *socks5Listener) Errors() <-chan error { return s.errCh }

func containsClient(server *rdgw.Server, clientID string) bool {
	for _, id := range server.ListClients() {
		if id == clientID {
			return true
		}
	}
	return false
}

func startSocks5Listener(server *rdgw.Server, listenAddr string, limit chan struct{}, auth *authStore) (*socks5Listener, error) {
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return nil, err
	}
	result := &socks5Listener{ln: ln, errCh: make(chan error, 1)}
	logrus.Infof("SOCKS5 listening on %s", listenAddr)
	go func() {
		defer close(result.errCh)
		for {
			conn, err := ln.Accept()
			if err != nil {
				if !errors.Is(err, net.ErrClosed) {
					result.errCh <- err
				}
				return
			}
			go handleSocks5(server, conn, limit, auth)
		}
	}()
	return result, nil
}
