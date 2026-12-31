package main

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"
)

// dialSOCKS5 通过 rdgw server 的 SOCKS5 入口建立到 target 的裸 TCP 通道。
// rdgw 约定：SOCKS5 用户名承载 client ID，密码承载调用方 token，
// 因此与 HTTP 三头路由使用同一套区域映射和鉴权凭据。
func dialSOCKS5(ctx context.Context, socksAddr, clientID, token, target string) (net.Conn, error) {
	if len(clientID) > maxSOCKS5CredentialLen || len(token) > maxSOCKS5CredentialLen {
		return nil, errors.New("SOCKS5 username or password too long")
	}
	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		return nil, fmt.Errorf("invalid SOCKS5 target %q: %w", target, err)
	}
	port, err := parsePort(portStr)
	if err != nil {
		return nil, err
	}
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", socksAddr)
	if err != nil {
		return nil, fmt.Errorf("dial rdgw SOCKS5: %w", err)
	}
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	if err := socks5Handshake(conn, clientID, token, host, port); err != nil {
		_ = conn.Close()
		return nil, err
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

func socks5Handshake(conn net.Conn, user, pass, host string, port uint16) error {
	if _, err := conn.Write([]byte{0x05, 0x01, 0x02}); err != nil {
		return fmt.Errorf("SOCKS5 greeting: %w", err)
	}
	method := make([]byte, 2)
	if _, err := io.ReadFull(conn, method); err != nil {
		return fmt.Errorf("SOCKS5 method reply: %w", err)
	}
	if method[0] != 0x05 || method[1] != 0x02 {
		return fmt.Errorf("SOCKS5 unsupported auth method: %x", method)
	}
	auth := []byte{0x01, byte(len(user))}
	auth = append(auth, user...)
	auth = append(auth, byte(len(pass)))
	auth = append(auth, pass...)
	if _, err := conn.Write(auth); err != nil {
		return fmt.Errorf("SOCKS5 auth: %w", err)
	}
	status := make([]byte, 2)
	if _, err := io.ReadFull(conn, status); err != nil {
		return fmt.Errorf("SOCKS5 auth reply: %w", err)
	}
	if status[0] != 0x01 || status[1] != 0x00 {
		return fmt.Errorf("SOCKS5 auth failed: %x", status)
	}
	req := []byte{0x05, 0x01, 0x00}
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			req = append(req, 0x01)
			req = append(req, ip4...)
		} else {
			req = append(req, 0x04)
			req = append(req, ip.To16()...)
		}
	} else {
		if len(host) == 0 || len(host) > 255 {
			return fmt.Errorf("invalid SOCKS5 domain length: %q", host)
		}
		req = append(req, 0x03, byte(len(host)))
		req = append(req, host...)
	}
	req = binary.BigEndian.AppendUint16(req, port)
	if _, err := conn.Write(req); err != nil {
		return fmt.Errorf("SOCKS5 connect: %w", err)
	}
	reply := make([]byte, 4)
	if _, err := io.ReadFull(conn, reply); err != nil {
		return fmt.Errorf("SOCKS5 connect reply: %w", err)
	}
	if reply[0] != 0x05 || reply[1] != 0x00 {
		return fmt.Errorf("SOCKS5 connect rejected: %x", reply[:2])
	}
	var boundLen int
	switch reply[3] {
	case 0x01:
		boundLen = 4 + 2
	case 0x04:
		boundLen = 16 + 2
	case 0x03:
		lenBuf := make([]byte, 1)
		if _, err := io.ReadFull(conn, lenBuf); err != nil {
			return fmt.Errorf("SOCKS5 bound address length: %w", err)
		}
		boundLen = int(lenBuf[0]) + 2
	default:
		return fmt.Errorf("SOCKS5 invalid bound address type: %x", reply[3])
	}
	bound := make([]byte, boundLen)
	if _, err := io.ReadFull(conn, bound); err != nil {
		return fmt.Errorf("SOCKS5 bound address: %w", err)
	}
	return nil
}

func parsePort(s string) (uint16, error) {
	var v uint64
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, fmt.Errorf("invalid port %q", s)
		}
		v = v*10 + uint64(s[i]-'0')
		if v > 65535 {
			return 0, fmt.Errorf("invalid port %q", s)
		}
	}
	if v == 0 {
		return 0, fmt.Errorf("invalid port %q", s)
	}
	return uint16(v), nil
}

// relayConnections 双向转发字节流，并尽量保留 TCP 半关闭语义以支持 SSH 等协议。
func relayConnections(a, b io.ReadWriter) {
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		copyHalf(b, a)
	}()
	go func() {
		defer wg.Done()
		copyHalf(a, b)
	}()
	wg.Wait()
}

func copyHalf(dst io.Writer, src io.Reader) {
	_, _ = io.Copy(dst, src)
	// 包装连接可能只暴露 net.Conn，没有 CloseWrite；此时关闭整条连接，
	// 否则对端先关闭时本端会一直等待读取而挂起。
	if cw, ok := dst.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
		return
	}
	if c, ok := dst.(io.Closer); ok {
		_ = c.Close()
	}
}
