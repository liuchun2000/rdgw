package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"time"
)

type prefixConn struct {
	net.Conn
	r io.Reader
}

func (p *prefixConn) Read(b []byte) (int, error) {
	return p.r.Read(b)
}

// runTransparent 监听 iptables REDIRECT 过来的连接，自动区分明文 HTTP 与 TLS。
// TLS 连接按 SNI 与 bypass 规则选择本地 MITM 终止 TLS 或裸字节 SOCKS5 透传。
func (a *agent) runTransparent(ctx context.Context) error {
	ln, err := net.Listen("tcp", a.cfg.Listen)
	if err != nil {
		return fmt.Errorf("listen transparent: %w", err)
	}
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	for {
		conn, err := ln.Accept()
		if err != nil {
			select {
			case <-ctx.Done():
				return nil
			default:
				return err
			}
		}
		go a.handleTransparentConn(ctx, conn)
	}
}

func (a *agent) handleTransparentConn(ctx context.Context, conn net.Conn) {
	release := a.acquire()
	defer release()
	defer conn.Close()

	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	br := bufio.NewReader(conn)
	head, err := br.Peek(5)
	if err != nil {
		return
	}
	isTLS := head[0] == 0x16 && head[1] == 0x03
	_ = conn.SetReadDeadline(time.Time{})

	if !isTLS {
		consumed := make([]byte, 5)
		if _, err := io.ReadFull(br, consumed); err != nil {
			return
		}
		pc := &prefixConn{Conn: conn, r: io.MultiReader(bytes.NewReader(consumed), br)}
		a.serveConnHTTP(pc, bufio.NewReader(pc), "http", "")
		return
	}

	sni, consumed, err := readClientHello(br)
	if err != nil {
		return
	}
	origDst, _ := originalDst(conn)
	fallback := origDst
	if fallback == "" && sni != "" {
		fallback = net.JoinHostPort(sni, "443")
	}
	hostOnly := sni
	if hostOnly == "" {
		hostOnly = hostWithoutPort(fallback)
	}
	if hostOnly == "" {
		return
	}
	clientID, ok := a.cfg.resolveClientID(hostOnly, "/")
	if !ok {
		return
	}

	if a.cfg.shouldBypassMITM(hostOnly) {
		if fallback == "" {
			return
		}
		upstream, err := dialSOCKS5(ctx, a.cfg.SOCKS5Addr, clientID, a.cfg.ProxyToken, fallback)
		if err != nil {
			return
		}
		defer upstream.Close()
		if _, err := upstream.Write(consumed); err != nil {
			return
		}
		pc := &prefixConn{Conn: conn, r: io.MultiReader(bytes.NewReader(consumed), br)}
		relayConnections(pc, upstream)
		return
	}

	pc := &prefixConn{Conn: conn, r: io.MultiReader(bytes.NewReader(consumed), br)}
	tlsConn := tls.Server(pc, a.ca.tlsConfig(hostOnly))
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		return
	}
	defer tlsConn.Close()
	a.serveConnHTTP(tlsConn, bufio.NewReader(tlsConn), "https", fallback)
}
