//go:build !linux

package main

import "net"

// 非 Linux 平台没有 SO_ORIG_DST；透明模式回退到 TLS SNI + 默认端口 443。
func originalDst(_ net.Conn) (string, bool) {
	return "", false
}
