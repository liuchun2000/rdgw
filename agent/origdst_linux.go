//go:build linux

package main

import (
	"net"
	"syscall"
	"unsafe"
)

const (
	solIP         = 0
	soOriginalDst = 80 // SO_ORIG_DST，仅用于 iptables REDIRECT 场景
)

type rawSockaddrInet6 struct {
	Family   uint16
	Port     uint16
	Flowinfo uint32
	Addr     [16]byte
	Scopeid  uint32
}

func ntohs(v uint16) uint16 {
	return (v >> 8) | (v << 8)
}

// originalDst 通过 SO_ORIG_DST 获取 iptables REDIRECT 前的目标 IP:Port。
// 透明模式下优先用它确定真实目标端口，避免非 443 端口的 HTTPS 被误判。
func originalDst(c net.Conn) (string, bool) {
	tc, ok := c.(*net.TCPConn)
	if !ok {
		return "", false
	}
	rc, err := tc.SyscallConn()
	if err != nil {
		return "", false
	}
	var result string
	_ = rc.Control(func(fd uintptr) {
		var sa4 syscall.RawSockaddrInet4
		l := uint32(unsafe.Sizeof(sa4))
		_, _, errno := syscall.Syscall6(syscall.SYS_GETSOCKOPT, fd, solIP, soOriginalDst,
			uintptr(unsafe.Pointer(&sa4)), uintptr(unsafe.Pointer(&l)), 0)
		if errno == 0 {
			result = net.JoinHostPort(net.IP(sa4.Addr[:]).String(), itoa(int(ntohs(sa4.Port))))
			return
		}
		var sa6 rawSockaddrInet6
		l6 := uint32(unsafe.Sizeof(sa6))
		_, _, errno = syscall.Syscall6(syscall.SYS_GETSOCKOPT, fd, solIP, soOriginalDst,
			uintptr(unsafe.Pointer(&sa6)), uintptr(unsafe.Pointer(&l6)), 0)
		if errno == 0 {
			result = net.JoinHostPort(net.IP(sa6.Addr[:]).String(), itoa(int(ntohs(sa6.Port))))
		}
	})
	return result, result != ""
}

func itoa(v int) string {
	if v == 0 {
		return "0"
	}
	var buf [8]byte
	i := len(buf)
	for v > 0 {
		i--
		buf[i] = byte('0' + v%10)
		v /= 10
	}
	return string(buf[i:])
}
