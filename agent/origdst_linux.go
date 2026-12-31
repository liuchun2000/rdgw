//go:build linux

package main

import (
	"encoding/binary"
	"net"
	"syscall"
	"unsafe"
)

const (
	solIP           = 0
	solIPv6         = 41
	soOriginalDst   = 80 // SO_ORIG_DST，用于 IPv4 iptables REDIRECT
	ip6tOriginalDst = 80 // IP6T_SO_ORIGINAL_DST，用于 IPv6 ip6tables REDIRECT
)

type rawSockaddrInet6 struct {
	Family   uint16
	Port     uint16
	Flowinfo uint32
	Addr     [16]byte
	Scopeid  uint32
}

// ntohs 将网络字节序端口转换为当前主机字节序。
func ntohs(v uint16) uint16 {
	var b [2]byte
	binary.NativeEndian.PutUint16(b[:], v)
	return binary.BigEndian.Uint16(b[:])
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
		_, _, errno = syscall.Syscall6(syscall.SYS_GETSOCKOPT, fd, solIPv6, ip6tOriginalDst,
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
