//go:build linux

package main

import (
	"encoding/binary"
	"syscall"
	"testing"
	"unsafe"
)

func TestOriginalDstPortEndianness(t *testing.T) {
	// 内核将网络字节序（大端）端口写入 sockaddr 的 Port 字段，
	// Go 按宿主字节序读出该 uint16；先还原宿主侧看到的原始字段值再校验转换。
	var portBytes [2]byte
	binary.BigEndian.PutUint16(portBytes[:], 443)
	rawPort := binary.NativeEndian.Uint16(portBytes[:])
	if got := ntohs(rawPort); got != 443 {
		t.Fatalf("ntohs(%#x) = %d, want 443", rawPort, got)
	}
	if got := ntohs(ntohs(rawPort)); got != rawPort {
		t.Fatalf("ntohs is not involutive: got %#x, want %#x", got, rawPort)
	}
	if unsafe.Sizeof(rawSockaddrInet6{}) != 28 {
		t.Fatalf("rawSockaddrInet6 size = %d, want 28", unsafe.Sizeof(rawSockaddrInet6{}))
	}
	if unsafe.Sizeof(syscall.RawSockaddrInet4{}) != 16 {
		t.Fatalf("RawSockaddrInet4 size = %d, want 16", unsafe.Sizeof(syscall.RawSockaddrInet4{}))
	}
}
