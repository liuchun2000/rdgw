//go:build linux

package main

import (
	"syscall"
	"testing"
	"unsafe"
)

func TestOriginalDstPortEndianness(t *testing.T) {
	if got := ntohs(0x01bb); got != 443 {
		t.Fatalf("ntohs(0x01bb) = %d, want 443", got)
	}
	if got := ntohs(0xbb01); got != 0x01bb {
		t.Fatalf("ntohs(0xbb01) = %x, want 0x01bb", got)
	}
	if unsafe.Sizeof(rawSockaddrInet6{}) != 28 {
		t.Fatalf("rawSockaddrInet6 size = %d, want 28", unsafe.Sizeof(rawSockaddrInet6{}))
	}
	if unsafe.Sizeof(syscall.RawSockaddrInet4{}) != 16 {
		t.Fatalf("RawSockaddrInet4 size = %d, want 16", unsafe.Sizeof(syscall.RawSockaddrInet4{}))
	}
}
