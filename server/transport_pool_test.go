package main

import (
	"testing"

	"github.com/liuchun2000/rdgw"
)

func TestTransportPoolBoundsCachedTransports(t *testing.T) {
	server := rdgw.New(nil, rdgw.DefaultErrorWriter)
	pool := &transportPool{max: 2}

	first := pool.get("client-a", server, proxyConfig{})
	second := pool.get("client-b", server, proxyConfig{})
	if len(pool.entries) != 2 {
		t.Fatalf("entries = %d, want 2", len(pool.entries))
	}
	// 命中已有条目应复用同一 transport 并刷新 LRU 顺序。
	if got := pool.get("client-a", server, proxyConfig{}); got != first {
		t.Fatal("pool did not reuse cached transport for client-a")
	}
	third := pool.get("client-c", server, proxyConfig{})
	if third == nil {
		t.Fatal("pool returned nil transport")
	}
	if len(pool.entries) != 2 {
		t.Fatalf("entries after eviction = %d, want 2", len(pool.entries))
	}
	if _, ok := pool.entries["client-b"]; ok {
		t.Fatal("least recently used transport for client-b was not evicted")
	}
	if got := pool.get("client-b", server, proxyConfig{}); got == second {
		t.Fatal("evicted transport for client-b was unexpectedly reused")
	}
	if len(pool.entries) != 2 {
		t.Fatalf("entries after re-adding client-b = %d, want 2", len(pool.entries))
	}

	pool.close()
	if len(pool.entries) != 0 || pool.lru != nil {
		t.Fatalf("close did not clear pool: entries=%d lru=%v", len(pool.entries), pool.lru)
	}
	// close 之后仍可继续使用（按需重新初始化）。
	if got := pool.get("client-d", server, proxyConfig{}); got == nil {
		t.Fatal("pool get after close returned nil")
	}
}
