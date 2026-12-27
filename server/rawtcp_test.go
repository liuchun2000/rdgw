package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"testing"

	"github.com/liuchun2000/rdgw"
)

func TestSocks5DialReply(t *testing.T) {
	timeoutErr := &net.DNSError{IsTimeout: true}
	cases := []struct {
		name string
		err  error
		want byte
	}{
		{name: "nil", err: nil, want: 0x00},
		{name: "deadline", err: context.DeadlineExceeded, want: 0x06},
		{name: "context canceled", err: context.Canceled, want: 0x05},
		{name: "net timeout", err: timeoutErr, want: 0x06},
		{name: "no session", err: fmt.Errorf("%w for client foo", rdgw.ErrNoSession), want: 0x04},
		{name: "other", err: errors.New("dial failed"), want: 0x05},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := socks5DialReply(tc.err); got != tc.want {
				t.Fatalf("socks5DialReply(%v) = 0x%02x, want 0x%02x", tc.err, got, tc.want)
			}
		})
	}
}

func TestHTTPOutcome(t *testing.T) {
	cases := map[int]string{
		0:   "unknown",
		101: "1xx",
		204: "2xx",
		302: "3xx",
		404: "4xx",
		503: "5xx",
	}
	for status, want := range cases {
		if got := httpOutcome(status); got != want {
			t.Errorf("httpOutcome(%d) = %q, want %q", status, got, want)
		}
	}
}
