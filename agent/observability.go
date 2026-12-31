package main

import (
	"log/slog"
	"os"
	"sync/atomic"
	"time"
)

const agentStatsInterval = 60 * time.Second

// agentStats 记录 agent 侧的关键转发事件计数，供周期性汇总日志输出。
type agentStats struct {
	httpRequests   atomic.Int64
	httpFailures   atomic.Int64
	connectTunnels atomic.Int64
	socks5Dials    atomic.Int64
	mitmSessions   atomic.Int64
	directFallback atomic.Int64
}

func newAgentLogger() *slog.Logger {
	return slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
}

func (s *agentStats) logSnapshot(logger *slog.Logger) {
	logger.Info("agent stats",
		"http_requests", s.httpRequests.Load(),
		"http_failures", s.httpFailures.Load(),
		"connect_tunnels", s.connectTunnels.Load(),
		"socks5_dials", s.socks5Dials.Load(),
		"mitm_sessions", s.mitmSessions.Load(),
		"direct_fallback", s.directFallback.Load(),
	)
}

func (a *agent) logEvent(event string, args ...any) {
	if a.logger != nil {
		a.logger.Info(event, args...)
	}
}

func (a *agent) logError(event string, args ...any) {
	if a.logger != nil {
		a.logger.Error(event, args...)
	}
}
