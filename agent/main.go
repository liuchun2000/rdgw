package main

import (
	"context"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
)

func main() {
	slog.SetDefault(newAgentLogger())
	cfg, err := loadConfig(os.Args[1:])
	if err != nil {
		slog.Error("invalid config", "error", err)
		os.Exit(1)
	}
	a, err := newAgent(cfg)
	if err != nil {
		slog.Error("init agent", "error", err)
		os.Exit(1)
	}
	defer a.close()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	slog.Info("rdgw agent starting", "mode", cfg.Mode, "listen", cfg.Listen,
		"server", cfg.ServerAddr, "socks5", cfg.SOCKS5Addr, "mitm", cfg.MITM, "max_concurrent", cfg.MaxConcurrent)

	if cfg.Mode == "transparent" {
		err = a.runTransparent(ctx)
	} else {
		err = a.runProxy(ctx)
	}
	if err != nil {
		a.close()
		slog.Error("agent stopped", "error", err)
		os.Exit(1)
	}
	slog.Info("rdgw agent stopped")
}
