package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"
)

func main() {
	cfg, err := loadConfig(os.Args[1:])
	if err != nil {
		log.Fatalf("invalid config: %v", err)
	}
	a, err := newAgent(cfg)
	if err != nil {
		log.Fatalf("init agent: %v", err)
	}
	defer a.close()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	log.Printf("rdgw agent starting: mode=%s listen=%s server=%s socks5=%s mitm=%v max_concurrent=%d",
		cfg.Mode, cfg.Listen, cfg.ServerAddr, cfg.SOCKS5Addr, cfg.MITM, cfg.MaxConcurrent)

	if cfg.Mode == "transparent" {
		err = a.runTransparent(ctx)
	} else {
		err = a.runProxy(ctx)
	}
	if err != nil {
		log.Fatalf("agent stopped: %v", err)
	}
	fmt.Println("rdgw agent stopped")
}
