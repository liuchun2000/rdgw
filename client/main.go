package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/liuchun2000/rdgw"
	"github.com/sirupsen/logrus"
)

var (
	addr      string
	id        string
	tokenFile string
	debug     bool
)

func main() {
	flag.StringVar(&addr, "connect", "ws://localhost:8123/connect", "Address to connect to")
	flag.StringVar(&id, "id", "foo", "Client ID")
	flag.StringVar(&tokenFile, "token-file", "", "Client token file")
	flag.BoolVar(&debug, "debug", false, "Debug logging")
	flag.Parse()
	if tokenFile == "" {
		logrus.Fatal("-token-file is required")
	}
	token, err := loadToken(tokenFile)
	if err != nil {
		logrus.Fatal(err)
	}

	if debug {
		logrus.SetLevel(logrus.DebugLevel)
	}

	headers := tunnelHeaders(id, token)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := rdgw.ClientConnectWithOpts(ctx, addr, headers, nil, func(string, string) bool { return true }, nil, &rdgw.ConnectOpts{
		Backoff: rdgw.Backoff{Min: time.Second, Max: time.Minute},
	}); err != nil && !errors.Is(err, context.Canceled) {
		logrus.WithError(err).Error("client stopped")
	}
}

// loadToken 读取 token 文件并去掉行尾换行符。
func loadToken(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("read token file: %w", err)
	}
	token := strings.TrimRight(string(data), "\r\n")
	if token == "" {
		return "", errors.New("client token file is empty")
	}
	return token, nil
}

// tunnelHeaders 构造隧道连接使用的客户端标识与鉴权头。
func tunnelHeaders(id, token string) http.Header {
	headers := http.Header{
		"X-Tunnel-ID": []string{id},
	}
	if token != "" {
		headers.Set("X-Tunnel-Token", token)
	}
	return headers
}
