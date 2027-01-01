package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/liuchun2000/rdgw"
	"github.com/sirupsen/logrus"
)

var (
	addr          string
	id            string
	tokenFile     string
	allowlist     string
	targetDialLog bool
	debug         bool
)

func main() {
	flag.StringVar(&addr, "connect", "ws://localhost:8123/connect", "Address to connect to")
	flag.StringVar(&id, "id", "foo", "Client ID")
	flag.StringVar(&tokenFile, "token-file", "", "Client token file")
	flag.StringVar(&allowlist, "target-allowlist-file", "", "JSON file of allowed target hosts and ports")
	flag.BoolVar(&targetDialLog, "target-dial-log", false, "Log denied targets and dial errors without request paths or credentials")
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

	var aclPtr atomic.Pointer[rdgw.TargetACL]
	if allowlist != "" {
		acl, err := loadACL(allowlist)
		if err != nil {
			logrus.Fatal(err)
		}
		aclPtr.Store(acl)
	}

	if allowlist != "" {
		hup := make(chan os.Signal, 1)
		signal.Notify(hup, syscall.SIGHUP)
		defer signal.Stop(hup)
		go func() {
			for range hup {
				next, err := loadACL(allowlist)
				if err != nil {
					logrus.WithError(err).Error("reload target allowlist failed; keeping previous snapshot")
					continue
				}
				aclPtr.Store(next)
				logrus.WithField("file", allowlist).Info("target allowlist reloaded")
			}
		}()
	}

	headers := tunnelHeaders(id, token)
	authorizer := func(string, string) bool {
		return true
	}
	opts := &rdgw.ConnectOpts{
		Backoff: rdgw.Backoff{Min: time.Second, Max: time.Minute},
	}
	// 仅在配置白名单时注入 LocalDialer；未配置时保持默认的 net.Dialer 拨号路径。
	if allowlist != "" {
		authorizer = func(proto, address string) bool {
			return aclPtr.Load().Allow(proto, address)
		}
		opts.LocalDialer = func(ctx context.Context, proto, address string) (net.Conn, error) {
			return aclPtr.Load().Dial(ctx, proto, address)
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := rdgw.ClientConnectWithOpts(ctx, addr, headers, nil, authorizer, nil, opts); err != nil && !errors.Is(err, context.Canceled) {
		logrus.WithError(err).Error("client stopped")
	}
}

// loadACL 读取并校验白名单快照；返回 nil 表示未配置白名单。
func loadACL(path string) (*rdgw.TargetACL, error) {
	acl, err := rdgw.LoadTargetACL(path)
	if err != nil {
		return nil, err
	}
	acl.LogDeny = targetDialLog
	return acl, nil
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
