package rdgw

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/gorilla/websocket"
	"github.com/liuchun2000/rdgw/metrics"
	"github.com/sirupsen/logrus"
)

var (
	Token = "X-API-Tunnel-Token"
	ID    = "X-API-Tunnel-ID"
)

func (s *Server) AddPeer(url, id, token string) {
	if s.PeerID == "" || s.PeerToken == "" {
		logrus.Warn("AddPeer ignored: server PeerID and PeerToken must be set")
		return
	}

	ctx, cancel := context.WithCancel(context.Background())
	peer := peer{
		url:    url,
		id:     id,
		token:  token,
		cancel: cancel,
	}

	logrus.Infof("Adding peer %s, %s", url, id)

	s.peerLock.Lock()
	defer s.peerLock.Unlock()

	if p, ok := s.peers[id]; ok {
		if p.equals(peer) {
			// 新 ctx 未交给 peer.start，直接返回前必须释放。
			cancel()
			return
		}
		p.cancel()
	}

	s.peerStarted = true
	s.peers[id] = peer
	go peer.start(ctx, s)
}

func (s *Server) RemovePeer(id string) {
	s.peerLock.Lock()
	defer s.peerLock.Unlock()

	if p, ok := s.peers[id]; ok {
		logrus.Infof("Removing peer %s", id)
		p.cancel()
	}
	delete(s.peers, id)
}

type peer struct {
	url, id, token string
	cancel         func()
}

func (p peer) equals(other peer) bool {
	return p.url == other.url &&
		p.id == other.id &&
		p.token == other.token
}

func (p *peer) start(ctx context.Context, s *Server) {
	tlsConfig, err := peerTLSConfig(s.peerTLS(), p.url)
	if err != nil {
		logrus.Errorf("Failed to connect to peer %s: malformed peer URL", p.url)
		return
	}
	headers := http.Header{
		ID:    {s.PeerID},
		Token: {s.PeerToken},
	}

	dialer := &websocket.Dialer{
		TLSClientConfig:  tlsConfig,
		HandshakeTimeout: HandshakeTimeOut,
	}
	ctx = context.WithValue(ctx, ContextKeyCaller, fmt.Sprintf("Peer url:%s, id:%s", p.url, p.id))

outer:
	for {
		select {
		case <-ctx.Done():
			break outer
		default:
		}

		metrics.IncSMTotalAddPeerAttempt(p.id)
		ws, resp, err := dialer.DialContext(ctx, p.url, withProtocolVersion(headers, clientProtocolVersion))
		if err != nil {
			logrus.Errorf("Failed to connect to peer %s [local ID=%s]: %v", p.url, s.PeerID, err)
			if sleep(ctx, 5*time.Second) != nil {
				break outer
			}
			continue
		}
		metrics.IncSMTotalPeerConnected(p.id)

		session := NewClientSession(func(string, string) bool { return true }, ws)
		// peer 会话同样需要协商协议版本，才能与服务端同步时使用带 top 的新格式（PR #361）。
		session.protocolVersion = negotiateProtocolVersion(clientProtocolVersion, protocolVersionFromHeader(resp.Header))
		session.dialer = func(ctx context.Context, network, address string) (net.Conn, error) {
			parts := strings.SplitN(network, "::", 2)
			if len(parts) != 2 {
				return nil, fmt.Errorf("invalid clientKey/proto: %s", network)
			}
			d := s.Dialer(parts[0])
			return d(ctx, parts[1], address)
		}

		// Serve 阻塞在 WebSocket 读循环上，不直接监听 ctx；RemovePeer 取消 ctx 时
		// 需要主动关闭底层连接，否则要等读 deadline（PingWaitDuration）到期才退出。
		stopClose := context.AfterFunc(ctx, func() { _ = ws.Close() })
		s.sessions.addListener(session)
		_, err = session.Serve(ctx)
		stopClose()
		s.sessions.removeListener(session)
		session.Close()
		metrics.IncSMTotalPeerDisConnected(p.id)

		if err != nil {
			logrus.Errorf("Failed to serve peer connection %s: %v", p.id, err)
		}

		ws.Close()
		if sleep(ctx, 5*time.Second) != nil {
			break outer
		}
	}
}

func peerTLSConfig(cfg *tls.Config, rawURL string) (*tls.Config, error) {
	u, err := url.Parse(rawURL)
	if err != nil || (u.Scheme != "ws" && u.Scheme != "wss") || u.Hostname() == "" || u.User != nil {
		return nil, fmt.Errorf("invalid peer URL")
	}
	if port := u.Port(); port != "" {
		value, err := strconv.Atoi(port)
		if err != nil || value < 1 || value > 65535 {
			return nil, fmt.Errorf("invalid peer URL port")
		}
	}
	if cfg == nil {
		cfg = &tls.Config{}
	}
	cfg = cfg.Clone()
	cfg.ServerName = u.Hostname()
	return cfg, nil
}
