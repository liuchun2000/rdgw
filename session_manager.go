package rdgw

import (
	"context"
	"errors"
	"fmt"
	"math/rand"
	"net"
	"sort"
	"sync"
	"time"

	"github.com/gorilla/websocket"

	"github.com/liuchun2000/rdgw/metrics"
	"github.com/sirupsen/logrus"
)

// ErrNoSession 表示目标 client 当前没有可用的本地或 peer 会话。
var ErrNoSession = errors.New("failed to find Session")

type sessionListener interface {
	sessionAdded(clientKey string, sessionKey int64) error
	sessionRemoved(clientKey string, sessionKey int64) error
	closeSession()
}

type sessionEvent struct {
	clientKey  string
	sessionKey int64
	removed    bool
}

type sessionManager struct {
	sync.Mutex
	clients   map[string][]*Session
	peers     map[string][]*Session
	listeners map[sessionListener]*sessionNotificationQueue
}

const maxSessionNotifyQueue = 1024

type sessionNotificationQueue struct {
	manager  *sessionManager
	listener sessionListener
	events   chan sessionEvent
	stop     chan struct{}
	done     chan struct{}
	once     sync.Once
}

// 每个 listener 独立排队，避免慢 peer 阻塞其他 peer；队列满时丢弃该 peer 并让它重连重建状态。
func newSessionNotificationQueue(manager *sessionManager, listener sessionListener) *sessionNotificationQueue {
	queue := &sessionNotificationQueue{
		manager:  manager,
		listener: listener,
		events:   make(chan sessionEvent, maxSessionNotifyQueue),
		stop:     make(chan struct{}),
		done:     make(chan struct{}),
	}
	go queue.run()
	return queue
}

func (q *sessionNotificationQueue) enqueue(event sessionEvent) bool {
	select {
	case <-q.stop:
		return false
	default:
	}
	select {
	case q.events <- event:
		return true
	default:
		return false
	}
}

func (q *sessionNotificationQueue) stopAndWait() {
	q.once.Do(func() { close(q.stop) })
	<-q.done
}

func (q *sessionNotificationQueue) run() {
	defer close(q.done)
	for {
		select {
		case <-q.stop:
			return
		default:
		}
		select {
		case <-q.stop:
			return
		case event := <-q.events:
			var err error
			if event.removed {
				err = q.listener.sessionRemoved(event.clientKey, event.sessionKey)
			} else {
				err = q.listener.sessionAdded(event.clientKey, event.sessionKey)
			}
			if err != nil {
				logrus.WithError(err).Warn("session listener notification failed")
				q.listener.closeSession()
				q.manager.listenerFailed(q.listener, q)
				return
			}
		}
	}
}

func newSessionManager() *sessionManager {
	return &sessionManager{
		clients:   map[string][]*Session{},
		peers:     map[string][]*Session{},
		listeners: map[sessionListener]*sessionNotificationQueue{},
	}
}

func toDialer(s *Session, prefix string) Dialer {
	return func(ctx context.Context, proto, address string) (net.Conn, error) {
		if prefix == "" {
			return s.serverConnectContext(ctx, proto, address)
		}
		return s.serverConnectContext(ctx, prefix+"::"+proto, address)
	}
}

func (sm *sessionManager) removeListener(listener sessionListener) {
	sm.Lock()
	queue := sm.listeners[listener]
	delete(sm.listeners, listener)
	sm.Unlock()
	if queue != nil {
		queue.stopAndWait()
	}
}

func (sm *sessionManager) addListener(listener sessionListener) {
	sm.Lock()
	queue := newSessionNotificationQueue(sm, listener)
	sm.listeners[listener] = queue
	overflow := false

	for k, sessions := range sm.clients {
		for _, session := range sessions {
			overflow = !queue.enqueue(sessionEvent{clientKey: k, sessionKey: session.sessionKey})
			if overflow {
				break
			}
		}
		if overflow {
			break
		}
	}

	if !overflow {
		for k, sessions := range sm.peers {
			for _, session := range sessions {
				overflow = !queue.enqueue(sessionEvent{clientKey: k, sessionKey: session.sessionKey})
				if overflow {
					break
				}
			}
			if overflow {
				break
			}
		}
	}
	if overflow {
		delete(sm.listeners, listener)
	}
	sm.Unlock()
	if overflow {
		listener.closeSession()
		queue.stopAndWait()
	}
}

// listClients 返回本地已注册 client 与 peer 会话学到的远端 client key 并集。
// 结果排序，便于调用方与测试稳定比较；调用方持有 sm.Lock 时只读会话的 remoteClientKeys 快照。
func (sm *sessionManager) listClients() []string {
	sm.Lock()
	defer sm.Unlock()
	clients := make(map[string]struct{}, len(sm.clients))
	for c := range sm.clients {
		clients[c] = struct{}{}
	}
	for _, sessions := range sm.peers {
		for _, session := range sessions {
			for _, c := range session.remoteClientKeysSnapshot() {
				clients[c] = struct{}{}
			}
		}
	}
	res := make([]string, 0, len(clients))
	for c := range clients {
		res = append(res, c)
	}
	sort.Strings(res)
	return res
}

// disconnect 复制目标 client 的会话列表后在锁外关闭底层连接，
// 避免慢 Close 阻塞 sessionManager；对应上游 PR #278。
func (sm *sessionManager) disconnect(clientKey string) {
	sm.Lock()
	sessions := append([]*Session(nil), sm.clients[clientKey]...)
	sm.Unlock()

	for _, session := range sessions {
		session.conn.Close()
	}
}

func (sm *sessionManager) getDialer(clientKey string) (Dialer, error) {
	sm.Lock()
	localSessions := append([]*Session(nil), sm.clients[clientKey]...)
	if len(localSessions) > 0 {
		sm.Unlock()
		return fallbackDialer(preferredFirst(localSessions), ""), nil
	}

	var peerSessions []*Session
	for _, sessions := range sm.peers {
		for _, session := range sessions {
			if session.hasSessionKey(clientKey) {
				peerSessions = append(peerSessions, session)
			}
		}
	}
	sm.Unlock()
	if len(peerSessions) > 0 {
		return fallbackDialer(peerSessions, clientKey), nil
	}

	return nil, fmt.Errorf("%w for client %s", ErrNoSession, clientKey)
}

// preferredFirst 返回把首选 session 放到最前的副本，其余 session 保持原顺序作为回退。
// 本地 fallbackDialer 会依次尝试多个 session，这样既保留失败回退能力，
// 又让新拨号优先落到仍在响应心跳的替代会话上。
func preferredFirst(sessions []*Session) []*Session {
	preferred := preferResponsiveSession(sessions)
	if len(sessions) <= 1 || preferred == sessions[0] {
		return sessions
	}
	ordered := make([]*Session, 0, len(sessions))
	ordered = append(ordered, preferred)
	for _, session := range sessions {
		if session != preferred {
			ordered = append(ordered, session)
		}
	}
	return ordered
}

// preferResponsiveSession 沿用“最旧会话优先”的习惯，直到它连续两个心跳周期
// 没有收到 ping/pong；此后若存在心跳仍新鲜的替代会话，则优先使用替代会话，
// 避免半开旧 WebSocket 在等待读超时期间持续让新请求卡住（同步上游 PR #345）。
func preferResponsiveSession(sessions []*Session) *Session {
	oldest := sessions[0]
	if len(sessions) == 1 {
		return oldest
	}

	conn, ok := oldest.conn.(*wsWrapper)
	if !ok {
		return oldest
	}
	lastSeen := conn.connectedAt
	if heartbeat := conn.lastHeartbeat.Load(); heartbeat != nil {
		lastSeen = *heartbeat
	}

	cutoff := time.Now().Add(-2 * PingWriteInterval)
	if !lastSeen.Before(cutoff) {
		return oldest
	}

	for _, session := range sessions[1:] {
		if alternative, ok := session.conn.(*wsWrapper); ok {
			if heartbeat := alternative.lastHeartbeat.Load(); heartbeat != nil && !heartbeat.Before(cutoff) {
				return session
			}
		}
	}
	return oldest
}

func fallbackDialer(sessions []*Session, prefix string) Dialer {
	return func(ctx context.Context, proto, address string) (net.Conn, error) {
		var lastErr error
		for _, session := range sessions {
			conn, err := toDialer(session, prefix)(ctx, proto, address)
			if err == nil {
				return conn, nil
			}
			lastErr = err
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
		}
		if lastErr == nil {
			return nil, ErrNoSession
		}
		return nil, lastErr
	}
}

func (sm *sessionManager) add(clientKey string, conn *websocket.Conn, peer bool, protocolVersion int) *Session {
	sessionKey := rand.Int63()
	session := newSession(sessionKey, clientKey, newWSConn(conn))
	// 在发布到 sessionManager 之前写入协商版本，避免并发读取时产生数据竞争。
	session.protocolVersion = protocolVersion

	sm.Lock()

	if peer {
		sm.peers[clientKey] = append(sm.peers[clientKey], session)
	} else {
		sm.clients[clientKey] = append(sm.clients[clientKey], session)
	}
	metrics.IncSMTotalAddWS(clientKey, peer)
	metrics.IncSMActiveWS(clientKey, peer)

	var overflow []*sessionNotificationQueue
	for listener, queue := range sm.listeners {
		if !queue.enqueue(sessionEvent{clientKey: clientKey, sessionKey: session.sessionKey}) {
			delete(sm.listeners, listener)
			overflow = append(overflow, queue)
		}
	}
	sm.Unlock()
	sm.closeListeners(overflow)

	return session
}

func (sm *sessionManager) remove(s *Session) {
	var isPeer bool
	sm.Lock()

	for i, store := range []map[string][]*Session{sm.clients, sm.peers} {
		var newSessions []*Session

		for _, v := range store[s.clientKey] {
			if v.sessionKey == s.sessionKey {
				if i == 0 {
					isPeer = false
				} else {
					isPeer = true
				}
				metrics.IncSMTotalRemoveWS(s.clientKey, isPeer)
				metrics.DecSMActiveWS(s.clientKey, isPeer)
				continue
			}
			newSessions = append(newSessions, v)
		}

		if len(newSessions) == 0 {
			delete(store, s.clientKey)
		} else {
			store[s.clientKey] = newSessions
		}
	}

	var overflow []*sessionNotificationQueue
	for listener, queue := range sm.listeners {
		if !queue.enqueue(sessionEvent{clientKey: s.clientKey, sessionKey: s.sessionKey, removed: true}) {
			delete(sm.listeners, listener)
			overflow = append(overflow, queue)
		}
	}
	sm.Unlock()
	sm.closeListeners(overflow)

	s.Close()
}

func (sm *sessionManager) closeListeners(queues []*sessionNotificationQueue) {
	for _, queue := range queues {
		queue.listener.closeSession()
		queue.stopAndWait()
	}
}

func (sm *sessionManager) listenerFailed(listener sessionListener, queue *sessionNotificationQueue) {
	sm.Lock()
	defer sm.Unlock()
	if sm.listeners[listener] == queue {
		delete(sm.listeners, listener)
	}
}
