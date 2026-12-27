package rdgw

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"testing"
	"time"
)

type testSessionListener struct {
	started chan string
	finish  chan struct{}
	events  chan string
	closed  chan struct{}
}

func (l *testSessionListener) sessionAdded(clientKey string, sessionKey int64) error {
	name := fmt.Sprintf("add:%s:%d", clientKey, sessionKey)
	l.started <- name
	if l.finish != nil {
		select {
		case <-l.finish:
		case <-l.closed:
		}
	}
	l.events <- name
	return nil
}

func (l *testSessionListener) sessionRemoved(clientKey string, sessionKey int64) error {
	name := fmt.Sprintf("remove:%s:%d", clientKey, sessionKey)
	l.events <- name
	return nil
}

func (l *testSessionListener) closeSession() {
	select {
	case <-l.closed:
	default:
		close(l.closed)
	}
}

func TestSessionManagerNotificationsAreOrderedOutsideManagerLock(t *testing.T) {
	sm := newSessionManager()
	listener := &testSessionListener{
		started: make(chan string, 1),
		finish:  make(chan struct{}),
		events:  make(chan string, 2),
		closed:  make(chan struct{}),
	}
	queue := newSessionNotificationQueue(sm, listener)
	sm.Lock()
	sm.listeners[listener] = queue
	if !queue.enqueue(sessionEvent{clientKey: "foo", sessionKey: 1}) || !queue.enqueue(sessionEvent{clientKey: "foo", sessionKey: 1, removed: true}) {
		sm.Unlock()
		t.Fatal("failed to enqueue session notifications")
	}
	sm.Unlock()

	select {
	case got := <-listener.started:
		if got != "add:foo:1" {
			t.Fatalf("first notification = %q, want add", got)
		}
	case <-time.After(time.Second):
		t.Fatal("add notification did not start")
	}

	listed := make(chan struct{})
	go func() {
		sm.listClients()
		close(listed)
	}()
	select {
	case <-listed:
	case <-time.After(time.Second):
		t.Fatal("blocked notification held the session manager lock")
	}

	close(listener.finish)
	for _, want := range []string{"add:foo:1", "remove:foo:1"} {
		select {
		case got := <-listener.events:
			if got != want {
				t.Fatalf("notification = %q, want %q", got, want)
			}
		case <-time.After(time.Second):
			t.Fatalf("timed out waiting for %q notification", want)
		}
	}
	sm.removeListener(listener)
}

func TestSessionManagerNotificationQueueOverflowClosesListener(t *testing.T) {
	sm := newSessionManager()
	listener := &testSessionListener{
		started: make(chan string, 1),
		finish:  make(chan struct{}),
		events:  make(chan string, 1),
		closed:  make(chan struct{}),
	}
	queue := newSessionNotificationQueue(sm, listener)
	sm.Lock()
	sm.listeners[listener] = queue
	if !queue.enqueue(sessionEvent{clientKey: "foo", sessionKey: -1}) {
		sm.Unlock()
		t.Fatal("failed to enqueue notification to block the worker")
	}
	sm.Unlock()
	select {
	case <-listener.started:
	case <-time.After(time.Second):
		t.Fatal("notification worker did not start")
	}

	sm.Lock()
	for i := 0; i < maxSessionNotifyQueue; i++ {
		if !queue.enqueue(sessionEvent{clientKey: "foo", sessionKey: int64(i)}) {
			sm.Unlock()
			t.Fatal("notification queue filled before its configured limit")
		}
	}
	if queue.enqueue(sessionEvent{clientKey: "foo", sessionKey: maxSessionNotifyQueue}) {
		sm.Unlock()
		t.Fatal("notification queue accepted an event after reaching its limit")
	}
	delete(sm.listeners, listener)
	sm.Unlock()
	sm.closeListeners([]*sessionNotificationQueue{queue})
	select {
	case <-listener.closed:
	case <-time.After(time.Second):
		t.Fatal("listener was not closed after notification queue overflow")
	}
}

type closeTrackingWSConn struct {
	fakeWSConn
	closed atomic.Int32
}

func (c *closeTrackingWSConn) Close() error {
	c.closed.Add(1)
	return nil
}

// 移植上游 PR #278：Disconnect 只关闭目标 client 的全部会话，且不影响其他 client。
func TestServerDisconnectClosesOnlyTargetClientSessions(t *testing.T) {
	server := New(nil, DefaultErrorWriter)
	targetFirst := &closeTrackingWSConn{}
	targetSecond := &closeTrackingWSConn{}
	other := &closeTrackingWSConn{}

	server.sessions.Lock()
	server.sessions.clients["target"] = []*Session{
		newSession(1, "target", targetFirst),
		newSession(2, "target", targetSecond),
	}
	server.sessions.clients["other"] = []*Session{newSession(3, "other", other)}
	server.sessions.Unlock()

	server.Disconnect("target")

	if got := targetFirst.closed.Load(); got != 1 {
		t.Fatalf("first target session closed %d times, want 1", got)
	}
	if got := targetSecond.closed.Load(); got != 1 {
		t.Fatalf("second target session closed %d times, want 1", got)
	}
	if got := other.closed.Load(); got != 0 {
		t.Fatalf("other client session closed %d times, want 0", got)
	}

	// 关闭不存在的 client 应为 no-op。
	server.Disconnect("missing")
}

// 移植上游 PR #345：只有最旧会话心跳过期且存在心跳新鲜的替代会话时才切换。
func TestPreferResponsiveSession(t *testing.T) {
	now := time.Now()
	oldSocket := &wsWrapper{connectedAt: now.Add(-time.Minute)}
	oldest := &Session{conn: oldSocket}
	newSocket := &wsWrapper{connectedAt: now}
	replacement := &Session{conn: newSocket}
	sessions := []*Session{oldest, replacement}

	if got := preferResponsiveSession(sessions[:1]); got != oldest {
		t.Fatalf("single session = %p, want oldest %p", got, oldest)
	}
	if got := preferResponsiveSession(sessions); got != oldest {
		t.Fatalf("session without heartbeat = %p, want oldest %p (registration alone does not prove activity)", got, oldest)
	}

	newSocket.lastHeartbeat.Store(&now)
	if got := preferResponsiveSession(sessions); got != replacement {
		t.Fatalf("stale oldest with healthy replacement = %p, want replacement %p", got, replacement)
	}

	fresh := now.Add(-time.Second)
	oldSocket.lastHeartbeat.Store(&fresh)
	if got := preferResponsiveSession(sessions); got != oldest {
		t.Fatalf("responsive oldest = %p, want oldest %p", got, oldest)
	}

	expired := now.Add(-time.Minute)
	oldSocket.lastHeartbeat.Store(&expired)
	newSocket.lastHeartbeat.Store(&expired)
	if got := preferResponsiveSession(sessions); got != oldest {
		t.Fatalf("equally stale sessions = %p, want oldest %p", got, oldest)
	}
}

// 本地 fallbackDialer 依赖顺序：首选会话排在最前，其余会话仍可作为回退。
func TestPreferredFirstKeepsFallbackOrder(t *testing.T) {
	now := time.Now()
	staleSocket := &wsWrapper{connectedAt: now.Add(-time.Minute)}
	oldest := &Session{conn: staleSocket}
	healthySocket := &wsWrapper{connectedAt: now}
	healthy := &Session{conn: healthySocket}
	third := &Session{conn: &wsWrapper{connectedAt: now}}
	healthySocket.lastHeartbeat.Store(&now)

	ordered := preferredFirst([]*Session{oldest, healthy, third})
	want := []*Session{healthy, oldest, third}
	if len(ordered) != len(want) {
		t.Fatalf("ordered length = %d, want %d", len(ordered), len(want))
	}
	for i := range want {
		if ordered[i] != want[i] {
			t.Fatalf("ordered[%d] = %p, want %p", i, ordered[i], want[i])
		}
	}
}

func TestFallbackDialerUsesNextSessionAfterFailure(t *testing.T) {
	first := newSession(1, "client", fakeWSConn{
		writeMessageCallback: func(int, time.Time, []byte) error {
			return errors.New("first session unavailable")
		},
	})
	second := newSession(2, "client", fakeWSConn{
		writeMessageCallback: func(int, time.Time, []byte) error {
			return nil
		},
	})

	conn, err := fallbackDialer([]*Session{first, second}, "")(context.Background(), "tcp", "127.0.0.1:80")
	if err != nil {
		t.Fatalf("fallbackDialer returned error: %v", err)
	}
	if conn == nil {
		t.Fatal("fallbackDialer returned nil connection")
	}
	_ = conn.Close()
}
