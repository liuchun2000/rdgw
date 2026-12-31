package rdgw

import (
	"context"
	"io"
	"math/rand"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

var dummyConnectionsNextID int64 = 1

func getDummyConnectionID() int64 {
	return atomic.AddInt64(&dummyConnectionsNextID, 1)
}

func setupDummySession(t *testing.T, nConnections int) *Session {
	t.Helper()

	s := newSession(rand.Int63(), "", nil)

	var wg sync.WaitGroup
	ready := make(chan struct{})
	for i := 0; i < nConnections; i++ {
		connID := getDummyConnectionID()
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-ready
			s.addConnection(connID, &connection{})
		}()
	}
	close(ready)
	wg.Wait()

	if got, want := len(s.conns), nConnections; got != want {
		t.Fatalf("incorrect number of connections, got: %d, want %d", got, want)
	}

	return s
}

type blockingWriteWSConn struct {
	fakeWSConn
	started chan struct{}
	release chan struct{}
	once    sync.Once
}

func (b *blockingWriteWSConn) WriteMessage(int, time.Time, []byte) error {
	b.once.Do(func() { close(b.started) })
	<-b.release
	return io.ErrClosedPipe
}

// TestSessionCloseDoesNotHoldLockWhileClosingConnections 验证 Session.Close 在锁外
// 发送连接关闭消息，慢/阻塞的 WebSocket 写不会阻塞同会话的加锁操作。
func TestSessionCloseDoesNotHoldLockWhileClosingConnections(t *testing.T) {
	ws := &blockingWriteWSConn{started: make(chan struct{}), release: make(chan struct{})}
	s := newSession(1, "client", ws)
	conn := newConnection(7, s, "tcp", "example.test:80")
	s.addConnection(7, conn)

	closed := make(chan struct{})
	go func() {
		s.Close()
		close(closed)
	}()

	select {
	case <-ws.started:
	case <-time.After(time.Second):
		t.Fatal("Close did not attempt to write the tunnel error")
	}

	locked := make(chan struct{})
	go func() {
		s.Lock()
		s.Unlock()
		close(locked)
	}()
	select {
	case <-locked:
	case <-time.After(time.Second):
		t.Fatal("Session lock remained held while Close was writing to the websocket")
	}

	close(ws.release)
	select {
	case <-closed:
	case <-time.After(time.Second):
		t.Fatal("Close did not finish after releasing the websocket write")
	}
	if got := s.getConnection(7); got != nil {
		t.Fatalf("connection 7 still registered after Close: %v", got)
	}
}

func TestSession_connections(t *testing.T) {
	t.Parallel()

	const n = 10
	s := setupDummySession(t, n)

	connID, conn := getDummyConnectionID(), &connection{}
	s.addConnection(connID, conn)
	if got, want := len(s.conns), n+1; got != want {
		t.Errorf("incorrect number of connections, got: %d, want %d", got, want)
	}
	if got, want := s.getConnection(connID), conn; got != want {
		t.Errorf("incorrect result from getConnection, got: %v, want %v", got, want)
	}
	if got, want := s.removeConnection(connID), conn; got != want {
		t.Errorf("incorrect result from removeConnection, got: %v, want %v", got, want)
	}
}

func TestSession_sessionKeys(t *testing.T) {
	t.Parallel()

	s := setupDummySession(t, 0)

	clientKey, sessionKey := "testkey", rand.Int()
	s.addSessionKey(clientKey, sessionKey)
	if got, want := len(s.remoteClientKeys), 1; got != want {
		t.Errorf("incorrect number of remote client keys, got: %d, want %d", got, want)
	}

	if got, want := s.getSessionKeys(clientKey), map[int]bool{sessionKey: true}; !reflect.DeepEqual(got, want) {
		t.Errorf("incorrect result from getSessionKeys, got: %v, want %v", got, want)
	}
	keys := s.getSessionKeys(clientKey)
	delete(keys, sessionKey)
	if !s.hasSessionKey(clientKey) {
		t.Fatal("mutating getSessionKeys result changed session state")
	}

	s.removeSessionKey(clientKey, sessionKey)
	if got, want := len(s.remoteClientKeys), 0; got != want {
		t.Errorf("incorrect number of remote client keys after removal, got: %d, want %d", got, want)
	}
}

func TestSession_activeConnectionIDs(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		conns    map[int64]*connection
		expected []int64
	}{
		{
			name:     "no connections",
			conns:    map[int64]*connection{},
			expected: []int64{},
		},
		{
			name: "single",
			conns: map[int64]*connection{
				1234: nil,
			},
			expected: []int64{1234},
		},
		{
			name: "multiple connections",
			conns: map[int64]*connection{
				5:  nil,
				20: nil,
				3:  nil,
			},
			expected: []int64{3, 5, 20},
		},
	}
	for x := range tests {
		tt := tests[x]
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			session := Session{conns: tt.conns}

			returnedIDs, _ := session.activeConnectionIDs()
			if got, want := returnedIDs, tt.expected; !reflect.DeepEqual(got, want) {
				t.Errorf("incorrect result, got: %v, want: %v", got, want)
			}
		})
	}
}

func TestSession_sendPings(t *testing.T) {
	t.Parallel()

	conn := testServerWS(t, nil)
	session := newSession(rand.Int63(), "pings-test", newWSConn(conn))

	pongHandler := conn.PongHandler()

	pongs := make(chan struct{})
	conn.SetPongHandler(func(appData string) error {
		pongs <- struct{}{}
		return pongHandler(appData)
	})
	go func() {
		// Read channel must be consumed (even if discarded) for control messages to work:
		// https://pkg.go.dev/github.com/gorilla/websocket#hdr-Control_Messages
		for {
			if _, _, err := conn.NextReader(); err != nil {
				return
			}
		}
	}()

	for i := 1; i <= 4; i++ {
		if err := session.sendPing(); err != nil {
			t.Fatal(err)
		}
		select {
		// pong received, ping was successful
		case <-pongs:
		// High timeout on purpose to avoid flakiness
		case <-time.After(5 * time.Second):
			t.Errorf("ping %d not received in time", i)
		}
	}
}

// This test is to ensure that there is no deadlock if Close()
// is called while startPings goroutine is running. We are not
// calling startPings directly, but simulating its state where the
// deadlock could occur.
func TestSession_CloseDeadlock(t *testing.T) {
	t.Parallel()

	s := setupDummySession(t, 0)

	_, s.pingCancel = context.WithCancel(context.Background())
	s.pingWait.Add(1)

	go func() {
		s.Close()
	}()

	time.Sleep(1 * time.Second)
	done := make(chan struct{})
	go func() {
		s.Lock()
		s.pingWait.Done()
		s.Unlock()
		close(done)
	}()

	select {
	case <-done:
		// Close returned. Test passed.
	case <-time.After(2 * time.Second):
		t.Fatal("Close() did not return within 2s, possible deadlock")
	}
}

// blockingWSConn 让 Serve 的读循环停留在 NextReader，模拟无流量的健康 WebSocket。
type blockingWSConn struct {
	closed chan struct{}
	once   sync.Once
}

func (c *blockingWSConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return nil
}

func (c *blockingWSConn) NextReader() (int, io.Reader, error) {
	<-c.closed
	return 0, nil, io.EOF
}

func (c *blockingWSConn) WriteControl(int, time.Time, []byte) error { return nil }
func (c *blockingWSConn) WriteMessage(int, time.Time, []byte) error { return nil }

// 移植上游 PR #265 的回归测试：ConnectToProxyWithDialer 产生的 go Serve() + defer Close()
// 会让 startPings 与 stopPings 并发访问 pingCancel，需在 -race 下验证无数据竞争。
func TestSessionCloseDoesNotRaceServeStartup(t *testing.T) {
	for i := 0; i < 200; i++ {
		conn := &blockingWSConn{closed: make(chan struct{})}
		s := newSession(int64(i), "race-probe", conn)
		s.client = true

		ctx, cancel := context.WithCancel(context.Background())
		served := make(chan struct{})
		go func() {
			defer close(served)
			_, _ = s.Serve(ctx)
		}()

		s.Close()

		_ = conn.Close()
		cancel()
		<-served
		s.pingWait.Wait()
	}
}
