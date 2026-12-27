package rdgw

import (
	"context"
	"fmt"
	"io"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
)

type wsWrapper struct {
	// writeMu 保护并发 WebSocket 写入，并支持按 deadline 获取。
	writeMu chan struct{}
	// conn is the underlying websocket connection
	conn *websocket.Conn
	// connectedAt 记录建连时间，作为尚未收到心跳时的会话活跃基线。
	connectedAt time.Time
	// lastHeartbeat 保存最近一次 ping/pong 时间，供会话选择判断旧连接是否仍响应；
	// 使用原子指针避免在读循环回调与 Dialer 选择路径之间加锁。
	lastHeartbeat atomic.Pointer[time.Time]
}

func newWSConn(conn *websocket.Conn) *wsWrapper {
	w := &wsWrapper{
		conn:        conn,
		writeMu:     make(chan struct{}, 1),
		connectedAt: time.Now(),
	}
	w.writeMu <- struct{}{}
	conn.SetReadLimit(maxBufferLimit)
	w.setupDeadline()
	return w
}

type wsConn interface {
	// Close will indicate the underlying websocket connection
	Close() error
	// NextReader gets a new reader from the underlying websocket connection
	NextReader() (int, io.Reader, error)
	// WriteControl writes a new websocket control frame, see https://datatracker.ietf.org/doc/html/rfc6455#section-5.5
	WriteControl(messageType int, deadline time.Time, data []byte) error
	// WriteMessage writes a new websocket data frame, see https://datatracker.ietf.org/doc/html/rfc6455#section-6
	WriteMessage(messageType int, deadline time.Time, data []byte) error
}

func (w *wsWrapper) WriteControl(messageType int, deadline time.Time, data []byte) error {
	if err := w.acquireWrite(deadline); err != nil {
		return err
	}
	defer w.releaseWrite()

	return w.conn.WriteControl(messageType, data, deadline)
}

func (w *wsWrapper) WriteMessage(messageType int, deadline time.Time, data []byte) error {
	if err := w.acquireWrite(deadline); err != nil {
		return err
	}
	defer w.releaseWrite()

	if err := w.conn.SetWriteDeadline(deadline); err != nil {
		return err
	}
	return w.conn.WriteMessage(messageType, data)
}

func (w *wsWrapper) acquireWrite(deadline time.Time) error {
	if deadline.IsZero() {
		<-w.writeMu
		return nil
	}

	ctx, cancel := context.WithDeadline(context.Background(), deadline)
	defer cancel()
	select {
	case <-w.writeMu:
		return nil
	case <-ctx.Done():
		return fmt.Errorf("i/o timeout")
	}
}

func (w *wsWrapper) releaseWrite() {
	w.writeMu <- struct{}{}
}

func (w *wsWrapper) NextReader() (int, io.Reader, error) {
	return w.conn.NextReader()
}

func (w *wsWrapper) Close() error {
	return w.conn.Close()
}

func (w *wsWrapper) setupDeadline() {
	// 同步上游 PR #368：gorilla/websocket 的 SetWriteDeadline 无内部锁，
	// 与 WriteMessage 并发调用会触发数据竞争；写 deadline 统一由 WriteMessage
	// 在持 writeMu 时设置，控制帧 handler 只延长读 deadline，
	// 同时避免 pong handler 在读循环中等待写锁而阻塞心跳。
	w.conn.SetReadDeadline(w.connectedAt.Add(PingWaitDuration))
	w.conn.SetPingHandler(func(string) error {
		deadline := time.Now().Add(PingWaitDuration)
		if err := w.acquireWrite(deadline); err != nil {
			return err
		}
		err := w.conn.WriteControl(websocket.PongMessage, []byte(""), deadline)
		w.releaseWrite()
		if err != nil {
			return err
		}
		return w.recordHeartbeat()
	})
	w.conn.SetPongHandler(func(string) error {
		return w.recordHeartbeat()
	})

}

// recordHeartbeat 延长读 deadline 并记录最近心跳时间（同步上游 PR #345）。
// 与上游实现不同，这里不调用 SetWriteDeadline：本地写 deadline 由 WriteMessage
// 持 writeMu 统一设置（#368），在读回调里设置会重新引入数据竞争。
func (w *wsWrapper) recordHeartbeat() error {
	now := time.Now()
	if err := w.conn.SetReadDeadline(now.Add(PingWaitDuration)); err != nil {
		return err
	}
	w.lastHeartbeat.Store(&now)
	return nil
}
