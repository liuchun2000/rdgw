package rdgw

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

type fakeWSConn struct {
	writeMessageCallback func(int, time.Time, []byte) error
}

func (f fakeWSConn) Close() error {
	return nil
}

func (f fakeWSConn) NextReader() (int, io.Reader, error) {
	return 0, nil, errors.New("not implemented")
}

func (f fakeWSConn) WriteMessage(messageType int, deadline time.Time, data []byte) error {
	if cb := f.writeMessageCallback; cb != nil {
		return cb(messageType, deadline, data)
	}
	return errors.New("callback not provided")
}

func (f fakeWSConn) WriteControl(int, time.Time, []byte) error {
	return errors.New("not implemented")
}

func TestWSWrapperWriteMessageTimeoutDoesNotLeaveWriterBlocked(t *testing.T) {
	conn := testServerWS(t, nil)
	wrapper := newWSConn(conn)

	<-wrapper.writeMu
	if err := wrapper.WriteMessage(1, time.Now().Add(20*time.Millisecond), []byte("blocked")); err == nil {
		t.Fatal("WriteMessage succeeded while the write lock was held")
	}
	wrapper.writeMu <- struct{}{}

	if err := wrapper.WriteMessage(1, time.Now().Add(time.Second), []byte("available")); err != nil {
		t.Fatalf("WriteMessage remained blocked after timeout: %v", err)
	}
}

// 移植上游 PR #368 的回归测试：对端持续发送 ping/pong 控制帧的同时写入数据帧，
// 需在 -race 下验证控制帧 handler 与 WriteMessage 不争用写 deadline。
func TestControlFramesDoNotRaceWithWrites(t *testing.T) {
	upgrader := websocket.Upgrader{}
	server := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
		peer, err := upgrader.Upgrade(rw, req, nil)
		if err != nil {
			return
		}
		defer peer.Close()
		go func() {
			for {
				if _, _, err := peer.NextReader(); err != nil {
					return
				}
			}
		}()
		for i := 0; i < 200; i++ {
			frame := websocket.PingMessage
			if i%2 == 1 {
				frame = websocket.PongMessage
			}
			if err := peer.WriteControl(frame, nil, time.Now().Add(time.Second)); err != nil {
				return
			}
			time.Sleep(time.Millisecond)
		}
	}))
	defer server.Close()

	conn, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(server.URL, "http"), nil)
	if err != nil {
		t.Fatal(err)
	}
	ws := newWSConn(conn)
	defer ws.Close()

	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			if _, _, err := ws.NextReader(); err != nil { // 触发 ping/pong handler
				return
			}
		}
	}()
	for {
		select {
		case <-done:
			return
		default:
			if err := ws.WriteMessage(websocket.BinaryMessage, time.Time{}, []byte("data")); err != nil {
				<-done
				return
			}
		}
	}
}
