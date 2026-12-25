package rdgw

import (
	"context"
	"io/ioutil"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

func TestExceedBuffer(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	producerAddress, err := newTestProducer(ctx)
	if err != nil {
		t.Fatal(err)
	}

	serverAddress, server, err := newTestServer(ctx)
	if err != nil {
		t.Fatal(err)
	}

	if err := newTestClient(ctx, "ws://"+serverAddress); err != nil {
		t.Fatal(err)
	}

	// 修复 CI 偶发失败：WebSocket 握手完成后客户端 onConnect 即返回，
	// 但服务端此时可能尚未执行 sessionManager.add；等待服务端注册完成再拨号，
	// 否则首个请求会立即报 "failed to find Session for client client"。
	waitDeadline := time.Now().Add(2 * time.Second)
	for !server.HasSession("client") {
		if time.Now().After(waitDeadline) {
			t.Fatal("server did not register client session in time")
		}
		time.Sleep(10 * time.Millisecond)
	}

	client := http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, proto, address string) (net.Conn, error) {
				return server.Dialer("client")(ctx, proto, address)
			},
		},
	}

	producerURL := "http://" + producerAddress

	resp, err := client.Get(producerURL)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	resp2, err := client.Get(producerURL)
	if err != nil {
		t.Fatal(err)
	}
	defer resp2.Body.Close()

	resp2Body, err := ioutil.ReadAll(resp2.Body)
	if err != nil {
		t.Fatal(err)
	}

	respBody, err := ioutil.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}

	assert.Equal(t, 4096*4096, len(resp2Body))
	assert.Equal(t, 4096*4096, len(respBody))
}

func TestBackPressureResumeWakesWaiter(t *testing.T) {
	s := newSession(1, "test", fakeWSConn{
		writeMessageCallback: func(int, time.Time, []byte) error { return nil },
	})
	c := newConnection(1, s, "tcp", "127.0.0.1:80")
	b := c.backPressure

	if err := b.Pause(); err != nil {
		t.Fatal(err)
	}

	b.cond.L.Lock()
	woke := make(chan struct{})
	go func() {
		defer close(woke)
		b.Wait(func() {})
	}()
	b.cond.L.Unlock()

	// 确保 Wait 已进入 cond.Wait，再执行本地 Resume。
	time.Sleep(10 * time.Millisecond)
	if err := b.Resume(); err != nil {
		t.Fatal(err)
	}

	select {
	case <-woke:
	case <-time.After(time.Second):
		t.Fatal("Resume did not wake the writer waiting in backPressure.Wait")
	}
}

func newTestServer(ctx context.Context) (string, *Server, error) {
	auth := func(req *http.Request) (clientKey string, authed bool, err error) {
		return "client", true, nil
	}

	server := New(auth, DefaultErrorWriter)
	address, err := newServer(ctx, server)
	return address, server, err
}

func newTestClient(ctx context.Context, url string) error {
	result := make(chan error, 2)
	go func() {
		err := ConnectToProxy(ctx, url, nil, func(proto, address string) bool {
			return true
		}, nil, func(ctx context.Context, session *Session) error {
			result <- nil
			return nil
		})
		result <- err
	}()
	return <-result
}

func newServer(ctx context.Context, handler http.Handler) (string, error) {
	server := http.Server{
		BaseContext: func(_ net.Listener) context.Context {
			return ctx
		},
		Handler: handler,
	}
	listener, err := net.Listen("tcp", "localhost:0")
	if err != nil {
		return "", err
	}
	go func() {
		<-ctx.Done()
		listener.Close()
		server.Shutdown(context.Background())
	}()
	go server.Serve(listener)
	return listener.Addr().String(), nil
}

func newTestProducer(ctx context.Context) (string, error) {
	buffer := make([]byte, 4096)
	return newServer(ctx, http.HandlerFunc(func(resp http.ResponseWriter, req *http.Request) {
		for i := 0; i < 4096; i++ {
			if _, err := resp.Write(buffer); err != nil {
				panic(err)
			}
		}
	}))
}
