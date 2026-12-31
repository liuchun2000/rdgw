package rdgw

import (
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

func TestServerListClientsIncludesPeerLearnedClients(t *testing.T) {
	server := New(nil, DefaultErrorWriter)
	local := newSession(1, "local", fakeWSConn{})
	peerSession := newSession(2, "peer-a", fakeWSConn{})
	peerSession.addSessionKey("remote-client", 42)

	server.sessions.Lock()
	server.sessions.clients["local"] = []*Session{local}
	server.sessions.peers["peer-a"] = []*Session{peerSession}
	server.sessions.Unlock()

	got := server.ListClients()
	want := []string{"local", "remote-client"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("ListClients() = %v, want %v", got, want)
	}
	if !server.HasSession("remote-client") {
		t.Fatal("HasSession(remote-client) = false, want true via peer session")
	}
	if server.HasSession("unknown-client") {
		t.Fatal("HasSession(unknown-client) = true, want false")
	}
}

// TestRemovePeerClosesEstablishedConnection 验证 RemovePeer 取消 ctx 后会立即关闭已建立的
// peer WebSocket，而不是等待 Session.Serve 的读 deadline 自然到期。
func TestRemovePeerClosesEstablishedConnection(t *testing.T) {
	upgrader := websocket.Upgrader{}
	connected := make(chan struct{}, 1)
	closed := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
		ws, err := upgrader.Upgrade(rw, req, nil)
		if err != nil {
			return
		}
		defer ws.Close()
		select {
		case connected <- struct{}{}:
		default:
		}
		for {
			if _, _, err := ws.NextReader(); err != nil {
				close(closed)
				return
			}
		}
	}))
	defer srv.Close()

	server := New(func(*http.Request) (string, bool, error) { return "", false, nil }, DefaultErrorWriter)
	server.PeerID = "first"
	server.PeerToken = "peer-token"
	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/connect"
	server.AddPeer(wsURL, "second", "other-token")
	t.Cleanup(func() { server.RemovePeer("second") })

	select {
	case <-connected:
	case <-time.After(3 * time.Second):
		t.Fatal("peer did not connect")
	}

	server.RemovePeer("second")
	select {
	case <-closed:
	case <-time.After(2 * time.Second):
		t.Fatal("RemovePeer did not close the established peer connection promptly")
	}
}

// TestAddPeerDuplicateIsIdempotent 验证相同参数重复 AddPeer 不会建立第二条连接。
func TestAddPeerDuplicateIsIdempotent(t *testing.T) {
	upgrader := websocket.Upgrader{}
	var accepted atomic.Int32
	connected := make(chan struct{}, 4)
	closed := make(chan struct{}, 4)
	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
		ws, err := upgrader.Upgrade(rw, req, nil)
		if err != nil {
			return
		}
		accepted.Add(1)
		connected <- struct{}{}
		defer func() {
			_ = ws.Close()
			closed <- struct{}{}
		}()
		for {
			if _, _, err := ws.NextReader(); err != nil {
				return
			}
		}
	}))
	defer srv.Close()

	server := New(func(*http.Request) (string, bool, error) { return "", false, nil }, DefaultErrorWriter)
	server.PeerID = "first"
	server.PeerToken = "peer-token"
	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/connect"
	server.AddPeer(wsURL, "second", "other-token")
	server.AddPeer(wsURL, "second", "other-token")
	t.Cleanup(func() { server.RemovePeer("second") })

	select {
	case <-connected:
	case <-time.After(3 * time.Second):
		t.Fatal("peer did not connect")
	}
	time.Sleep(100 * time.Millisecond)
	if got := accepted.Load(); got != 1 {
		t.Fatalf("accepted peer connections = %d, want 1", got)
	}
}
