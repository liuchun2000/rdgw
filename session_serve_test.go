package rdgw

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestSession_serveMessageRejectsUnknownType(t *testing.T) {
	s := setupDummySession(t, 0)
	var payload bytes.Buffer
	for _, value := range []int64{1, 0, 999} {
		var encoded [binary.MaxVarintLen64]byte
		n := binary.PutVarint(encoded[:], value)
		payload.Write(encoded[:n])
	}
	if err := s.serveMessage(context.Background(), &payload); err == nil {
		t.Fatal("serveMessage accepted an unknown message type")
	}
}

func TestSession_clientConnect(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	msgProto, msgAddr := "testproto", "testaddr"
	s := setupDummySession(t, 0)
	s.auth = func(proto, address string) bool { return proto == msgProto && address == msgAddr }

	dialerC := make(chan struct{})
	s.dialer = func(ctx context.Context, network, address string) (net.Conn, error) {
		close(dialerC)
		clientConn, _ := net.Pipe()
		return clientConn, nil
	}

	connID := getDummyConnectionID()
	if err := s.clientConnect(ctx, newConnect(connID, msgProto, msgAddr)); err != nil {
		t.Fatal(err)
	}

	select {
	case <-dialerC:
	case <-time.After(1 * time.Second):
		t.Errorf("timed out waiting for dialer")
	}

	if conn := s.getConnection(connID); conn == nil {
		t.Errorf("Connection not found in session for ID %d", connID)
	}
}

func TestSession_clientConnectDeniedKeepsSessionAlive(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var frames [][]byte
	s := newSession(1, "client", fakeWSConn{
		writeMessageCallback: func(_ int, _ time.Time, data []byte) error {
			frames = append(frames, append([]byte(nil), data...))
			return nil
		},
	})
	s.client = true
	s.auth = func(proto, address string) bool { return proto == "tcp" && address == "allowed.internal:443" }
	dialed := make(chan string, 1)
	s.dialer = func(ctx context.Context, network, address string) (net.Conn, error) {
		dialed <- address
		a, b := net.Pipe()
		_ = b.Close()
		return a, nil
	}

	deniedID := getDummyConnectionID()
	if err := s.clientConnect(ctx, newConnect(deniedID, "tcp", "denied.internal:443")); err != nil {
		t.Fatalf("denied connect must not abort session: %v", err)
	}
	if len(frames) != 1 {
		t.Fatalf("expected one error frame, got %d", len(frames))
	}
	msg, err := newServerMessage(bytes.NewReader(frames[0]))
	if err != nil {
		t.Fatalf("decode error frame: %v", err)
	}
	if msg.messageType != Error || msg.connID != deniedID || msg.Err() == nil || msg.Err().Error() != ErrTargetNotAllowed.Error() {
		t.Fatalf("unexpected error frame: type=%d connID=%d err=%v", msg.messageType, msg.connID, msg.Err())
	}
	if s.getConnection(deniedID) != nil {
		t.Fatal("denied connection must not be registered")
	}
	select {
	case addr := <-dialed:
		t.Fatalf("denied connect must not dial local target, dialed %s", addr)
	default:
	}

	allowedID := getDummyConnectionID()
	if err := s.clientConnect(ctx, newConnect(allowedID, "tcp", "allowed.internal:443")); err != nil {
		t.Fatalf("allowed connect after denial failed: %v", err)
	}
	select {
	case addr := <-dialed:
		if addr != "allowed.internal:443" {
			t.Fatalf("unexpected dial target %q", addr)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for allowed dial")
	}
}

func TestSession_addRemoveRemoteClient(t *testing.T) {
	s := setupDummySession(t, 0)
	clientKey, sessionKey := "test", rand.Int()

	msgAddress := fmt.Sprintf("%s/%d", clientKey, sessionKey)
	if err := s.addRemoteClient(msgAddress); err != nil {
		t.Fatal(err)
	}

	if got, want := s.getSessionKeys(clientKey), map[int]bool{sessionKey: true}; !reflect.DeepEqual(got, want) {
		t.Errorf("remote client session was not added correctly, got %v, want %v", got, want)
	}

	if err := s.removeRemoteClient(msgAddress); err != nil {
		t.Fatal(err)
	}

	if got, want := s.getSessionKeys(clientKey), 0; len(got) != want {
		t.Errorf("remote client session was not removed correctly, got %v, want len(%d)", got, want)
	}
}

func TestSession_connectionData(t *testing.T) {
	s := setupDummySession(t, 0)
	connID := getDummyConnectionID()
	conn := newConnection(connID, s, "test", "test")
	s.addConnection(connID, conn)

	data := "testing!"
	s.connectionData(connID, strings.NewReader(data))

	if got, want := conn.buffer.offerCount, int64(len(data)); got != want {
		t.Errorf("incorrect data length, got %d, want %d", got, want)
	}

	buf := make([]byte, conn.buffer.offerCount)
	if _, err := conn.buffer.Read(buf); err != nil {
		t.Fatal(err)
	}
	if got, want := string(buf), data; got != want {
		t.Errorf("incorrect data, got %q, want %q", got, want)
	}
}

func TestSession_closeWriteConnection(t *testing.T) {
	s := setupDummySession(t, 0)
	s.conn = &fakeWSConn{
		writeMessageCallback: func(int, time.Time, []byte) error { return nil },
	}
	connID := getDummyConnectionID()
	conn := newConnection(connID, s, "test", "test")
	s.addConnection(connID, conn)

	if err := s.serveMessage(context.Background(), bytes.NewReader(newCloseWrite(connID).Bytes())); err != nil {
		t.Fatalf("serveMessage(CloseWrite) error = %v", err)
	}
	var buf [1]byte
	if n, err := conn.Read(buf[:]); n != 0 || !errors.Is(err, io.EOF) {
		t.Fatalf("Read after CloseWrite = (%d, %v), want (0, io.EOF)", n, err)
	}
	if _, err := conn.Write([]byte("still-open")); err != nil {
		t.Fatalf("Write after CloseWrite failed: %v", err)
	}
	if s.getConnection(connID) != conn {
		t.Fatal("CloseWrite removed the connection")
	}
	conn.Close()
}

func TestSession_pauseResumeConnection(t *testing.T) {
	s := setupDummySession(t, 0)
	connID := getDummyConnectionID()
	conn := newConnection(connID, s, "test", "test")
	s.addConnection(connID, conn)

	s.pauseConnection(connID)
	if !conn.backPressure.paused {
		t.Errorf("connection was not paused correctly")
	}

	s.resumeConnection(connID)
	if conn.backPressure.paused {
		t.Errorf("connection was not resumed correctly")
	}
}

func TestSession_closeConnection(t *testing.T) {
	s := setupDummySession(t, 0)
	var msg *message
	s.conn = &fakeWSConn{
		writeMessageCallback: func(msgType int, deadline time.Time, data []byte) (err error) {
			if !deadline.IsZero() && deadline.Before(time.Now()) {
				return errors.New("deadline exceeded")
			}
			msg, err = newServerMessage(bytes.NewReader(data))
			return
		},
	}
	connID := getDummyConnectionID()
	conn := newConnection(connID, s, "test", "test")
	s.addConnection(connID, conn)

	// Ensure Error message is sent regardless of the WriteDeadline value, see https://github.com/rancher/remotedialer/pull/79
	_ = conn.SetWriteDeadline(time.Now())

	expectedErr := errors.New("connection closed")
	s.closeConnection(connID, expectedErr)

	if s.getConnection(connID) != nil {
		t.Errorf("connection was not closed correctly")
	}
	if conn.err == nil || msg == nil {
		t.Fatal("message not sent on closed connection")
	} else if msg.messageType != Error {
		t.Errorf("incorrect message type sent")
	} else if got, want := msg.Err().Error(), expectedErr.Error(); got != want {
		t.Errorf("wrong error, got %v, want %v", got, want)
	} else if got, want := conn.err, expectedErr; !errors.Is(got, want) {
		t.Errorf("wrong error, got %v, want %v", got, want)
	}
}
