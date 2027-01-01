package rdgw

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/liuchun2000/rdgw/metrics"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

func TestConnectionSetWriteDeadlineConcurrentWrite(t *testing.T) {
	t.Parallel()

	s := setupDummySession(t, 0)
	s.conn = &fakeWSConn{
		writeMessageCallback: func(int, time.Time, []byte) error {
			return nil
		},
	}
	conn := newConnection(getDummyConnectionID(), s, "test", "test")

	const iterations = 1000
	start := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(3)

	go func() {
		defer wg.Done()
		<-start
		for i := 0; i < iterations; i++ {
			if _, err := conn.Write([]byte("test")); err != nil {
				t.Errorf("Write() error = %v", err)
				return
			}
		}
	}()

	go func() {
		defer wg.Done()
		<-start
		for range iterations {
			if err := conn.Pause(); err != nil {
				t.Errorf("Pause() error = %v", err)
				return
			}
			if err := conn.Resume(); err != nil {
				t.Errorf("Resume() error = %v", err)
				return
			}
		}
	}()

	go func() {
		defer wg.Done()
		<-start
		for range iterations {
			if err := conn.SetWriteDeadline(time.Time{}); err != nil {
				t.Errorf("SetWriteDeadline() error = %v", err)
				return
			}
		}
	}()

	close(start)
	wg.Wait()
}

func TestPauseControlWriteHasDeadlineAndDoesNotHoldReadBufferLock(t *testing.T) {
	s := setupDummySession(t, 0)
	conn := newConnection(getDummyConnectionID(), s, "test", "test")
	called := make(chan time.Time, 1)
	s.conn = &fakeWSConn{
		writeMessageCallback: func(_ int, deadline time.Time, _ []byte) error {
			called <- deadline
			_ = conn.buffer.Status()
			return errors.New("write failed")
		},
	}

	data := bytes.Repeat([]byte("x"), MaxBuffer+1)
	if err := conn.OnData(bytes.NewReader(data)); err == nil {
		t.Fatal("OnData() succeeded after Pause write failed")
	}
	select {
	case deadline := <-called:
		if deadline.IsZero() {
			t.Fatal("Pause write used an unbounded deadline")
		}
	case <-time.After(time.Second):
		t.Fatal("Pause write did not complete; read buffer lock may be held")
	}
}

func TestConnectionWriteDeadlineDoesNotCloseSuccessfulWrite(t *testing.T) {
	s := setupDummySession(t, 0)
	s.conn = &fakeWSConn{
		writeMessageCallback: func(int, time.Time, []byte) error {
			return nil
		},
	}
	conn := newConnection(getDummyConnectionID(), s, "test", "test")
	s.addConnection(conn.connID, conn)

	if err := conn.SetWriteDeadline(time.Now().Add(50 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write([]byte("test")); err != nil {
		t.Fatal(err)
	}

	time.Sleep(150 * time.Millisecond)
	if err := conn.Err(); err != nil {
		t.Fatalf("successful write closed the connection: %v", err)
	}
	if got := s.getConnection(conn.connID); got != conn {
		t.Fatal("successful write removed the connection after its deadline")
	}
}

func clientMetricValue(t *testing.T, name, clientKey string) float64 {
	t.Helper()
	rec := httptest.NewRecorder()
	promhttp.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	prefix := name + `{clientkey="` + clientKey + `"} `
	for _, line := range strings.Split(rec.Body.String(), "\n") {
		if strings.HasPrefix(line, prefix) {
			v, err := strconv.ParseFloat(strings.TrimSpace(strings.TrimPrefix(line, prefix)), 64)
			if err != nil {
				t.Fatal(err)
			}
			return v
		}
	}
	t.Fatalf("metric %s for %s not found", name, clientKey)
	return 0
}

func TestConnectionByteMetricsCountPayloadOnly(t *testing.T) {
	metrics.Register()
	key := "byte-metrics-client"
	s := setupDummySession(t, 0)
	s.clientKey = key
	s.conn = &fakeWSConn{
		writeMessageCallback: func(int, time.Time, []byte) error { return nil },
	}
	conn := newConnection(getDummyConnectionID(), s, "test", "test")
	payload := []byte("hello-tunnel-metrics")
	const txName = "session_server_total_transmit_bytes"
	const rxName = "session_server_total_receive_bytes"
	metrics.TotalTransmitBytesOnWS.WithLabelValues(key)
	metrics.TotalReceiveBytesOnWS.WithLabelValues(key)
	beforeTx, beforeRx := clientMetricValue(t, txName, key), clientMetricValue(t, rxName, key)

	if n, err := conn.Write(payload); err != nil || n != len(payload) {
		t.Fatalf("Write() = (%d, %v), want (%d, nil)", n, err, len(payload))
	}
	if err := conn.OnData(bytes.NewReader(payload)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len(payload))
	if n, err := conn.Read(buf); err != nil || n != len(payload) {
		t.Fatalf("Read() = (%d, %v), want (%d, nil)", n, err, len(payload))
	}
	if got := clientMetricValue(t, txName, key) - beforeTx; got != float64(len(payload)) {
		t.Fatalf("transmit bytes = %v, want %d (payload only)", got, len(payload))
	}
	if got := clientMetricValue(t, rxName, key) - beforeRx; got != float64(len(payload)) {
		t.Fatalf("receive bytes = %v, want %d (payload only)", got, len(payload))
	}
}

func TestConnectionWriteChunksLargePayload(t *testing.T) {
	s := setupDummySession(t, 0)
	conn := newConnection(getDummyConnectionID(), s, "test", "test")
	peer := newConnection(getDummyConnectionID(), s, "test", "test")
	payload := make([]byte, maxBufferLimit+1)
	for i := range payload {
		payload[i] = byte(i % 251)
	}

	var frames [][]byte
	var parseErr error
	s.conn = &fakeWSConn{
		writeMessageCallback: func(_ int, _ time.Time, data []byte) error {
			msg, err := newServerMessage(bytes.NewReader(data))
			if err != nil {
				parseErr = err
				return err
			}
			if msg.messageType != Data {
				return nil
			}
			chunk, err := io.ReadAll(msg.body)
			if err != nil {
				parseErr = err
				return err
			}
			if msg.connID != conn.connID {
				parseErr = errors.New("unexpected connID")
				return parseErr
			}
			if len(chunk) > maxDataChunkSize {
				parseErr = errors.New("frame exceeds maxDataChunkSize")
				return parseErr
			}
			frames = append(frames, chunk)
			return nil
		},
	}

	n, err := conn.Write(payload)
	if err != nil {
		t.Fatalf("Write() error = %v", err)
	}
	if n != len(payload) {
		t.Fatalf("Write() = %d, want %d", n, len(payload))
	}
	if parseErr != nil {
		t.Fatalf("parse frame: %v", parseErr)
	}
	if len(frames) != 5 {
		t.Fatalf("frame count = %d, want 5", len(frames))
	}

	// 逐帧投递到对端 readBuffer 并同步消费，验证 4 MiB 缓冲与背压不误杀大块写入。
	got := make([]byte, len(payload))
	offset := 0
	for _, frame := range frames {
		if err := peer.OnData(bytes.NewReader(frame)); err != nil {
			t.Fatalf("OnData() error = %v", err)
		}
		if _, err := io.ReadFull(peer, got[offset:offset+len(frame)]); err != nil {
			t.Fatalf("ReadFull() error = %v", err)
		}
		offset += len(frame)
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("tunneled payload differs from written payload")
	}
}

func TestConnectionWriteChunkFailureReturnsWrittenBytes(t *testing.T) {
	s := setupDummySession(t, 0)
	conn := newConnection(getDummyConnectionID(), s, "test", "test")
	writeErr := errors.New("second chunk failed")
	frames := 0
	s.conn = &fakeWSConn{
		writeMessageCallback: func(int, time.Time, []byte) error {
			frames++
			if frames > 1 {
				return writeErr
			}
			return nil
		},
	}

	payload := make([]byte, maxDataChunkSize*2)
	n, err := conn.Write(payload)
	if !errors.Is(err, writeErr) {
		t.Fatalf("Write() error = %v, want %v", err, writeErr)
	}
	if n != maxDataChunkSize {
		t.Fatalf("Write() = %d, want %d", n, maxDataChunkSize)
	}
}

func TestConnectionWriteChunksRespectBackPressure(t *testing.T) {
	s := setupDummySession(t, 0)
	conn := newConnection(getDummyConnectionID(), s, "test", "test")
	var resumed atomic.Bool
	frames := 0
	s.conn = &fakeWSConn{
		writeMessageCallback: func(int, time.Time, []byte) error {
			frames++
			if frames == 1 {
				conn.OnPause()
				go func() {
					time.Sleep(20 * time.Millisecond)
					resumed.Store(true)
					conn.OnResume()
				}()
			} else if !resumed.Load() {
				return errors.New("chunk written before backpressure resume")
			}
			return nil
		},
	}

	payload := make([]byte, maxDataChunkSize*2)
	if n, err := conn.Write(payload); err != nil || n != len(payload) {
		t.Fatalf("Write() = (%d, %v), want (%d, nil)", n, err, len(payload))
	}
	if frames != 2 {
		t.Fatalf("frame count = %d, want 2", frames)
	}
}
