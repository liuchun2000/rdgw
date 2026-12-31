package rdgw

import (
	"bytes"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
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
