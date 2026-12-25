package rdgw

import (
	"bytes"
	"errors"
	"sync"
	"testing"
	"time"
)

func TestReadBufferOfferRejectsOversizeMessage(t *testing.T) {
	r := newReadBuffer(1, nil)
	data := bytes.Repeat([]byte("x"), maxBufferLimit+1)

	err := r.Offer(bytes.NewReader(data))
	if !errors.Is(err, errReadBufferLimit) {
		t.Fatalf("Offer() error = %v, want %v", err, errReadBufferLimit)
	}
	if got, want := r.buf.Len(), maxBufferLimit; got != want {
		t.Fatalf("buffer length = %d, want %d", got, want)
	}
}

// 验证读缓冲触发的 Pause/Resume 控制消息严格配对，且发送期间不持有 readBuffer 锁；
// 避免 Pause 晚于 Resume 发出导致写端永久暂停或读缓冲超限。
func TestReadBufferPauseResumeOrdering(t *testing.T) {
	s := setupDummySession(t, 0)
	conn := newConnection(1, s, "test", "test")

	var mu sync.Mutex
	var controls []messageType
	s.conn = &fakeWSConn{
		writeMessageCallback: func(_ int, _ time.Time, data []byte) error {
			msg, err := newServerMessage(bytes.NewReader(data))
			if err != nil {
				return err
			}
			if msg.messageType == Pause || msg.messageType == Resume {
				mu.Lock()
				controls = append(controls, msg.messageType)
				mu.Unlock()
				// 控制消息写入期间不能持有 readBuffer 锁，否则并发读写会死锁。
				_ = conn.buffer.Status()
			}
			return nil
		},
	}

	r := conn.buffer
	writeChunk := bytes.Repeat([]byte("x"), 32*1024)
	readBuf := make([]byte, 64*1024)
	const rounds = 10
	writeCount := (MaxBuffer + 64*1024) / len(writeChunk)
	readCount := (MaxBuffer + 64*1024) / len(readBuf)

	for round := 0; round < rounds; round++ {
		for i := 0; i < writeCount; i++ {
			if err := r.Offer(bytes.NewReader(writeChunk)); err != nil {
				t.Fatalf("Offer() error = %v", err)
			}
		}
		for i := 0; i < readCount; i++ {
			if _, err := r.Read(readBuf); err != nil {
				t.Fatalf("Read() error = %v", err)
			}
		}
	}

	mu.Lock()
	defer mu.Unlock()
	if len(controls) == 0 {
		t.Fatal("expected Pause/Resume control messages")
	}
	for i, mt := range controls {
		want := Pause
		if i%2 == 1 {
			want = Resume
		}
		if mt != want {
			t.Fatalf("control message %d = %v, want %v (sequence: %v)", i, mt, want, controls)
		}
	}
	if len(controls)%2 != 0 {
		t.Fatalf("unterminated Pause in control sequence: %v", controls)
	}
}

func TestReadBufferSetDeadlineWakesBlockedRead(t *testing.T) {
	r := newReadBuffer(1, nil)
	result := make(chan error, 1)
	go func() {
		_, err := r.Read(make([]byte, 1))
		result <- err
	}()

	deadline := time.Now().Add(time.Second)
	r.SetDeadline(deadline)
	select {
	case err := <-result:
		if err == nil || err.Error() != "deadline exceeded" {
			t.Fatalf("Read() error = %v, want deadline exceeded", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Read() did not wake at the read deadline")
	}
}
