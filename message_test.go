package rdgw

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"strings"
	"testing"
	"time"
)

func TestNewServerMessage_266(t *testing.T) {
	var buf bytes.Buffer

	writeVarint := func(n int64) {
		b := make([]byte, binary.MaxVarintLen64)
		written := binary.PutVarint(b, n)
		buf.Write(b[:written])
	}

	writeVarint(1)
	writeVarint(1)
	writeVarint(int64(Connect))
	writeVarint(0)

	hostnameLen := 255
	hostname := strings.Repeat("h", hostnameLen)
	connectString := "tcp/" + hostname + ":65500"
	buf.WriteString(connectString)

	msg, err := newServerMessage(&buf)
	if err != nil {
		t.Fatalf("Expected no error, got: %v", err)
	}

	if msg.id != 1 {
		t.Errorf("Expected id 1, got: %d", msg.id)
	}
	if msg.connID != 1 {
		t.Errorf("Expected connID 1, got: %d", msg.connID)
	}
	if msg.messageType != Connect {
		t.Errorf("Expected messageType Connect (%d), got: %d", Connect, msg.messageType)
	}
	if string(msg.bytes) != connectString {
		t.Errorf("Expected msg.bytes to equal connectString bytes, got: %v", string(msg.bytes))
	}
}

func TestCloseWriteMessageRoundTrip(t *testing.T) {
	msg := newCloseWrite(42)
	if msg.messageType != Error {
		t.Fatalf("message type = %v, want Error for legacy compatibility", msg.messageType)
	}
	parsed, err := newServerMessage(bytes.NewReader(msg.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	if parsed.messageType != Error || parsed.connID != 42 || !errors.Is(parsed.Err(), ErrCloseWrite) {
		t.Fatalf("parsed = (%v, %d, %v), want (Error, 42, ErrCloseWrite)", parsed.messageType, parsed.connID, parsed.Err())
	}
}

func TestNewServerMessageRejectsOversizeConnectAddress(t *testing.T) {
	var buf bytes.Buffer
	writeVarint := func(n int64) {
		b := make([]byte, binary.MaxVarintLen64)
		written := binary.PutVarint(b, n)
		buf.Write(b[:written])
	}

	writeVarint(1)
	writeVarint(1)
	writeVarint(int64(Connect))
	writeVarint(0)
	buf.WriteString(strings.Repeat("h", maxConnectMessageBytes+1))

	if _, err := newServerMessage(&buf); err == nil {
		t.Fatal("expected oversized connect address to be rejected")
	}
}

func TestMessageWriteToErrorReturnsZeroBytes(t *testing.T) {
	msg := newMessage(1, []byte("payload"))
	wantErr := errors.New("write failed")
	n, err := msg.WriteTo(time.Now().Add(time.Second), fakeWSConn{
		writeMessageCallback: func(int, time.Time, []byte) error {
			return wantErr
		},
	})
	if !errors.Is(err, wantErr) {
		t.Fatalf("WriteTo() error = %v, want %v", err, wantErr)
	}
	if n != 0 {
		t.Fatalf("WriteTo() bytes = %d, want 0", n)
	}
}

func TestMessageBytesCachedAndHeaderBounds(t *testing.T) {
	msg := &message{
		id:          math.MinInt64,
		connID:      math.MaxInt64,
		messageType: Data,
		bytes:       []byte("payload"),
	}
	first := msg.Bytes()
	second := msg.Bytes()
	if len(first) != len(second) || &first[0] != &second[0] {
		t.Fatal("Bytes() must return the cached frame instead of re-encoding")
	}
	parsed, err := newServerMessage(bytes.NewReader(first))
	if err != nil {
		t.Fatal(err)
	}
	if parsed.id != msg.id || parsed.connID != msg.connID || parsed.messageType != Data {
		t.Fatalf("parsed header = (%d, %d, %v), want (%d, %d, %v)",
			parsed.id, parsed.connID, parsed.messageType, msg.id, msg.connID, Data)
	}
	body, err := io.ReadAll(parsed)
	if err != nil || string(body) != "payload" {
		t.Fatalf("parsed body = %q, err = %v", body, err)
	}

	// 三个 varint 取极值且无 payload 时，旧固定 24 字节上限会越界。
	extreme := &message{id: math.MinInt64, connID: math.MaxInt64, messageType: messageType(math.MaxInt64)}
	parsedExtreme, err := newServerMessage(bytes.NewReader(extreme.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	if parsedExtreme.id != extreme.id || parsedExtreme.connID != extreme.connID ||
		parsedExtreme.messageType != extreme.messageType {
		t.Fatalf("extreme parsed = (%d, %d, %d), want (%d, %d, %d)",
			parsedExtreme.id, parsedExtreme.connID, parsedExtreme.messageType,
			extreme.id, extreme.connID, extreme.messageType)
	}
}
