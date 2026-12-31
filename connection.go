package rdgw

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"time"

	"github.com/liuchun2000/rdgw/metrics"
	"github.com/sirupsen/logrus"
)

type connection struct {
	err           error
	errMu         sync.Mutex
	writeDeadline time.Time
	deadlineMu    sync.Mutex
	backPressure  *backPressure
	buffer        *readBuffer
	addr          addr
	session       *Session
	connID        int64
}

func newConnection(connID int64, session *Session, proto, address string) *connection {
	c := &connection{
		addr: addr{
			proto:   proto,
			address: address,
		},
		connID:  connID,
		session: session,
	}
	c.backPressure = newBackPressure(c)
	c.buffer = newReadBuffer(connID, c.backPressure)
	metrics.IncSMTotalAddConnectionsForWS(session.clientKey, proto, address)
	metrics.IncSMActiveConnections(session.clientKey, proto, address)
	return c
}

func (c *connection) tunnelClose(err error) {
	c.writeErr(err)
	c.doTunnelClose(err)
}

func (c *connection) doTunnelClose(err error) {
	c.errMu.Lock()
	defer c.errMu.Unlock()

	if c.err != nil {
		return
	}

	metrics.IncSMTotalRemoveConnectionsForWS(c.session.clientKey, c.addr.Network(), c.addr.String())
	metrics.DecSMActiveConnections(c.session.clientKey, c.addr.Network(), c.addr.String())
	if err == nil {
		err = io.ErrClosedPipe
	}

	c.buffer.Close(err)
	c.err = err
}

func (c *connection) OnData(r io.Reader) error {
	if PrintTunnelData {
		defer func() {
			logrus.Debugf("ONDATA  [%d] %s", c.connID, c.buffer.Status())
		}()
	}
	return c.buffer.Offer(r)
}

func (c *connection) Close() error {
	c.session.closeConnection(c.connID, io.EOF)
	c.backPressure.Close()
	return nil
}

func (c *connection) Read(b []byte) (int, error) {
	n, err := c.buffer.Read(b)
	metrics.AddSMTotalReceiveBytesOnWS(c.session.clientKey, float64(n))
	if PrintTunnelData {
		logrus.Debugf("READ    [%d] %s %d %v", c.connID, c.buffer.Status(), n, err)
	}
	return n, err
}

func (c *connection) Write(b []byte) (int, error) {
	if err := c.Err(); err != nil {
		if !errors.Is(err, io.ErrClosedPipe) {
			err = errors.Join(io.ErrClosedPipe, err)
		}
		return 0, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	writeDeadline := c.GetWriteDeadline()
	if !writeDeadline.IsZero() {
		ctx, cancel = context.WithDeadline(ctx, writeDeadline)
		defer cancel()
		go func(ctx context.Context) {
			<-ctx.Done()
			if ctx.Err() == context.DeadlineExceeded {
				c.Close()
			}
		}(ctx)
	}

	c.backPressure.Wait(cancel)
	msg := newMessage(c.connID, b)
	n, err := c.session.writeMessage(writeDeadline, msg)
	metrics.AddSMTotalTransmitBytesOnWS(c.session.clientKey, float64(n))
	return n, err
}

func (c *connection) OnPause() {
	c.backPressure.OnPause()
}

func (c *connection) OnResume() {
	c.backPressure.OnResume()
}

// CloseWrite informs the peer that this end will not send more data while the
// reverse direction remains usable. It does not remove the connection.
func (c *connection) CloseWrite() error {
	if err := c.Err(); err != nil {
		return err
	}
	msg := newCloseWrite(c.connID)
	_, err := c.session.writeMessage(c.controlWriteDeadline(), msg)
	if err != nil && c.session.conn != nil {
		_ = c.session.conn.Close()
	}
	return err
}

// onCloseWrite is called when the peer half-closed its write side.
func (c *connection) onCloseWrite() {
	c.buffer.Close(io.EOF)
}

func (c *connection) Pause() error {
	msg := newPause(c.connID)
	_, err := c.session.writeMessage(c.controlWriteDeadline(), msg)
	if err != nil && c.session.conn != nil {
		_ = c.session.conn.Close()
	}
	return err
}

func (c *connection) Resume() error {
	msg := newResume(c.connID)
	_, err := c.session.writeMessage(c.controlWriteDeadline(), msg)
	if err != nil && c.session.conn != nil {
		_ = c.session.conn.Close()
	}
	return err
}

func (c *connection) controlWriteDeadline() time.Time {
	deadline := c.GetWriteDeadline()
	limit := time.Now().Add(SessionNotifyTimeout)
	if deadline.IsZero() || deadline.After(limit) {
		return limit
	}
	return deadline
}

func (c *connection) writeErr(err error) {
	if err != nil {
		msg := newErrorMessage(c.connID, err)
		metrics.AddSMTotalTransmitErrorBytesOnWS(c.session.clientKey, float64(len(msg.bytes)))
		deadline := time.Now().Add(SendErrorTimeout)
		if _, err2 := c.session.writeMessage(deadline, msg); err2 != nil {
			logrus.Warnf("[%d] encountered error %q while writing error %q to close remotedialer", c.connID, err2, err)
		}
	}
}

func (c *connection) LocalAddr() net.Addr {
	return c.addr
}

func (c *connection) RemoteAddr() net.Addr {
	return c.addr
}

func (c *connection) SetDeadline(t time.Time) error {
	if err := c.SetReadDeadline(t); err != nil {
		return err
	}
	return c.SetWriteDeadline(t)
}

func (c *connection) SetReadDeadline(t time.Time) error {
	c.buffer.SetDeadline(t)
	return nil
}

func (c *connection) SetWriteDeadline(t time.Time) error {
	c.deadlineMu.Lock()
	defer c.deadlineMu.Unlock()
	c.writeDeadline = t
	return nil
}

func (c *connection) GetWriteDeadline() time.Time {
	c.deadlineMu.Lock()
	defer c.deadlineMu.Unlock()
	return c.writeDeadline
}

func (c *connection) Err() error {
	c.errMu.Lock()
	defer c.errMu.Unlock()
	return c.err
}

type addr struct {
	proto   string
	address string
}

func (a addr) Network() string {
	return a.proto
}

func (a addr) String() string {
	return a.address
}
