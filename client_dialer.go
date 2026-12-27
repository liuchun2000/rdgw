package rdgw

import (
	"context"
	"io"
	"net"
	"sync"
	"time"
)

func clientDial(ctx context.Context, dialer Dialer, conn *connection, message *message) {
	defer conn.Close()

	var (
		netConn net.Conn
		err     error
	)

	ctx, cancel := context.WithDeadline(ctx, time.Now().Add(time.Minute))
	if dialer == nil {
		d := net.Dialer{}
		netConn, err = d.DialContext(ctx, message.proto, message.address)
	} else {
		netConn, err = dialer(ctx, message.proto, message.address)
	}
	cancel()

	if err != nil {
		conn.tunnelClose(err)
		return
	}
	defer netConn.Close()

	pipe(conn, netConn)
}

// pipe 在隧道连接和本地目标连接之间双向转发。
// 单方向 EOF 时只关闭对端写方向（TCP 半关闭），等待另一方向自然结束；
// 任一方向出现非 EOF 错误时才中止双向。
func pipe(client *connection, server net.Conn) {
	var (
		wg       sync.WaitGroup
		mu       sync.Mutex
		closeErr error
	)
	wg.Add(2)

	abort := func(err error) {
		mu.Lock()
		if closeErr == nil {
			closeErr = err
		}
		mu.Unlock()
		client.doTunnelClose(err)
		client.backPressure.Close()
		_ = server.Close()
	}
	copyDir := func(dst, src net.Conn) {
		defer wg.Done()
		_, err := io.Copy(dst, src)
		if err != nil {
			abort(err)
			return
		}
		if err := closeWrite(dst); err != nil {
			abort(err)
		}
	}

	go copyDir(server, client)
	go copyDir(client, server)
	wg.Wait()

	mu.Lock()
	err := closeErr
	mu.Unlock()
	if err == nil {
		err = io.EOF
	}
	client.doTunnelClose(err)
	_ = server.Close()
	// Write tunnel error after no more I/O is happening, just incase messages get out of order
	client.writeErr(err)
}

// closeWrite 尽力只关闭连接的写方向；不支持半关闭的连接退化为完整关闭。
func closeWrite(conn net.Conn) error {
	if cw, ok := conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return conn.Close()
}
