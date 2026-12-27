package rdgw

import "time"

const (
	PingWaitDuration  = 60 * time.Second
	PingWriteInterval = 5 * time.Second
	HandshakeTimeOut  = 10 * time.Second
	// SendErrorTimeout sets the maximum duration for sending an error message to close a single connection
	SendErrorTimeout = 5 * time.Second
	// SessionNotifyTimeout limits peer session add/remove control messages.
	SessionNotifyTimeout = 5 * time.Second
)

// SyncConnectionsInterval 与 SyncConnectionsTimeout 保留为变量，供测试缩短周期复现同步竞态（同步上游 PR #361）。
var (
	// SyncConnectionsInterval is the time after which the client will send the list of active connection IDs
	SyncConnectionsInterval = 60 * time.Second
	// SyncConnectionsTimeout sets the maximum duration for a SyncConnections operation
	SyncConnectionsTimeout = 60 * time.Second
)
