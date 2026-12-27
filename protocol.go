package rdgw

import (
	"net/http"
	"strconv"
)

// ProtocolVersionHeader 用于客户端与服务端在 WebSocket 握手阶段协商协议版本；
// 缺少该头表示对端只支持 protocolVersionLegacy（同步上游 PR #361）。
const ProtocolVersionHeader = "X-Remotedialer-Protocol-Version"

const (
	protocolVersionLegacy = 1
	// protocolVersionSyncTop 支持 SyncConnectionsTop 消息类型
	protocolVersionSyncTop = 2

	latestProtocolVersion = protocolVersionSyncTop
)

// clientProtocolVersion / serverProtocolVersion 为变量以便测试模拟旧版客户端或服务端。
var (
	clientProtocolVersion = latestProtocolVersion
	serverProtocolVersion = latestProtocolVersion
)

// protocolVersionFromHeader 从握手头读取协议版本，缺失或非法时按 legacy 处理。
func protocolVersionFromHeader(headers http.Header) int {
	version, err := strconv.Atoi(headers.Get(ProtocolVersionHeader))
	if err != nil || version < protocolVersionLegacy {
		return protocolVersionLegacy
	}
	return version
}

// negotiateProtocolVersion 返回两端都支持的最高版本。
func negotiateProtocolVersion(local, remote int) int {
	if remote < local {
		return remote
	}
	return local
}

// withProtocolVersion 返回携带协议版本头的新 Header；legacy 版本不发送头，保持与旧版兼容。
func withProtocolVersion(headers http.Header, version int) http.Header {
	if version <= protocolVersionLegacy {
		return headers
	}
	result := headers.Clone()
	if result == nil {
		result = http.Header{}
	}
	result.Set(ProtocolVersionHeader, strconv.Itoa(version))
	return result
}
