package metrics

import (
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
)

// connectionAddrLabelLimit 限制连接类指标中不同 (clientkey, proto, addr) 组合的数量。
// addr 来自调用方请求的目标地址，若原样作为标签会让时间序列基数随目标数量无界增长。
const (
	defaultConnectionAddrLabelLimit = 4096
	connectionAddrOverflowLabel     = "__other__"
)

type connectionAddrKey struct {
	clientKey, proto, addr string
}

var connectionAddrLabelState = struct {
	sync.Mutex
	admitted map[connectionAddrKey]struct{}
	limit    int
}{
	admitted: make(map[connectionAddrKey]struct{}),
	limit:    defaultConnectionAddrLabelLimit,
}

// connectionAddrLabel 对已准入的地址返回原 addr，超出上限的地址统一折叠到溢出桶。
// 准入表在进程生命周期内只增不减：CounterVec 不会删除已创建的序列，
// 若释放后重新准入新地址，累计计数器的序列数仍会无界增长。
func connectionAddrLabel(clientKey, proto, addr string) string {
	state := &connectionAddrLabelState
	state.Lock()
	defer state.Unlock()
	key := connectionAddrKey{clientKey: clientKey, proto: proto, addr: addr}
	if _, ok := state.admitted[key]; ok {
		return addr
	}
	if len(state.admitted) >= state.limit {
		return connectionAddrOverflowLabel
	}
	state.admitted[key] = struct{}{}
	return addr
}

var longDurationBuckets = []float64{0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30, 60, 300, 900}

var (
	ActiveWebsocketSessions = prometheus.NewGaugeVec(
		prometheus.GaugeOpts{
			Subsystem: "session_server",
			Name:      "active_websocket_sessions",
			Help:      "Current number of active websocket sessions",
		},
		[]string{"clientkey", "peer"},
	)

	ActiveConnections = prometheus.NewGaugeVec(
		prometheus.GaugeOpts{
			Subsystem: "session_server",
			Name:      "active_connections",
			Help:      "Current number of active tunneled connections",
		},
		[]string{"clientkey", "proto", "addr"},
	)

	ProxyHTTPActiveRequests = prometheus.NewGauge(
		prometheus.GaugeOpts{
			Subsystem: "session_server",
			Name:      "proxy_http_active_requests",
			Help:      "Current number of active HTTP/WebSocket proxy requests",
		},
	)
	ProxyHTTPLimit = prometheus.NewGauge(
		prometheus.GaugeOpts{
			Subsystem: "session_server",
			Name:      "proxy_http_limit",
			Help:      "Configured maximum concurrent HTTP/WebSocket proxy requests (0 means unlimited)",
		},
	)
	ProxyHTTPRequests = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Subsystem: "session_server",
			Name:      "total_proxy_http_requests",
			Help:      "Total HTTP/WebSocket proxy requests classified by scheme and outcome",
		},
		[]string{"scheme", "outcome"},
	)
	ProxyHTTPRequestDuration = prometheus.NewHistogramVec(
		prometheus.HistogramOpts{
			Subsystem: "session_server",
			Name:      "proxy_http_request_duration_seconds",
			Help:      "HTTP/WebSocket proxy request duration in seconds",
			Buckets:   prometheus.DefBuckets,
		},
		[]string{"scheme", "outcome"},
	)

	ProxySOCKS5ActiveConnections = prometheus.NewGauge(
		prometheus.GaugeOpts{
			Subsystem: "session_server",
			Name:      "proxy_socks5_active_connections",
			Help:      "Current number of active SOCKS5 connections holding a concurrency slot",
		},
	)
	ProxySOCKS5Limit = prometheus.NewGauge(
		prometheus.GaugeOpts{
			Subsystem: "session_server",
			Name:      "proxy_socks5_limit",
			Help:      "Configured maximum concurrent SOCKS5 connections (0 means unlimited)",
		},
	)
	ProxySOCKS5Connections = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Subsystem: "session_server",
			Name:      "total_proxy_socks5_connections",
			Help:      "Total SOCKS5 connection attempts classified by result",
		},
		[]string{"result"},
	)
	ProxySOCKS5HandshakeDuration = prometheus.NewHistogramVec(
		prometheus.HistogramOpts{
			Subsystem: "session_server",
			Name:      "proxy_socks5_handshake_duration_seconds",
			Help:      "SOCKS5 handshake and CONNECT setup duration in seconds",
			Buckets:   longDurationBuckets,
		},
		[]string{"result"},
	)
	ProxySOCKS5SessionDuration = prometheus.NewHistogram(
		prometheus.HistogramOpts{
			Subsystem: "session_server",
			Name:      "proxy_socks5_session_duration_seconds",
			Help:      "Established SOCKS5 connection lifetime in seconds",
			Buckets:   longDurationBuckets,
		},
	)
)

func peerLabel(peer bool) string {
	if peer {
		return "true"
	}
	return "false"
}

func IncSMActiveWS(clientKey string, peer bool) {
	if prometheusMetrics.Load() {
		ActiveWebsocketSessions.With(prometheus.Labels{
			"clientkey": clientKey,
			"peer":      peerLabel(peer),
		}).Inc()
	}
}

func DecSMActiveWS(clientKey string, peer bool) {
	if prometheusMetrics.Load() {
		ActiveWebsocketSessions.With(prometheus.Labels{
			"clientkey": clientKey,
			"peer":      peerLabel(peer),
		}).Dec()
	}
}

func IncSMActiveConnections(clientKey, proto, addr string) {
	if prometheusMetrics.Load() {
		ActiveConnections.With(prometheus.Labels{
			"clientkey": clientKey,
			"proto":     proto,
			"addr":      connectionAddrLabel(clientKey, proto, addr),
		}).Inc()
	}
}

func DecSMActiveConnections(clientKey, proto, addr string) {
	if prometheusMetrics.Load() {
		ActiveConnections.With(prometheus.Labels{
			"clientkey": clientKey,
			"proto":     proto,
			"addr":      connectionAddrLabel(clientKey, proto, addr),
		}).Dec()
	}
}

func SetProxyHTTPLimit(limit int) {
	if prometheusMetrics.Load() {
		ProxyHTTPLimit.Set(float64(limit))
	}
}

func IncProxyHTTPActiveRequests() {
	if prometheusMetrics.Load() {
		ProxyHTTPActiveRequests.Inc()
	}
}

func DecProxyHTTPActiveRequests() {
	if prometheusMetrics.Load() {
		ProxyHTTPActiveRequests.Dec()
	}
}

func ObserveProxyHTTPRequest(scheme, outcome string, duration time.Duration) {
	if !prometheusMetrics.Load() {
		return
	}
	labels := prometheus.Labels{"scheme": scheme, "outcome": outcome}
	ProxyHTTPRequests.With(labels).Inc()
	ProxyHTTPRequestDuration.With(labels).Observe(duration.Seconds())
}

func SetProxySOCKS5Limit(limit int) {
	if prometheusMetrics.Load() {
		ProxySOCKS5Limit.Set(float64(limit))
	}
}

func IncProxySOCKS5ActiveConnections() {
	if prometheusMetrics.Load() {
		ProxySOCKS5ActiveConnections.Inc()
	}
}

func DecProxySOCKS5ActiveConnections() {
	if prometheusMetrics.Load() {
		ProxySOCKS5ActiveConnections.Dec()
	}
}

func IncProxySOCKS5Connections(result string) {
	if prometheusMetrics.Load() {
		ProxySOCKS5Connections.With(prometheus.Labels{"result": result}).Inc()
	}
}

func ObserveProxySOCKS5Handshake(result string, duration time.Duration) {
	if prometheusMetrics.Load() {
		ProxySOCKS5HandshakeDuration.With(prometheus.Labels{"result": result}).Observe(duration.Seconds())
	}
}

func ObserveProxySOCKS5Session(duration time.Duration) {
	if prometheusMetrics.Load() {
		ProxySOCKS5SessionDuration.Observe(duration.Seconds())
	}
}
