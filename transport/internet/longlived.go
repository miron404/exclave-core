package internet

import (
	"context"
	gonet "net"
	"time"
)

// Defaults for a TCP connection meant to sit idle for long stretches, such as
// a tunnel's single connection to its server.
const (
	// LongLivedKeepalive is the default outbound TCP idle time.
	LongLivedKeepalive = 4 * time.Minute

	// LongLivedUserTimeout is how long sent data may go unacknowledged
	// before the kernel gives the connection up. It finds a path that died
	// while idle as soon as something is sent on it, and costs nothing while
	// nothing is, since it needs no timer of its own.
	LongLivedUserTimeout = 30 * time.Second

	DefaultTCPKeepaliveInterval = 15 * time.Second
	longLivedKeepaliveCount     = 3
)

// TCPKeepalivePolicy is copied into the owning instance's context at creation.
type TCPKeepalivePolicy struct {
	idle, interval time.Duration
}

type tcpKeepaliveKey struct{}

func NewTCPKeepalivePolicy(idle, interval int32) (TCPKeepalivePolicy, error) {
	if idle < 15 || idle > 3600 || interval < 5 || interval > 120 {
		return TCPKeepalivePolicy{}, newError("outbound TCP keepalive requires idle 15–3600 s and interval 5–120 s")
	}
	return TCPKeepalivePolicy{time.Duration(idle) * time.Second, time.Duration(interval) * time.Second}, nil
}

// RetryInterval resolves the retry field for a protocol that supplies its own
// idle time. A negative sockopt leaves the physical socket interval alone.
func (p TCPKeepalivePolicy) RetryInterval(opt *SocketConfig) time.Duration {
	if interval := opt.GetTcpKeepAliveInterval(); interval != 0 {
		return time.Duration(interval) * time.Second
	}
	return p.interval
}

func (p TCPKeepalivePolicy) WithContext(ctx context.Context) context.Context {
	return context.WithValue(ctx, tcpKeepaliveKey{}, p)
}

func TCPKeepaliveFromContext(ctx context.Context) TCPKeepalivePolicy {
	if p, ok := ctx.Value(tcpKeepaliveKey{}).(TCPKeepalivePolicy); ok && p.idle != 0 {
		return p
	}
	return TCPKeepalivePolicy{LongLivedKeepalive, DefaultTCPKeepaliveInterval}
}

// TCPConnOf digs the socket out of the wrappers the dialer and the security
// layers put around it, or returns nil when there is none, as for a
// connection through another outbound.
func TCPConnOf(conn gonet.Conn) *gonet.TCPConn {
	for conn != nil {
		switch c := conn.(type) {
		case *gonet.TCPConn:
			return c
		case *StatCouterConnection:
			conn = c.Connection
		case *trackedConn:
			conn = c.Conn
		case interface{ NetConn() gonet.Conn }:
			conn = c.NetConn()
		default:
			return nil
		}
	}
	return nil
}

// TuneLongLivedTCP sets how a long lived connection is kept and given up: a
// keepalive probe after keepalive of idling, none if it is zero, and the
// connection given up once sent data goes unacknowledged for userTimeout. It
// reports whether there was a socket to tune.
func TuneLongLivedTCP(conn gonet.Conn, keepalive, userTimeout time.Duration) (bool, error) {
	return TuneTCPKeepalive(conn, keepalive, DefaultTCPKeepaliveInterval, userTimeout)
}

// TuneTCPKeepalive applies a protocol-specific policy if the stream owns a
// TCP socket. A zero idle disables keepalive, including when a timeout is set.
func TuneTCPKeepalive(conn gonet.Conn, keepalive, interval, userTimeout time.Duration) (bool, error) {
	tcpConn := TCPConnOf(conn)
	if tcpConn == nil {
		return false, nil
	}
	var err error
	if keepalive > 0 {
		err = tcpConn.SetKeepAliveConfig(gonet.KeepAliveConfig{
			Enable:   true,
			Idle:     keepalive,
			Interval: interval,
			Count:    longLivedKeepaliveCount,
		})
	} else {
		err = tcpConn.SetKeepAlive(false)
	}
	if err != nil {
		return true, err
	}
	if userTimeout > 0 {
		err = setTCPUserTimeout(tcpConn, userTimeout)
	}
	return true, err
}

// quietenIdleTCP gives a freshly dialed socket the long lived keepalive
// unless its outbound configured one. Go turns keepalive on for every socket
// it dials or wraps, at 15 seconds of idling, and both the core's dialer and
// the VPN's protected one take that default. A probe on a socket that sits
// idle is a radio wakeup, and through a VPN every connection an app keeps
// idle is one of these sockets, probed although the app never asked for it.
func quietenIdleTCP(ctx context.Context, conn gonet.Conn, sockopt *SocketConfig) error {
	if sockopt != nil && (sockopt.TcpKeepAliveIdle != 0 || sockopt.TcpKeepAliveInterval != 0) {
		return nil
	}
	tcpConn, ok := conn.(*gonet.TCPConn)
	if !ok {
		return nil
	}
	policy := TCPKeepaliveFromContext(ctx)
	return tcpConn.SetKeepAliveConfig(gonet.KeepAliveConfig{
		Enable:   true,
		Idle:     policy.idle,
		Interval: policy.interval,
		Count:    longLivedKeepaliveCount,
	})
}

// TuneHTTPProxySocket retains the dialer's keepalive state and timing. The
// HTTP proxy has its own probe budget and timeout for unacknowledged data.
func TuneHTTPProxySocket(conn gonet.Conn) (bool, error) {
	tcp := TCPConnOf(conn)
	if tcp == nil {
		return false, nil
	}
	return true, tuneHTTPProxySocket(tcp)
}
