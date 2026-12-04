//go:build linux

package internet

import (
	gonet "net"
	"time"

	"golang.org/x/sys/unix"
)

func setTCPUserTimeout(conn *gonet.TCPConn, timeout time.Duration) error {
	return setTCPOption(conn, unix.TCP_USER_TIMEOUT, int(timeout.Milliseconds()))
}

func tuneHTTPProxySocket(conn *gonet.TCPConn) error {
	if err := setTCPOption(conn, unix.TCP_KEEPCNT, longLivedKeepaliveCount); err != nil {
		return err
	}
	return setTCPUserTimeout(conn, LongLivedUserTimeout)
}

func setTCPOption(conn *gonet.TCPConn, option, value int) error {
	raw, err := conn.SyscallConn()
	if err != nil {
		return err
	}
	var sockErr error
	if err := raw.Control(func(fd uintptr) {
		sockErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, option, value)
	}); err != nil {
		return err
	}
	return sockErr
}
