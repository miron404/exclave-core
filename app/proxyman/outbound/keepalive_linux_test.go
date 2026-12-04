//go:build linux

package outbound_test

import (
	"context"
	"net"
	"strings"
	"testing"

	core "github.com/exclavenetwork/exclave-core/v5"
	vnet "github.com/exclavenetwork/exclave-core/v5/common/net"
	"github.com/exclavenetwork/exclave-core/v5/features/outbound"
	"github.com/exclavenetwork/exclave-core/v5/infra/conf/serial"
	_ "github.com/exclavenetwork/exclave-core/v5/main/distro/all"
	"github.com/exclavenetwork/exclave-core/v5/transport/internet"
	"golang.org/x/sys/unix"
)

func TestConcurrentInstanceKeepalive(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	dest := vnet.TCPDestination(vnet.LocalHostIP, vnet.Port(listener.Addr().(*net.TCPAddr).Port))
	// Build both before the parallel dials, like a VPN and a temporary URL test.
	for _, tc := range []struct {
		name           string
		idle, interval int32
	}{{"VPN", 15, 5}, {"URL test", 3600, 120}} {
		policy, err := internet.NewTCPKeepalivePolicy(tc.idle, tc.interval)
		if err != nil {
			t.Fatal(err)
		}
		cfg, err := serial.LoadJSONConfig(strings.NewReader(`{"outbounds":[{"protocol":"freedom"}]}`))
		if err != nil {
			t.Fatal(err)
		}
		instance, err := core.NewWithContext(policy.WithContext(context.Background()), cfg)
		if err != nil {
			t.Fatal(err)
		}
		if err := instance.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { instance.Close() })
		handler := instance.GetFeature(outbound.ManagerType()).(outbound.Manager).GetDefaultHandler().(internet.Dialer)
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			c, err := handler.Dial(context.Background(), dest)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			raw, err := internet.TCPConnOf(c).SyscallConn()
			if err != nil {
				t.Fatal(err)
			}
			if err := raw.Control(func(fd uintptr) {
				for opt, want := range map[int]int{unix.TCP_KEEPIDLE: int(tc.idle), unix.TCP_KEEPINTVL: int(tc.interval), unix.TCP_KEEPCNT: 3, unix.TCP_USER_TIMEOUT: 0} {
					got, err := unix.GetsockoptInt(int(fd), unix.IPPROTO_TCP, opt)
					if err != nil || got != want {
						t.Errorf("socket option %d = %d, %v; want %d", opt, got, err, want)
					}
				}
			}); err != nil {
				t.Fatal(err)
			}
		})
	}
}
