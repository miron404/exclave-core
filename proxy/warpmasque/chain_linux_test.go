//go:build linux

package warpmasque_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	core "github.com/exclavenetwork/exclave-core/v5"
	vnet "github.com/exclavenetwork/exclave-core/v5/common/net"
	"github.com/exclavenetwork/exclave-core/v5/infra/conf/serial"
	_ "github.com/exclavenetwork/exclave-core/v5/main/distro/all"
	"github.com/exclavenetwork/exclave-core/v5/transport/internet"
	"golang.org/x/sys/unix"
)

type recordingDialer struct {
	internet.DefaultSystemDialer
	sockets chan *net.TCPConn
}

func (d *recordingDialer) Dial(ctx context.Context, src vnet.Address, dest vnet.Destination, opt *internet.SocketConfig) (net.Conn, error) {
	c, err := d.DefaultSystemDialer.Dial(ctx, src, dest, opt)
	if tcp, ok := c.(*net.TCPConn); ok {
		d.sockets <- tcp
	}
	return c, err
}

func TestPhysicalKeepaliveThroughMasque(t *testing.T) {
	d := &recordingDialer{sockets: make(chan *net.TCPConn, 16)}
	internet.UseAlternativeSystemDialer(d)
	defer internet.UseAlternativeSystemDialer(nil)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name                        string
		chain                       bool
		profile, on, idle, interval int
		sockopt                     string
	}{
		{"direct", false, 91, 1, 91, 37, ""},
		{"direct idle-only sockopt", false, 91, 1, 91, 37, `,"sockopt":{"tcpKeepAliveIdle":52}`},
		{"direct explicit interval", false, 91, 1, 91, 23, `,"sockopt":{"tcpKeepAliveInterval":23}`},
		{"direct disabled", false, -1, 0, 713, 37, ""},
		{"HTTPS chain", true, -1, 1, 713, 37, ""},
		{"HTTPS explicit timing", true, 91, 1, 52, 23, `,"sockopt":{"tcpKeepAliveIdle":52,"tcpKeepAliveInterval":23}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reached := make(chan struct{}, 1)
			endpoint := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != "CONNECT" || r.ProtoMajor != 2 || r.Header.Get("cf-connect-proto") == "" {
					http.Error(w, "expected WARP CONNECT over H2", 400)
					return
				}
				w.WriteHeader(200)
				w.(http.Flusher).Flush()
				reached <- struct{}{}
				<-r.Context().Done()
			}))
			endpoint.EnableHTTP2 = true
			endpoint.StartTLS()
			defer endpoint.Close()
			endpointAddr := endpoint.Listener.Addr().(*net.TCPAddr)
			masque := fmt.Sprintf(`{"tag":"warp","protocol":"warp-masque","settings":{"address":"127.0.0.1","port":%d,"privateKey":%q,"allowInsecure":true,"useHTTP2":true,"tcpKeepalivePeriod":%d,"localAddress":["192.0.2.2"]}`, endpointAddr.Port, base64.StdEncoding.EncodeToString(der), tc.profile)
			outbounds := masque + "}"
			if !tc.chain && tc.sockopt != "" {
				outbounds = masque + `,"streamSettings":{"network":"tcp"` + tc.sockopt + "}}"
			}
			wantPeer := endpoint.Listener.Addr()
			if tc.chain {
				proxy := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.Method != "CONNECT" || r.Host != endpointAddr.String() || r.ProtoMajor != 2 {
						http.Error(w, "unexpected destination or protocol", 400)
						return
					}
					upstream, err := net.DialTCP("tcp", nil, endpointAddr)
					if err != nil {
						http.Error(w, err.Error(), 502)
						return
					}
					defer upstream.Close()
					w.WriteHeader(200)
					w.(http.Flusher).Flush()
					go func() { _, _ = io.Copy(upstream, r.Body); _ = upstream.CloseWrite() }()
					buf := make([]byte, 16384)
					for {
						n, err := upstream.Read(buf)
						if n > 0 {
							if _, e := w.Write(buf[:n]); e != nil {
								return
							}
							w.(http.Flusher).Flush()
						}
						if err != nil {
							return
						}
					}
				}))
				proxy.EnableHTTP2 = true
				proxy.StartTLS()
				defer proxy.Close()
				wantPeer = proxy.Listener.Addr()
				outbounds = fmt.Sprintf(`%s,"proxySettings":{"tag":"outer"}},{"tag":"outer","protocol":"http","settings":{"servers":[{"address":"127.0.0.1","port":%d}]},"streamSettings":{"security":"tls","tlsSettings":{"allowInsecure":true,"alpn":["h2"]}%s}}`, masque, wantPeer.(*net.TCPAddr).Port, tc.sockopt)
			}
			cfg, err := serial.LoadJSONConfig(strings.NewReader(`{"outbounds":[` + outbounds + `]}`))
			if err != nil {
				t.Fatal(err)
			}
			policy, err := internet.NewTCPKeepalivePolicy(713, 37)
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
			defer instance.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			logical, err := core.Dial(ctx, instance, vnet.TCPDestination(vnet.ParseAddress("192.0.2.9"), 443))
			if err != nil {
				t.Fatal(err)
			}
			defer logical.Close()
			if _, err := logical.Write([]byte("test")); err != nil {
				t.Fatal(err)
			}
			select {
			case <-reached:
			case <-ctx.Done():
				t.Fatal("endpoint did not receive CONNECT")
			}
			var tcp *net.TCPConn
			select {
			case tcp = <-d.sockets:
			case <-ctx.Done():
				t.Fatal("no physical dial")
			}
			if tcp.RemoteAddr().String() != wantPeer.String() {
				t.Fatalf("dialed %v, want %v", tcp.RemoteAddr(), wantPeer)
			}
			raw, err := tcp.SyscallConn()
			if err != nil {
				t.Fatal(err)
			}
			if err := raw.Control(func(fd uintptr) {
				for _, opt := range []struct{ level, key, want int }{
					{unix.SOL_SOCKET, unix.SO_KEEPALIVE, tc.on}, {unix.IPPROTO_TCP, unix.TCP_KEEPIDLE, tc.idle}, {unix.IPPROTO_TCP, unix.TCP_KEEPINTVL, tc.interval}, {unix.IPPROTO_TCP, unix.TCP_KEEPCNT, 3}, {unix.IPPROTO_TCP, unix.TCP_USER_TIMEOUT, 30000},
				} {
					got, err := unix.GetsockoptInt(int(fd), opt.level, opt.key)
					if err != nil || got != opt.want {
						t.Errorf("socket option %d = %d, %v; want %d", opt.key, got, err, opt.want)
					}
				}
			}); err != nil {
				t.Fatal(err)
			}
		})
	}
}
