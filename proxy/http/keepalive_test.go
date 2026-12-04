package http

import (
	"context"
	"testing"
	"time"

	core "github.com/exclavenetwork/exclave-core/v5"
	"github.com/exclavenetwork/exclave-core/v5/common/net"
	"github.com/exclavenetwork/exclave-core/v5/common/protocol"
	"github.com/exclavenetwork/exclave-core/v5/transport/internet"
)

func TestReadIdlePingIndependentOfTCP(t *testing.T) {
	p, err := internet.NewTCPKeepalivePolicy(15, 120)
	if err != nil {
		t.Fatal(err)
	}
	instance, err := core.NewWithContext(p.WithContext(context.Background()), &core.Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer instance.Close()
	object, err := core.CreateObject(instance, &ClientConfig{Server: []*protocol.ServerEndpoint{{Address: net.NewIPOrDomain(net.LocalHostIP), Port: 443}}})
	if err != nil {
		t.Fatal(err)
	}
	c := object.(*Client)
	if c.socketTransport.ReadIdleTimeout != 4*time.Minute || c.transport.ReadIdleTimeout != 15*time.Second {
		t.Fatalf("physical and logical read-idle ping periods: %v, %v", c.socketTransport.ReadIdleTimeout, c.transport.ReadIdleTimeout)
	}
}
