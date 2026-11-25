package a

import (
	"context"
	"net"
)

// Host looks a name up through the resolver of the machine in three ways.
func Host(ctx context.Context) {
	_, _ = net.LookupHost("example.test")
	_, _ = net.DefaultResolver.LookupMX(ctx, "example.test")
	_, _ = net.ResolveUDPAddr("udp", "example.test:53")
}
