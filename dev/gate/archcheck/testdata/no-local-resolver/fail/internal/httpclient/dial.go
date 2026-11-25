package httpclient

import (
	"context"
	"net"
)

// Addrs may use the resolver of the machine in this file.
func Addrs(ctx context.Context) ([]string, error) {
	return net.DefaultResolver.LookupHost(ctx, "example.test")
}
