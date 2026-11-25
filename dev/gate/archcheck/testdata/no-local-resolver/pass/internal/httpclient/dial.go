package httpclient

import (
	"context"
	"net"
)

// Addrs looks a host up through the resolver of the machine, which only this
// file may do.
func Addrs(ctx context.Context) ([]string, error) {
	r := &net.Resolver{}
	if _, err := r.LookupHost(ctx, "example.test"); err != nil {
		return nil, err
	}
	return net.DefaultResolver.LookupHost(ctx, "example.test")
}
