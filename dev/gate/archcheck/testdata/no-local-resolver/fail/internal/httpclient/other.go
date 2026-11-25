package httpclient

import (
	"context"
	"net"
)

// Other may not, though it is in the same package.
func Other(ctx context.Context) ([]string, error) {
	return net.DefaultResolver.LookupHost(ctx, "example.test")
}
