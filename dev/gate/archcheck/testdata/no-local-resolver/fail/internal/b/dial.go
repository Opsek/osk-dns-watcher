package b

import "net"

// Addrs is in a file named dial.go, but not in internal/httpclient.
func Addrs() ([]string, error) {
	return net.LookupHost("example.test")
}
