package httpclient

import (
	"net"
	"testing"
)

// A test file is not linked into the tool, so it may use the resolver.
func TestLookup(t *testing.T) {
	if _, err := net.LookupHost("localhost"); err != nil {
		t.Skip(err)
	}
}
