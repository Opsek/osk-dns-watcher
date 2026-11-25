package fake

import "net"

// LookupHost is in a testdata folder, which the go command skips.
var LookupHost = net.LookupHost
