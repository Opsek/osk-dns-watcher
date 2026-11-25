package a

import . "net"

// Addrs looks a name up after a dot import.
func Addrs() ([]IP, error) {
	return LookupIP("example.test")
}
