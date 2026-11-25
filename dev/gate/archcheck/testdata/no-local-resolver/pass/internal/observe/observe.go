package observe

import "net"

type servers map[string]string

func (s servers) Lookup(zone string) string { return s[zone] }

// Server uses a method of its own named Lookup, and a name of net that looks
// nothing up.
func Server() string {
	return net.JoinHostPort(servers{}.Lookup("example.test"), "53")
}
