package a

import n "net"

// Resolver is a resolver of its own, which asks the same servers.
var Resolver = &n.Resolver{PreferGo: true}
