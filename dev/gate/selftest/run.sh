#!/bin/sh
# Shows that the checks of the repository can fail. Each case copies the
# repository, puts one fault into the copy, runs the checks that must catch it
# and requires the line of the right check; the unchanged repository must
# pass. Run from the repository root inside the build container.
# Prints "ok <case>" or "FAIL <case>: <why>"; exits 0 only if every case
# behaved as required.
set -u

# Without -o the binary would land in the repository, which may be read-only.
# VCS stamping fails when .git belongs to another user, as on a mount.
build_archcheck() { # build_archcheck <binary>
	go build -mod=vendor -buildvcs=false -o "$1" ./dev/gate/archcheck
}

build_mutate() { # build_mutate <binary>
	go build -mod=vendor -buildvcs=false -o "$1" ./dev/gate/mutate
}

# Each run_<command> runs a check on a copy.

# From outside the copy, so that only --root can lead to it.
run_archcheck() {
	(cd "$TMP" && "$ARCHCHECK" --root "$1")
}

run_static() {
	(cd "$1" && sh dev/gate/phase/static.sh)
}

run_tests() {
	(cd "$1" && sh dev/gate/phase/tests.sh)
}

# As the tests phase of dev/gate/bin/gate runs the fuzz tests, but short.
run_fuzz() {
	(
		cd "$1" && list=$(sh dev/gate/phase/fuzz.sh) || exit
		set -- $list
		while [ $# -ge 2 ]; do
			FUZZTIME=1s sh dev/gate/phase/fuzz.sh "$1" "$2" >/dev/null || exit
			shift 2
		done
	)
}

# The planted lab tests need no lab: they run here, from the binary that the
# lab phase of dev/gate/bin/gate would run in the runner.
run_labtests() {
	(
		cd "$1" && list=$(sh dev/gate/phase/labtests.sh) || exit
		set -- $list
		while [ $# -ge 2 ]; do
			sh dev/gate/phase/labtests.sh "$1" >"$TMP/lab.test" && chmod +x "$TMP/lab.test" &&
				(cd "$1" && "$TMP/lab.test" -test.run '^TestZz') || exit
			shift 2
		done
	)
}

# Every phase script, in a container that lacks the file that marks the build
# container.
run_outside() {
	mv /etc/osk-gate /etc/osk-gate.hidden || return 2
	status=0
	for phase in "$1"/dev/gate/phase/*.sh; do
		(cd "$1" && sh "dev/gate/phase/${phase##*/}") || status=$?
	done
	mv /etc/osk-gate.hidden /etc/osk-gate || return 2
	return "$status"
}

# The mutation check runs on a small module that the faults of the mutate
# cases write to $TMP/mutfix, never on the repository. $TMP/mutwant lists text
# that the output must also hold, one fixed string for each line.
run_mutate() {
	out=$(cd "$TMP" && GOFLAGS= GOPROXY=off "$MUTATE" --root "$TMP/mutfix" \
		--list "$TMP/mutfix/gate/mutants.txt" zz 2>&1)
	rc=$?
	# A problem of the list may or may not carry the name of the check.
	out=$(printf '%s\n' "$out" | sed '/^FAIL /!s/^\(.*mutants\.txt:[0-9][0-9]*: \)/FAIL mutate: \1/')
	if [ -f "$TMP/mutwant" ]; then
		while IFS= read -r want; do
			if ! printf '%s\n' "$out" | grep -qF -- "$want"; then
				printf '%s\n' "$out" | grep -vx 'ok mutate'
				echo "FAIL mutate-output: no line holds $want"
				return 3
			fi
		done <"$TMP/mutwant"
	fi
	printf '%s\n' "$out"
	return "$rc"
}

ROOT=$(pwd)
MOD=$(sed -n 's/^module //p' go.mod)
TMP=${TMPDIR:-/tmp}/osk-dns-watcher-selftest.$$
mkdir -m 700 "$TMP" || exit 1
trap 'rm -rf "$TMP"' EXIT
trap 'exit 1' INT TERM
CLEAN=$TMP/clean
COPY=$TMP/repo
ARCHCHECK=$TMP/archcheck
MUTATE=$TMP/mutate
bad=0

if ! build_archcheck "$ARCHCHECK"; then
	echo "FAIL selftest: dev/gate/archcheck does not build"
	exit 1
fi
if ! build_mutate "$MUTATE"; then
	echo "FAIL selftest: dev/gate/mutate does not build"
	exit 1
fi
# Every case starts from this copy. Without .git, no check can depend on it.
if ! cp -R "$ROOT" "$CLEAN" || ! rm -rf "$CLEAN/.git" "$CLEAN/out" || ! mkdir "$CLEAN/out"; then
	echo "FAIL selftest: cannot copy the repository"
	exit 1
fi

fail() {
	echo "FAIL $1: $2"
	bad=1
}

# hint <output>: the first FAIL line of the output, or else its last line.
hint() {
	h=$(printf '%s\n' "$1" | grep '^FAIL' | head -n 1)
	[ -n "$h" ] || h=$(printf '%s\n' "$1" | tail -n 1)
	printf '%s' "$h"
}

# check <case> <fault> <command> <want> [<text>]
# <fault> is a command, with its arguments, that puts the fault into the copy.
# <want> is one of:
#   pass               exit 0 and no line that starts with FAIL;
#   "ok <check>"       that line: the check ran and passed;
#   "--- FAIL: <test>" a non-zero exit, that line of a Go test, and <text>
#                      in the output;
#   <check>            exit 1 and a line "FAIL <check>: <reason>" whose
#                      reason holds <text>.
check() {
	name=$1 fault=$2 cmd=$3 want=$4 text=${5:-}
	rm -rf "$COPY"
	if ! cp -R "$CLEAN" "$COPY"; then
		fail "$name" "cannot copy the repository"
		return
	fi
	if ! (cd "$COPY" && $fault); then
		fail "$name" "cannot put the fault into the copy"
		return
	fi
	out=$(run_$cmd "$COPY" 2>&1)
	rc=$?
	case $want in
	pass)
		if [ "$rc" -ne 0 ] || printf '%s\n' "$out" | grep -q '^FAIL'; then
			fail "$name" "must pass, got exit $rc: $(hint "$out")"
			return
		fi
		;;
	'ok '*)
		if ! printf '%s\n' "$out" | grep -qxF -- "$want"; then
			fail "$name" "no line \"$want\": $(hint "$out")"
			return
		fi
		;;
	'--- FAIL: '*)
		if [ "$rc" -eq 0 ] || ! printf '%s\n' "$out" | grep -q "^$want " ||
			! printf '%s\n' "$out" | grep -qF -- "$text"; then
			fail "$name" "want a failed run with \"$want\" and \"$text\", got exit $rc: $(hint "$out")"
			return
		fi
		;;
	*)
		if [ "$rc" -ne 1 ]; then
			fail "$name" "exit $rc, want 1: $(hint "$out")"
			return
		fi
		if ! printf '%s\n' "$out" | grep "^FAIL $want: " | grep -qF -- "$text"; then
			fail "$name" "no line \"FAIL $want: ...\" holds $text: $(hint "$out")"
			return
		fi
		;;
	esac
	echo "ok $name"
}

# ---- Helpers for the faults. They run in the root of the copy. ----

# put <file>: writes standard input to a new file.
put() {
	[ ! -e "$1" ] && mkdir -p "$(dirname "$1")" && cat > "$1"
}

# append <file> <line>: appends a line to a file that exists, also when its
# last line has no newline.
append() {
	[ -f "$1" ] || return 1
	[ -z "$(tail -c 1 "$1")" ] || echo >> "$1"
	printf '%s\n' "$2" >> "$1"
}

# link <folder>: the tool imports the package in the folder.
link() {
	put cmd/osk-dns-watcher/zzlink.go <<EOF
package main

import _ "$MOD/$1"
EOF
}

# listener <file>, starter <file>: a package with a listening socket, or one
# that starts an external program.
listener() {
	put "$1" <<'EOF'
package zzfault

import "net"

func Fault() error {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	return l.Close()
}
EOF
}

starter() {
	put "$1" <<'EOF'
package zzfault

import "os/exec"

func Fault() error {
	return exec.Command("true").Run()
}
EOF
}

# plain <file>: a package with nothing wrong in it.
plain() {
	put "$1" <<'EOF'
package zzfault

const Fault = 1
EOF
}

# ---- Faults for archcheck ----

none() {
	:
}

thirdparty_import() {
	put internal/zzfault/zzfault.go <<'EOF'
package zzfault

import "golang.org/x/net/dns/dnsmessage"

var Parser dnsmessage.Parser
EOF
}

thirdparty_build_tag() {
	put internal/zzfault/zzfault.go <<'EOF'
//go:build zzfault

package zzfault

import "golang.org/x/net/dns/dnsmessage"

var Parser dnsmessage.Parser
EOF
}

thirdparty_test_like_name() {
	put internal/zzfault/zzfault_test_util.go <<'EOF'
package zzfault

import "golang.org/x/net/dns/dnsmessage"

var Parser dnsmessage.Parser
EOF
}

sqlite_prefix_twin() {
	put internal/zzfault/zzfault.go <<'EOF'
package zzfault

import _ "github.com/mattn/go-sqlite3x"
EOF
}

gomod_second_require() {
	append go.mod 'require golang.org/x/net v0.30.0'
}

gomod_require_block() {
	append go.mod 'require (' &&
		append go.mod '	golang.org/x/net v0.30.0 // indirect' &&
		append go.mod ')'
}

vendor_extra_module() {
	append vendor/modules.txt '# golang.org/x/net v0.30.0' &&
		append vendor/modules.txt '## explicit; go 1.18' &&
		append vendor/modules.txt 'golang.org/x/net/dns/dnsmessage'
}

net_listen() {
	listener internal/zzfault/zzfault.go
}

net_listenconfig() {
	put internal/zzfault/zzfault.go <<'EOF'
package zzfault

import (
	"context"
	"net"
)

func Fault() error {
	var lc net.ListenConfig
	l, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	return l.Close()
}
EOF
}

net_alias_import() {
	put internal/zzfault/zzfault.go <<'EOF'
package zzfault

import n "net"

func Fault() error {
	l, err := n.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	return l.Close()
}
EOF
}

net_dot_import() {
	put internal/zzfault/zzfault.go <<'EOF'
package zzfault

import . "net"

func Fault() error {
	c, err := ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	return c.Close()
}
EOF
}

http_listenandserve() {
	put internal/zzfault/zzfault.go <<'EOF'
package zzfault

import "net/http"

func Fault() error {
	return http.ListenAndServe("127.0.0.1:8080", nil)
}
EOF
}

http_serve() {
	put internal/zzfault/zzfault.go <<'EOF'
package zzfault

import "net/http"

func Fault() error {
	return http.Serve(nil, nil)
}
EOF
}

http_server_struct() {
	put internal/zzfault/zzfault.go <<'EOF'
package zzfault

import "net/http"

func Fault() error {
	srv := &http.Server{Addr: "127.0.0.1:8080"}
	return srv.ListenAndServe()
}
EOF
}

httptest_import() {
	put internal/zzfault/zzfault.go <<'EOF'
package zzfault

import "net/http/httptest"

const Addr = httptest.DefaultRemoteAddr
EOF
}

tls_listen() {
	put internal/zzfault/zzfault.go <<'EOF'
package zzfault

import "crypto/tls"

func Fault(config *tls.Config) error {
	l, err := tls.Listen("tcp", "127.0.0.1:0", config)
	if err != nil {
		return err
	}
	return l.Close()
}
EOF
}

tls_newlistener() {
	put internal/zzfault/zzfault.go <<'EOF'
package zzfault

import (
	"crypto/tls"
	"net"
)

func Fault(inner net.Listener, config *tls.Config) net.Listener {
	return tls.NewListener(inner, config)
}
EOF
}

exec_in_main() {
	put cmd/osk-dns-watcher/zzfault.go <<'EOF'
package main

import "os/exec"

func zzfault() error {
	return exec.Command("true").Run()
}
EOF
}

exec_alias_import() {
	put internal/zzfault/zzfault.go <<'EOF'
package zzfault

import x "os/exec"

func Fault() error {
	return x.Command("true").Run()
}
EOF
}

exec_blank_import() {
	put internal/zzfault/zzfault.go <<'EOF'
package zzfault

import _ "os/exec"
EOF
}

plugin_blank_import() {
	put internal/zzfault/zzfault.go <<'EOF'
package zzfault

import _ "plugin"
EOF
}

os_startprocess() {
	put internal/zzfault/zzfault.go <<'EOF'
package zzfault

import "os"

func Fault() error {
	_, err := os.StartProcess("/bin/true", []string{"true"}, &os.ProcAttr{})
	return err
}
EOF
}

os_startprocess_dot_import() {
	put internal/zzfault/zzfault.go <<'EOF'
package zzfault

import . "os"

func Fault() error {
	_, err := StartProcess("/bin/true", []string{"true"}, &ProcAttr{})
	return err
}
EOF
}

syscall_import() {
	put internal/zzfault/zzfault.go <<'EOF'
package zzfault

import "syscall"

func Fault() int {
	return syscall.Getpid()
}
EOF
}

syscall_alias_import() {
	put internal/zzfault/zzfault.go <<'EOF'
package zzfault

import sc "syscall"

func Fault() int {
	return sc.Getpid()
}
EOF
}

syscall_blank_import() {
	put internal/zzfault/zzfault.go <<'EOF'
package zzfault

import _ "syscall"
EOF
}

syscall_dot_import() {
	put internal/zzfault/zzfault.go <<'EOF'
package zzfault

import . "syscall"

var Signal = SIGPIPE
EOF
}

# The two signals that the tool may name, and nothing else of syscall.
syscall_signals() {
	put internal/zzfault/zzfault.go <<'EOF'
package zzfault

import (
	"os/signal"
	"syscall"
)

func Quiet() {
	signal.Ignore(syscall.SIGPIPE, syscall.SIGTERM)
}
EOF
}

# The three errors by which a UDP dial says that there is no route, and no
# other error of syscall.
syscall_no_route() {
	put internal/zzfault/zzfault.go <<'EOF'
package zzfault

import (
	"errors"
	"syscall"
)

func NoRoute(err error) bool {
	return errors.Is(err, syscall.ENETUNREACH) || errors.Is(err, syscall.EADDRNOTAVAIL) || errors.Is(err, syscall.EAFNOSUPPORT)
}
EOF
}

syscall_other_error() {
	put internal/zzfault/zzfault.go <<'EOF'
package zzfault

import (
	"errors"
	"syscall"
)

func Fault(err error) bool {
	return errors.Is(err, syscall.ENETUNREACH) || errors.Is(err, syscall.ECONNREFUSED)
}
EOF
}

syscall_other_name() {
	put internal/zzfault/zzfault.go <<'EOF'
package zzfault

import (
	"os/signal"
	"syscall"
)

func Fault() error {
	signal.Ignore(syscall.SIGPIPE)
	return syscall.Kill(1, syscall.SIGTERM)
}
EOF
}

unsafe_import() {
	put internal/zzfault/zzfault.go <<'EOF'
package zzfault

import "unsafe"

var Size = unsafe.Sizeof(0)
EOF
}

unsafe_blank_import() {
	put internal/zzfault/zzfault.go <<'EOF'
package zzfault

import _ "unsafe"
EOF
}

cgo_import() {
	put internal/zzfault/zzfault.go <<'EOF'
package zzfault

// #include <unistd.h>
import "C"

func Fault() int {
	return int(C.getpid())
}
EOF
}

# The tool imports a package outside cmd/ and internal/, or in a folder that
# "go build ./..." skips, so that no check but the build sees it.

layout_gate() {
	listener dev/gate/zzfault/zzfault.go && link dev/gate/zzfault
}

layout_top_folder() {
	starter zzfault/zzfault.go && link zzfault
}

layout_underscore() {
	listener internal/_zzfault/zzfault.go && link internal/_zzfault
}

layout_testdata() {
	starter internal/store/testdata/zzfault/zzfault.go && link internal/store/testdata/zzfault
}

# other_source <extension>: a file that the go command would compile or link
# into a package of the tool.
other_source() {
	plain internal/zzfault/zzfault.go &&
		echo '// zzfault' | put "internal/zzfault/zzfault.$1" && link internal/zzfault
}

# system_name <GOOS or GOARCH>: a file that only that system builds.
system_name() {
	plain internal/zzfault/zzfault.go &&
		plain "internal/zzfault/zzfault_$1.go" && link internal/zzfault
}

build_constraint() {
	put internal/zzfault/zzfault.go <<'EOF' && link internal/zzfault
//go:build linux

package zzfault

const Fault = 1
EOF
}

# A test file is not part of the tool.
test_file_constraint() {
	put internal/store/zzfault_linux_test.go <<'EOF'
//go:build lab

package store
EOF
}

# A package that the tool does not import is not part of it.
unreached_constraint() {
	put internal/zzfault/zzfault_linux.go <<'EOF'
//go:build lab

package zzfault

const Fault = 1
EOF
}

# Import rules. Each case brings its own line and packages.

rule_direct() {
	append dev/gate/imports.txt "$MOD/internal/zzfault/a must-not-import $MOD/internal/zzfault/b" || return 1
	put internal/zzfault/b/b.go <<'EOF' || return 1
package b

const Value = 1
EOF
	put internal/zzfault/a/a.go <<EOF
package a

import "$MOD/internal/zzfault/b"

const Value = b.Value
EOF
}

rule_transitive() {
	append dev/gate/imports.txt "$MOD/internal/zzfault/a must-not-import net" || return 1
	put internal/zzfault/b/b.go <<'EOF' || return 1
package b

import "net"

func Valid(s string) bool {
	return net.ParseIP(s) != nil
}
EOF
	put internal/zzfault/a/a.go <<EOF
package a

import "$MOD/internal/zzfault/b"

func Valid(s string) bool {
	return b.Valid(s)
}
EOF
}

rule_only() {
	append dev/gate/imports.txt "only $MOD/internal/zzfault/a/... may-import $MOD/internal/zzfault/c/..." || return 1
	put internal/zzfault/c/c.go <<'EOF' || return 1
package c

const Value = 1
EOF
	put internal/zzfault/a/a.go <<EOF || return 1
package a

import "$MOD/internal/zzfault/c"

const Value = c.Value
EOF
	put internal/zzfault/b/b.go <<EOF
package b

import "$MOD/internal/zzfault/c"

const Value = c.Value
EOF
}

rule_unknown_package() {
	append dev/gate/imports.txt "$MOD/internal/zzfault/... must-not-import net"
}

# An HTTP or TLS client outside internal/httpclient, which alone may post, and
# only to the hosts it was given.
http_import() {
	put internal/zzfault/zzfault.go <<'EOF'
package zzfault

import "net/http"

var Client = http.DefaultClient
EOF
}

tls_import() {
	put internal/zzfault/zzfault.go <<'EOF'
package zzfault

import "crypto/tls"

const Version = tls.VersionTLS13
EOF
}

# The constructs of the cases above, in a test file of a package in scope.
test_file_constructs() {
	put cmd/osk-dns-watcher/zzfault_test.go <<'EOF'
package main

import (
	"crypto/tls"
	"database/sql"
	. "net"
	"net/http"
	"net/http/httptest"
	"os"
	x "os/exec"
	_ "plugin"
	sc "syscall"
	"testing"
	"unsafe"
)

func TestFault(t *testing.T) {
	l, err := Listen("tcp", "127.0.0.1:0")
	if err == nil {
		l.Close()
	}
	srv := httptest.NewServer(http.NotFoundHandler())
	srv.Close()
	_ = http.ListenAndServe
	_ = tls.NewListener
	_ = x.Command("true")
	_ = os.StartProcess
	_ = sc.Getpid()
	_ = unsafe.Sizeof(0)
	_ = sql.Drivers()
}
EOF
}

# Folders that only a test imports are not part of the tool.
test_file_imports() {
	listener dev/gate/zzfault/zzfault.go &&
		starter _zzfault/zzfault.go &&
		listener testdata/zzfault/zzfault.go &&
		put cmd/osk-dns-watcher/zzlink_test.go <<EOF
package main

import (
	_ "$MOD/_zzfault"
	_ "$MOD/dev/gate/zzfault"
	_ "$MOD/testdata/zzfault"
)
EOF
}

# DNS sockets: only internal/dnswire opens them, only its transport.go holds
# them, and only writeQuery writes to them.

# dialer <file>: a package that opens a DNS socket itself.
dialer() {
	put "$1" <<'EOF'
package zzfault

import "net"

func Fault() error {
	c, err := net.Dial("udp", "192.0.2.53:53")
	if err != nil {
		return err
	}
	return c.Close()
}
EOF
}

dialer_alias_import() {
	put internal/zzfault/zzfault.go <<'EOF'
package zzfault

import n "net"

func Fault() (n.Conn, error) {
	d := n.Dialer{}
	return d.Dial("udp", "192.0.2.53:53")
}
EOF
}

dialudp_dot_import() {
	put internal/zzfault/zzfault.go <<'EOF'
package zzfault

import . "net"

func Fault() error {
	c, err := DialUDP("udp", nil, &UDPAddr{Port: 53})
	if err != nil {
		return err
	}
	return c.Close()
}
EOF
}

tls_dial() {
	put internal/zzfault/zzfault.go <<'EOF'
package zzfault

import "crypto/tls"

func Fault() error {
	c, err := tls.Dial("tcp", "192.0.2.1:853", nil)
	if err != nil {
		return err
	}
	return c.Close()
}
EOF
}

dial_in_main() {
	put cmd/osk-dns-watcher/zzfault.go <<'EOF'
package main

import (
	"net"
	"time"
)

func zzFault() error {
	c, err := net.DialTimeout("udp", "192.0.2.53:53", time.Second)
	if err != nil {
		return err
	}
	return c.Close()
}
EOF
}

# net_dialer <file>: a file, in place of the one there if any, that dials
# through a net.Dialer, as the HTTPS client does in internal/httpclient/dial.go.
net_dialer() {
	rm -f "$1" && put "$1" <<EOF
package $(basename "$(dirname "$1")")

import "net"

func zzFault() (net.Conn, error) {
	var d net.Dialer
	return d.Dial("udp", "192.0.2.53:53")
}
EOF
}

# net_dial <file>: a file, in place of the one there if any, that dials with
# net.Dial, which no file may use.
net_dial() {
	rm -f "$1" && put "$1" <<EOF
package $(basename "$(dirname "$1")")

import "net"

func zzFault() (net.Conn, error) {
	return net.Dial("udp", "192.0.2.53:53")
}
EOF
}

dnswire_net_import() {
	put internal/dnswire/zzfault.go <<'EOF'
package dnswire

import "net"

var zzFault = net.IPv4len
EOF
}

dnswire_netip_import() {
	put internal/dnswire/zzfault.go <<'EOF'
package dnswire

import "net/netip"

var zzFault = netip.IPv6Loopback()
EOF
}

transport_write() {
	[ -f internal/dnswire/transport.go ] && cat >> internal/dnswire/transport.go <<'EOF'

func zzFault(c net.Conn, b []byte) error {
	_, err := c.Write(b)
	return err
}
EOF
}

transport_method_value() {
	[ -f internal/dnswire/transport.go ] && cat >> internal/dnswire/transport.go <<'EOF'

func zzFault(c net.Conn) func([]byte) (int, error) {
	send := c.Write
	return send
}
EOF
}

# own_dialer <file> <path>: a file that imports a package that dials for a
# protocol of its own, such as net/smtp.
own_dialer() {
	put "$1" <<EOF
package $(basename "$(dirname "$1")")

import _ "$2"
EOF
}

# resolver <file>: a file, in place of the one there if any, that looks a host
# up through the resolver of the machine, as only internal/httpclient/dial.go
# may.
resolver() {
	rm -f "$1" && put "$1" <<EOF
package $(basename "$(dirname "$1")")

import "net"

func zzFault() ([]string, error) {
	return net.LookupHost("example.test")
}
EOF
}

test_file_dials() {
	put internal/store/zzfault_test.go <<'EOF'
package store

import (
	"net"
	"testing"
)

func TestZzFault(t *testing.T) {
	c, err := net.Dial("udp", "127.0.0.1:53")
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
}
EOF
}

# The engine that asks DNS servers reaches the store neither directly nor
# through a package it imports, and reaches the network only through the codec.

observe_imports_store() {
	put internal/observe/zzfault.go <<EOF
package observe

import _ "$MOD/internal/store"
EOF
}

observe_reaches_store() {
	put internal/zzfault/zzfault.go <<EOF || return 1
package zzfault

import _ "$MOD/internal/store"
EOF
	put internal/observe/obs/zzfault.go <<EOF
package obs

import _ "$MOD/internal/zzfault"
EOF
}

observe_dials() {
	put internal/observe/zzfault.go <<'EOF'
package observe

import "net"

func zzFault() error {
	c, err := net.Dial("udp", "192.0.2.53:53")
	if err != nil {
		return err
	}
	return c.Close()
}
EOF
}

observe_test_file_uses_store() {
	put internal/observe/zzfault_test.go <<EOF
package observe

import (
	"net"
	"testing"

	"$MOD/internal/store"
)

func TestZzFault(t *testing.T) {
	_ = store.SQLiteVersion
	_ = net.Dial
}
EOF
}

# The packages that judge observations read no clock, network, file, store or
# randomness: they import only from a short list, and use no name of it that
# reads the clock, prints, or sends a query.

pure_imports_os() {
	put internal/decide/zzfault.go <<'EOF'
package decide

import "os"

func zzFault() string {
	return os.Getenv("HOME")
}
EOF
}

pure_imports_engine() {
	put internal/decide/zzfault.go <<EOF
package decide

import _ "$MOD/internal/observe"
EOF
}

# A package under internal/decide that nothing imports.
pure_sub_package() {
	put internal/decide/zzfault/zzfault.go <<'EOF'
package zzfault

import "math/rand"

func Fault() int {
	return rand.Int()
}
EOF
}

pure_reads_clock() {
	put internal/decide/zzfault.go <<'EOF'
package decide

import "time"

func zzFault() time.Time {
	return time.Now()
}
EOF
}

pure_clock_dot_import() {
	put internal/decide/zzfault.go <<'EOF'
package decide

import . "time"

func zzFault(t Time) Duration {
	return Since(t)
}
EOF
}

pure_sends_query() {
	put internal/expect/zzfault.go <<EOF
package expect

import "$MOD/internal/dnswire"

var zzFault = dnswire.Exchange
EOF
}

pure_prints() {
	put internal/decide/zzfault.go <<'EOF'
package decide

import "fmt"

func zzFault() {
	fmt.Println("zzfault")
}
EOF
}

pure_alert_imports_os() {
	put internal/alert/zzfault.go <<'EOF'
package alert

import "os"

func zzFault() string {
	return os.Getenv("HOME")
}
EOF
}

# The schedule takes every time from its caller.
pure_schedule_clock() {
	put internal/schedule/zzfault.go <<'EOF'
package schedule

import "time"

func zzFault() time.Time {
	return time.Now()
}
EOF
}

pure_test_file() {
	put internal/decide/zzfault_test.go <<'EOF'
package decide

import (
	"os"
	"testing"
	"time"
)

func TestZzFault(t *testing.T) {
	t.Log(os.Getenv("HOME"), time.Now())
}
EOF
}

# ---- Faults for the phase scripts ----
# Each one is valid Go that only its own tool rejects. The lab files sit in a
# package with ordinary files, so the untagged runs still find the package.

format_plain() {
	put internal/store/zzfault.go <<'EOF'
package store

func ZzFault(n int) int {
return n
}
EOF
}

format_lab() {
	put internal/store/zzfault_lab_test.go <<'EOF'
//go:build lab

package store

import "testing"

func TestZzFault(t *testing.T) {
t.Log("zzfault")
}
EOF
}

# model <n>: the counter of broken_model, which goes 0, 1, 2, 0, ..., with the
# invariant that it stays below n. With n = 3 it holds and TLC must pass it,
# so the failure of broken_model cannot come from how a model is planted.
model() {
	put dev/models/zzfault.tla <<EOF || return 1
---- MODULE zzfault ----
EXTENDS Naturals
VARIABLE x
Init == x = 0
Next == x' = (x + 1) % 3
Below == x < $1
====
EOF
	put dev/models/zzfault.cfg <<'EOF'
INIT Init
NEXT Next
INVARIANT Below
EOF
}

broken_model() {
	put dev/models/broken.tla <<'EOF' || return 1
---- MODULE broken ----
\* The invariant is false on purpose: the model checker must refute it.
EXTENDS Naturals
VARIABLE x
Init == x = 0
Next == x' = (x + 1) % 3
NeverTwo == x # 2
====
EOF
	put dev/models/broken.cfg <<'EOF'
INIT Init
NEXT Next
INVARIANT NeverTwo
EOF
}

vendor_extra_file() {
	plain vendor/github.com/mattn/go-sqlite3/zzfault.go
}

vendor_changed_file() {
	append vendor/github.com/mattn/go-sqlite3/doc.go '// zzfault'
}

# A sum in go.sum that the module in the image does not have.
gosum_changed() {
	sed 's/h1:mnTM0ow/h1:AAAA0ow/' go.sum > go.sum.new && mv go.sum.new go.sum &&
		! grep -q h1:mnTM0ow go.sum
}

vet_plain() {
	put internal/store/zzfault.go <<'EOF'
package store

import (
	"fmt"
	"sync"
)

func ZzFault() string {
	var mu sync.Mutex
	return fmt.Sprint(mu)
}
EOF
}

vet_lab() {
	put internal/store/zzfault_lab_test.go <<'EOF'
//go:build lab

package store

import (
	"sync"
	"testing"
)

func TestZzFault(t *testing.T) {
	var mu sync.Mutex
	t.Log(mu)
}
EOF
}

errcheck_plain() {
	put internal/store/zzfault.go <<'EOF'
package store

import "os"

func ZzFault(path string) {
	os.Remove(path)
}
EOF
}

errcheck_lab() {
	put internal/store/zzfault_lab_test.go <<'EOF'
//go:build lab

package store

import (
	"os"
	"path/filepath"
	"testing"
)

func TestZzFault(t *testing.T) {
	os.Remove(filepath.Join(t.TempDir(), "zzfault"))
}
EOF
}

# In a folder outside cmd/ and internal/ that nothing imports.
errcheck_any_folder() {
	put zzfault/zzfault.go <<'EOF'
package zzfault

import "os"

func Fault(path string) {
	os.Remove(path)
}
EOF
}

staticcheck_plain() {
	put internal/store/zzfault.go <<'EOF'
package store

func ZzFault(b bool) bool {
	if b == true {
		return true
	}
	return false
}
EOF
}

staticcheck_lab() {
	put internal/store/zzfault_lab_test.go <<'EOF'
//go:build lab

package store

func ZzFault(b bool) bool {
	if b == true {
		return true
	}
	return false
}
EOF
}

exhaustive_plain() {
	put internal/store/zzfault.go <<'EOF'
package store

type ZzColor int

const (
	ZzRed ZzColor = iota
	ZzBlue
)

func ZzName(c ZzColor) string {
	switch c {
	case ZzRed:
		return "red"
	}
	return ""
}
EOF
}

exhaustive_lab() {
	put internal/store/zzfault_lab_test.go <<'EOF'
//go:build lab

package store

import "testing"

type ZzColor int

const (
	ZzRed ZzColor = iota
	ZzBlue
)

func TestZzFault(t *testing.T) {
	switch ZzColor(len(t.Name()) % 2) {
	case ZzRed:
		t.Log("red")
	}
}
EOF
}

# constraint [<expression>]: the build constraint line of a new file, if any.
constraint() {
	[ -z "${1:-}" ] || printf '//go:build %s\n\n' "$1"
}

# racy <file> [<build constraint>]: a test that passes without -race.
racy() {
	{
		constraint "${2:-}"
		cat <<'EOF'
package store

import "testing"

func TestZzFault(t *testing.T) {
	n := 0
	done := make(chan struct{})
	go func() {
		n++
		close(done)
	}()
	n++
	<-done
	t.Log(n)
}
EOF
	} | put "$1"
}

# failing <file> <package>: a test that always fails.
failing() {
	{
		printf "package %s\n\n" "$2"
		cat <<'EOF'
import "testing"

func TestZzFault(t *testing.T) {
	t.Fatal("planted failure")
}
EOF
	} | put "$1"
}

# A test that fails when it ran before, after one run that leaves its result
# in the build cache. The test cache does not see files that a test opens
# through syscall. The test logs a new value on each self-test, or the first
# run could come from the cache of an earlier self-test.
second_run_fails() {
	put internal/store/zzfault_test.go <<EOF && go test -json -race ./internal/store >/dev/null
package store

import (
	"syscall"
	"testing"
)

func TestZzFault(t *testing.T) {
	t.Log("$(cat /proc/sys/kernel/random/uuid)")
	fd, err := syscall.Open("../../out/zzfault-ran", syscall.O_CREAT|syscall.O_EXCL|syscall.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal("this test ran before:", err)
	}
	if err := syscall.Close(fd); err != nil {
		t.Fatal(err)
	}
}
EOF
}

# fuzz_test <file> [<build constraint>]
fuzz_test() {
	{
		constraint "${2:-}"
		cat <<'EOF'
package store

import "testing"

func FuzzZzFault(f *testing.F) {
	f.Add("zzfault")
	f.Fuzz(func(t *testing.T, s string) {})
}
EOF
	} | put "$1"
}

lab_test() {
	put internal/store/zzfault_lab_test.go <<'EOF'
//go:build lab

package store

import "testing"

func TestZzFault(t *testing.T) {
	t.Log("needs no lab")
}
EOF
}

# ---- Faults for mutate ----
# The module has one function and a test of 5 and -5 only: the mutant that
# changes > to >= survives, and the one that negates the test is killed.

MUTATE_ID='zz/zz.go Positive boundary "x > 0"'

# mutate_fixture <list>: the module, with the text of the list.
mutate_fixture() {
	rm -rf "$TMP/mutfix" "$TMP/mutwant"
	mkdir -p "$TMP/mutfix/zz" "$TMP/mutfix/gate" || return 1
	printf 'module zz\n\ngo %s\n' "$(sed -n 's/^go //p' go.mod)" >"$TMP/mutfix/go.mod"
	cat >"$TMP/mutfix/zz/zz.go" <<'EOF'
package zz

func Positive(x int) bool { return x > 0 }
EOF
	cat >"$TMP/mutfix/zz/zz_test.go" <<'EOF'
package zz

import "testing"

func TestPositive(t *testing.T) {
	if !Positive(5) || Positive(-5) {
		t.Error("Positive is wrong")
	}
}
EOF
	printf '%s' "$1" >"$TMP/mutfix/gate/mutants.txt"
}

mutate_survivor() {
	mutate_fixture '' &&
		printf '%s\n' "survived $MUTATE_ID" >"$TMP/mutwant"
}

mutate_listed() {
	mutate_fixture "$MUTATE_ID equivalent: planted
"
}

mutate_stale() {
	mutate_fixture "$MUTATE_ID equivalent: planted
zz/zz.go Positive negate \"x > 0\" equivalent: planted
"
}

mutate_bad_reason() {
	mutate_fixture "$MUTATE_ID why not
"
}

mutate_baseline() {
	mutate_fixture '' &&
		cat >"$TMP/mutfix/zz/zz_test.go" <<'EOF'
package zz

import "testing"

func TestPositive(t *testing.T) {
	t.Fatal("fails without a mutant")
}
EOF
}

# The mutant of a + b on strings does not compile.
mutate_not_viable() {
	mutate_listed &&
		cat >>"$TMP/mutfix/zz/zz.go" <<'EOF'

func Join(a, b string) string { return a + b }
EOF
	cat >>"$TMP/mutfix/zz/zz_test.go" <<'EOF'

func TestJoin(t *testing.T) {
	if Join("a", "b") != "ab" {
		t.Error("Join is wrong")
	}
}
EOF
	printf '%s\n' '1 not viable' >"$TMP/mutwant"
}

# ---- Cases ----

Z=internal/zzfault/zzfault.go
L=internal/store/zzfault_lab_test.go

check arch-clean                    none                       archcheck pass
check arch-test-file-constructs     test_file_constructs       archcheck pass
check arch-test-file-imports        test_file_imports          archcheck pass

check layout-gate                   layout_gate                archcheck plain-layout "$MOD/dev/gate/zzfault,"
check layout-top-folder             layout_top_folder          archcheck plain-layout "$MOD/zzfault,"
check layout-underscore             layout_underscore          archcheck plain-layout "$MOD/internal/_zzfault,"
check layout-testdata               layout_testdata            archcheck plain-layout "$MOD/internal/store/testdata/zzfault,"
check layout-asm                    'other_source s'           archcheck plain-layout internal/zzfault/zzfault.s
check layout-asm-cpp                'other_source S'           archcheck plain-layout internal/zzfault/zzfault.S
check layout-c                      'other_source c'           archcheck plain-layout internal/zzfault/zzfault.c
check layout-c-header               'other_source h'           archcheck plain-layout internal/zzfault/zzfault.h
check layout-syso                   'other_source syso'        archcheck plain-layout internal/zzfault/zzfault.syso
check layout-goos-name              'system_name linux'        archcheck plain-layout internal/zzfault/zzfault_linux.go
check layout-goarch-name            'system_name amd64'        archcheck plain-layout internal/zzfault/zzfault_amd64.go
check layout-build-constraint       build_constraint           archcheck plain-layout "$Z:1"
check layout-test-file-constraint   test_file_constraint       archcheck pass
check layout-unreached-constraint   unreached_constraint       archcheck pass

check std-thirdparty-import         thirdparty_import          archcheck only-std-and-sqlite $Z
check std-thirdparty-build-tag      thirdparty_build_tag       archcheck only-std-and-sqlite $Z
check std-thirdparty-test-like-name thirdparty_test_like_name  archcheck only-std-and-sqlite internal/zzfault/zzfault_test_util.go
check std-sqlite-prefix-twin        sqlite_prefix_twin         archcheck only-std-and-sqlite $Z
check std-gomod-second-require      gomod_second_require       archcheck only-std-and-sqlite go.mod
check std-gomod-require-block       gomod_require_block        archcheck only-std-and-sqlite go.mod
check std-vendor-extra-module       vendor_extra_module        archcheck only-std-and-sqlite vendor/modules.txt

check listener-net-listen           net_listen                 archcheck no-listener $Z
check listener-net-listenconfig     net_listenconfig           archcheck no-listener $Z
check listener-net-alias-import     net_alias_import           archcheck no-listener $Z
check listener-net-dot-import       net_dot_import             archcheck no-listener $Z
check listener-http-listenandserve  http_listenandserve        archcheck no-listener $Z
check listener-http-serve           http_serve                 archcheck no-listener $Z
check listener-http-server-struct   http_server_struct         archcheck no-listener $Z
check listener-httptest-import      httptest_import            archcheck no-listener $Z
check listener-tls-listen           tls_listen                 archcheck no-listener $Z
check listener-tls-newlistener      tls_newlistener            archcheck no-listener $Z

check exec-in-main                  exec_in_main               archcheck no-exec cmd/osk-dns-watcher/zzfault.go
check exec-alias-import             exec_alias_import          archcheck no-exec $Z
check exec-blank-import             exec_blank_import          archcheck no-exec $Z
check exec-plugin-blank-import      plugin_blank_import        archcheck no-exec $Z
check exec-os-startprocess          os_startprocess            archcheck no-exec $Z
check exec-os-dot-import            os_startprocess_dot_import archcheck no-exec $Z

check syscall-import                syscall_import             archcheck no-exec $Z
check syscall-alias-import          syscall_alias_import       archcheck no-exec $Z
check syscall-blank-import          syscall_blank_import       archcheck no-exec $Z
check syscall-dot-import            syscall_dot_import         archcheck no-exec "$Z:3 imports syscall"
check syscall-signals               syscall_signals            archcheck 'ok no-exec'
check syscall-other-name            syscall_other_name         archcheck no-exec "$Z:10 uses syscall.Kill"
check syscall-no-route              syscall_no_route           archcheck 'ok no-exec'
check syscall-other-error           syscall_other_error        archcheck no-exec "$Z:9 uses syscall.ECONNREFUSED"
check syscall-not-under-no-listener syscall_import             archcheck 'ok no-listener'

check unsafe-import                 unsafe_import              archcheck no-unsafe $Z
check unsafe-blank-import           unsafe_blank_import        archcheck no-unsafe $Z
check unsafe-cgo-import             cgo_import                 archcheck no-unsafe $Z

check import-rules-direct           rule_direct                archcheck import-rules internal/zzfault/a/a.go
check import-rules-transitive       rule_transitive            archcheck import-rules internal/zzfault/b/b.go
check import-rules-only             rule_only                  archcheck import-rules internal/zzfault/b/b.go
check import-rules-unknown-package  rule_unknown_package       archcheck import-rules dev/gate/imports.txt:6
check http-outside-client           http_import                archcheck import-rules \
	"$Z:3 imports net/http (only $MOD/internal/httpclient/... may-import net/http/...)"
check tls-outside-client            tls_import                 archcheck import-rules \
	"$Z:3 imports crypto/tls (only $MOD/internal/httpclient/... may-import crypto/tls/...)"

D=internal/dnswire
check dns-net-dial                  "dialer $Z"                archcheck no-dns-update "$Z:6 uses net.Dial"
check dns-net-dialer-alias-import   dialer_alias_import        archcheck no-dns-update "$Z:6 uses net.Dialer"
check dns-dialudp-dot-import        dialudp_dot_import         archcheck no-dns-update "$Z:6 uses net.DialUDP"
check dns-tls-dial                  tls_dial                   archcheck no-dns-update "$Z:6 uses crypto/tls.Dial"
check dns-dial-in-main              dial_in_main               archcheck no-dns-update "cmd/osk-dns-watcher/zzfault.go:9 uses net.DialTimeout"
check dns-dial-in-dnswire-subfolder "dialer $D/zzfault/zzfault.go" archcheck no-dns-update "$D/zzfault/zzfault.go:6 uses net.Dial"
H=internal/httpclient
check dns-dialer-in-http-dial-file  "net_dialer $H/dial.go"    archcheck pass
check dns-dial-in-http-dial-file    "net_dial $H/dial.go"      archcheck no-dns-update "$H/dial.go:6 uses net.Dial"
check dns-dialer-in-http-other-file "net_dialer $H/zzfault.go" archcheck no-dns-update "$H/zzfault.go:6 uses net.Dialer"
check dns-dialer-in-other-dial-file "net_dialer internal/zzfault/dial.go" archcheck no-dns-update \
	"internal/zzfault/dial.go:6 uses net.Dialer"
check dns-net-import-in-dnswire     dnswire_net_import         archcheck no-dns-update "$D/zzfault.go:3 imports net outside $D/transport.go"
check dns-write-outside-writequery  transport_write            archcheck no-dns-update "uses Write outside writeQuery"
check dns-method-value-outside-writequery transport_method_value archcheck no-dns-update "uses Write outside writeQuery"
check dns-smtp-import               "own_dialer $Z net/smtp"   archcheck no-dns-update "$Z:3 imports net/smtp"
check dns-textproto-import          "own_dialer $Z net/textproto" archcheck no-dns-update "$Z:3 imports net/textproto"
check dns-syslog-import-in-dnswire  "own_dialer $D/zzfault.go log/syslog" archcheck no-dns-update "$D/zzfault.go:3 imports log/syslog"
check dns-jsonrpc-import            "own_dialer $Z net/rpc/jsonrpc" archcheck no-dns-update "$Z:3 imports net/rpc/jsonrpc"
check dns-test-file-dials           test_file_dials            archcheck pass
check dns-netip-in-dnswire          dnswire_netip_import       archcheck pass

check resolver-lookup               "resolver $Z"              archcheck no-local-resolver "$Z:6 uses net.LookupHost"
check resolver-in-http-dial-file    "resolver $H/dial.go"      archcheck pass
check resolver-in-http-other-file   "resolver $H/zzfault.go"   archcheck no-local-resolver "$H/zzfault.go:6 uses net.LookupHost"

O=internal/observe/zzfault.go
check observe-imports-store         observe_imports_store      archcheck import-rules "$O:3 imports $MOD/internal/store ("
check observe-reaches-store         observe_reaches_store      archcheck import-rules \
	"internal/zzfault/zzfault.go:3 imports $MOD/internal/store, reached from $MOD/internal/observe/obs ("
check observe-dials                 observe_dials              archcheck no-dns-update "$O:6 uses net.Dial"
check observe-test-file-uses-store  observe_test_file_uses_store archcheck pass

P=internal/decide/zzfault.go
check pure-imports-os               pure_imports_os            archcheck pure "$P:3 imports os"
check pure-imports-engine           pure_imports_engine        archcheck pure "$P:3 imports $MOD/internal/observe"
check pure-sub-package              pure_sub_package           archcheck pure "internal/decide/zzfault/zzfault.go:3 imports math/rand"
check pure-reads-clock              pure_reads_clock           archcheck pure "$P:6 uses time.Now"
check pure-clock-dot-import         pure_clock_dot_import      archcheck pure "$P:6 uses time.Since"
check pure-sends-query              pure_sends_query           archcheck pure \
	"internal/expect/zzfault.go:5 uses $MOD/internal/dnswire.Exchange"
check pure-prints                   pure_prints                archcheck pure "$P:6 uses fmt.Println"
check pure-alert-imports-os         pure_alert_imports_os      archcheck pure "internal/alert/zzfault.go:3 imports os"
check pure-schedule-clock           pure_schedule_clock        archcheck pure "internal/schedule/zzfault.go:6 uses time.Now"
check pure-test-file                pure_test_file             archcheck pass

check phase-clean-static            none                       static pass
check format-plain                  format_plain               static gofmt internal/store/zzfault.go
check format-lab                    format_lab                 static gofmt $L
check vendor-extra-file             vendor_extra_file          static vendor differs
check vendor-changed-file           vendor_changed_file        static vendor differs
check vendor-gosum-changed          gosum_changed              static vendor 'go mod vendor failed'
check vet-plain                     vet_plain                  static go-vet
check vet-lab                       vet_lab                    static go-vet-lab
check errcheck-plain                errcheck_plain             static errcheck
check errcheck-lab                  errcheck_lab               static errcheck-lab
check errcheck-any-folder           errcheck_any_folder        static errcheck
check staticcheck-plain             staticcheck_plain          static staticcheck
check staticcheck-lab               staticcheck_lab            static staticcheck-lab
check exhaustive-plain              exhaustive_plain           static exhaustive
check exhaustive-lab                exhaustive_lab             static exhaustive-lab
check tlc-true-invariant            'model 3'                  static 'ok tlc dev/models/zzfault.tla'
check tlc-false-invariant           broken_model               static 'tlc dev/models/broken.tla' 'TLC found a problem'

check phase-clean-tests             none                       tests pass
check race-plain                    'racy internal/store/zzfault_test.go' tests go-test-race
check tests-not-cached              second_run_fails           tests go-test-race
check test-failure-other-package    'failing internal/store/zzfault_test.go store' tests go-test-race
check test-failure-mutate           'failing dev/gate/mutate/zzfault_test.go main' tests go-test-race

check fuzz-runs                     'fuzz_test internal/store/zzfault_test.go'  fuzz pass
check fuzz-not-found                "fuzz_test $L lab"         fuzz 'fuzz internal/store FuzzZzFault'

check labtests-run                  lab_test                   labtests pass
check race-lab                      "racy $L lab"              labtests '--- FAIL: TestZzFault' 'race detected'

check mutate-survivor               mutate_survivor            mutate mutate '1 mutant survived'
check mutate-listed                 mutate_listed              mutate 'ok mutate'
check mutate-stale                  mutate_stale               mutate mutate 'no surviving mutant has this id'
check mutate-bad-reason             mutate_bad_reason          mutate mutate 'the reason must start with'
check mutate-baseline               mutate_baseline            mutate mutate 'fail without a mutant'
check mutate-not-viable             mutate_not_viable          mutate 'ok mutate'

for script in fuzz labtests static tests; do
	check "outside-container-$script" none outside build-container "dev/gate/phase/$script.sh"
done

# ---- Release files ----
# A release of the version 0.0.1, made once by build/static.sh and
# release/contents.sh as make release makes one. osk-dns-watcher can be built here only
# for this container's architecture, so the binary of the other one is a
# stand-in: an empty program built for it with cgo on, whose one dependency
# is the SQLite driver of go.mod, as a module of its own in vendor/. It has no
# C code, so it needs no C compiler of that architecture.
# dev/gate/phase/release.sh runs only the binary of its own architecture.

RELEASE_FILES=$TMP/release/0.0.1
RELEASE_COMMIT=0123456789abcdef0123456789abcdef01234567
RELEASE_NAME=ghcr.io/zz/osk-dns-watcher
DRIVER="github.com/mattn/go-sqlite3 $(sed -n 's/^require github.com\/mattn\/go-sqlite3 //p' go.mod)"
ZEROS=0000000000000000000000000000000000000000000000000000000000000000
AMD64_DIGEST=sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
ARM64_DIGEST=sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb

# The one release in the copy, whatever its version, with the image setting
# that the image lines of the cases name.
run_release() {
	(cd "$1" && OSK_IMAGE=$RELEASE_NAME sh dev/gate/phase/release.sh "$(ls out/release)")
}

# release/commit.sh, with a stand-in for git that answers from the files that
# the case wrote to zzgit/; its reason becomes a FAIL line.
run_commit() {
	(
		cd "$1" && why=$(PATH="$TMP/fakegit:$PATH" sh release/commit.sh 0.0.1 2>&1) ||
			{ echo "FAIL release-commit: $why"; exit 1; }
		echo "ok release-commit"
	)
}

# standin <file> <module>...: the empty program for the other architecture,
# with each module, "<path> <version>", as a dependency.
standin() {
	file=$1
	shift
	dir=$TMP/standin
	rm -rf "$dir" && mkdir -p "$dir" || return 1
	{
		printf 'module zz\n\ngo %s\n\n' "$(sed -n 's/^go //p' go.mod)"
		for m; do printf 'require %s\n' "$m"; done
	} >"$dir/go.mod"
	{
		printf 'package main\n\n'
		for m; do printf 'import _ "%s"\n' "${m% *}"; done
		printf '\nfunc main() {}\n'
	} >"$dir/main.go"
	for m; do
		mkdir -p "$dir/vendor/${m% *}" && printf 'package dep\n' >"$dir/vendor/${m% *}/dep.go" &&
			printf '# %s\n## explicit\n%s\n' "$m" "${m% *}" >>"$dir/vendor/modules.txt" || return 1
	done
	(cd "$dir" && CGO_ENABLED=1 GOOS=linux GOARCH=$RELEASE_OTHER go build -mod=vendor -trimpath -o "$file" .)
}

# index_json <architecture> <digest> ...: an image index as BuildKit writes
# it, with one manifest for each pair.
index_json() {
	printf '{\n  "schemaVersion": 2,\n  "mediaType": "application/vnd.oci.image.index.v1+json",\n  "manifests": ['
	sep=
	while [ $# -ge 2 ]; do
		printf '%s\n    {\n      "mediaType": "application/vnd.oci.image.manifest.v1+json",\n      "digest": "%s",\n      "size": 1303,\n      "platform": {\n        "architecture": "%s",\n        "os": "linux"\n      }\n    }' \
			"$sep" "$2" "$1"
		sep=,
		shift 2
	done
	printf '\n  ]\n}\n'
}

make_release() {
	RELEASE_ARCH=$(go env GOARCH) || return 1
	case $RELEASE_ARCH in
	amd64) RELEASE_OTHER=arm64 ;;
	*) RELEASE_OTHER=amd64 ;;
	esac
	mkdir -p "$RELEASE_FILES" "$TMP/image" "$TMP/fakegit" &&
		(cd "$CLEAN" && sh build/static.sh "$RELEASE_ARCH" 0.0.1 >/dev/null) &&
		mv "$CLEAN/out/osk-dns-watcher-linux-$RELEASE_ARCH" "$RELEASE_FILES/" &&
		standin "$RELEASE_FILES/osk-dns-watcher-linux-$RELEASE_OTHER" "$DRIVER" &&
		standin "$TMP/two-deps" "$DRIVER" "golang.org/x/zz v0.1.0" &&
		(cd "$RELEASE_FILES" && sh "$ROOT/release/contents.sh" 0.0.1 "$RELEASE_COMMIT") &&
		cp "$RELEASE_FILES"/osk-dns-watcher-linux-* "$TMP/image/" &&
		index_json amd64 "$AMD64_DIGEST" arm64 "$ARM64_DIGEST" >"$TMP/image/index.json" || return 1
	cat >"$TMP/fakegit/git" <<'EOF'
#!/bin/sh
case "$*" in
'rev-parse --verify HEAD^{commit}') cat zzgit/head ;;
'status --porcelain --untracked-files=no') cat zzgit/status ;;
'rev-parse -q --verify refs/tags/v0.0.1') [ -s zzgit/tag ] && cat zzgit/tag ;;
*) exit 128 ;;
esac
EOF
	chmod +x "$TMP/fakegit/git"
}

release_files() {
	mkdir -p out/release && cp -R "$RELEASE_FILES" out/release/
}

# sums: SHA256SUMS for the files as they are now, so that the check of the
# fault, not sha256sum -c, must catch it.
sums() {
	sha256sum osk-dns-watcher-linux-amd64 osk-dns-watcher-linux-arm64 CONTENTS >SHA256SUMS
}

# edit <sed script>: changes CONTENTS of the release in the copy, then its sums.
edit() {
	release_files && cd out/release/0.0.1 && sed "$1" CONTENTS >CONTENTS.new &&
		! cmp -s CONTENTS CONTENTS.new && mv CONTENTS.new CONTENTS && sums
}

# The first byte of an ELF file is 0x7f.
release_changed_byte() {
	release_files && printf x | dd of=out/release/0.0.1/osk-dns-watcher-linux-amd64 bs=1 conv=notrunc 2>/dev/null
}

release_wrong_sum() {
	edit "s/^\(file osk-dns-watcher-linux-amd64 [0-9]* \)[0-9a-f]*\$/\1$ZEROS/"
}

release_missing_file() {
	release_files && rm out/release/0.0.1/osk-dns-watcher-linux-arm64
}

release_extra_file() {
	release_files && echo notes >out/release/0.0.1/notes.txt
}

release_signature() {
	release_files && echo signature >out/release/0.0.1/SHA256SUMS.sig
}

release_sums_short() {
	release_files && cd out/release/0.0.1 && grep -v ' osk-dns-watcher-linux-arm64$' SHA256SUMS >SHA256SUMS.new &&
		mv SHA256SUMS.new SHA256SUMS
}

release_version_line() {
	edit 's/^version 0\.0\.1$/version 0.0.2/'
}

# Lines that no other check reads: one more at the end, one less of the
# build settings.
release_added_line() {
	edit '$a\
note this line was added'
}

release_removed_line() {
	edit '/-compiler=gc$/d'
}

# The files of 0.0.1 as the release 0.0.2: the binary prints the other version.
release_other_version() {
	release_files && mv out/release/0.0.1 out/release/0.0.2 && cd out/release/0.0.2 &&
		sed 's/^version 0\.0\.1$/version 0.0.2/' CONTENTS >CONTENTS.new &&
		mv CONTENTS.new CONTENTS && grep -qx 'version 0.0.2' CONTENTS && sums
}

# The two binaries trade names; their file lines in CONTENTS follow them.
release_swapped() {
	release_files && cd out/release/0.0.1 &&
		mv osk-dns-watcher-linux-amd64 zz && mv osk-dns-watcher-linux-arm64 osk-dns-watcher-linux-amd64 && mv zz osk-dns-watcher-linux-arm64 &&
		sed -e 's/^file osk-dns-watcher-linux-amd64 /file zz /' -e 's/^file osk-dns-watcher-linux-arm64 /file osk-dns-watcher-linux-amd64 /' \
			-e 's/^file zz /file osk-dns-watcher-linux-arm64 /' CONTENTS >CONTENTS.new &&
		mv CONTENTS.new CONTENTS && sums
}

# The stand-in with a second module, and CONTENTS made again for it.
release_second_dep() {
	release_files && cp "$TMP/two-deps" "out/release/0.0.1/osk-dns-watcher-linux-$RELEASE_OTHER" &&
		(cd out/release/0.0.1 && sh "$ROOT/release/contents.sh" 0.0.1 "$RELEASE_COMMIT")
}

# image_release [<architecture> <digest>]...: the release with image lines,
# and in out/image/ what dev/gate/bin/gate reads from such an image; the index
# lists the pairs given, or linux/amd64 and linux/arm64.
image_release() {
	release_files && cp -R "$TMP/image" out/image || return 1
	[ $# -eq 0 ] || index_json "$@" >out/image/index.json || return 1
	index=sha256:$(sha256sum <out/image/index.json | cut -d ' ' -f 1) &&
		(cd out/release/0.0.1 && sh "$ROOT/release/contents.sh" 0.0.1 "$RELEASE_COMMIT" \
			"$RELEASE_NAME" "$index" "$AMD64_DIGEST" "$ARM64_DIGEST")
}

image_amd64_differs() {
	image_release && printf x | dd of=out/image/osk-dns-watcher-linux-amd64 bs=1 conv=notrunc 2>/dev/null
}

image_arm64_differs() {
	image_release && printf x | dd of=out/image/osk-dns-watcher-linux-arm64 bs=1 conv=notrunc 2>/dev/null
}

image_third_platform() {
	image_release amd64 "$AMD64_DIGEST" arm64 "$ARM64_DIGEST" riscv64 "sha256:$ZEROS"
}

image_digest_form() {
	image_release && cd out/release/0.0.1 &&
		sed 's/^\(image-digest linux\/arm64\) .*/\1 sha256:abc/' CONTENTS >CONTENTS.new && mv CONTENTS.new CONTENTS && sums
}

image_other_name() {
	image_release && cd out/release/0.0.1 &&
		sed 's|^image .*|image ghcr.io/zz/other|' CONTENTS >CONTENTS.new && mv CONTENTS.new CONTENTS && sums
}

# The checks of a tag need OpenSSH, which this container lacks: the lab tests
# of dev/installtest/ (TestVerifyTagInCommitScript) have them.
# git_says <HEAD> <changed files> <tag v0.0.1>: what the stand-in for git
# answers.
git_says() {
	release_files && mkdir zzgit && printf '%s\n' "$1" >zzgit/head &&
		printf '%s' "$2" >zzgit/status && printf '%s' "$3" >zzgit/tag
}

commit_same() {
	git_says "$RELEASE_COMMIT" '' ''
}

commit_not_head() {
	git_says 1111111111111111111111111111111111111111 '' ''
}

commit_changed() {
	git_says "$RELEASE_COMMIT" ' M internal/store/store.go
' ''
}


make_release || fail release "cannot make the release 0.0.1 for the cases below"
check release-clean                 release_files              release pass
check release-signature             release_signature          release pass
check release-changed-byte          release_changed_byte       release release-sums 'sha256sum -c SHA256SUMS failed'
check release-sums-short            release_sums_short         release release-sums 'SHA256SUMS lists CONTENTS osk-dns-watcher-linux-amd64 ;'
check release-missing-file          release_missing_file       release release-files 'osk-dns-watcher-linux-arm64 is missing'
check release-extra-file            release_extra_file         release release-files 'do not belong to a release: notes.txt'
check release-wrong-sum             release_wrong_sum          release release-contents 'lacks the line "file osk-dns-watcher-linux-amd64 '
check release-version-line          release_version_line       release release-contents 'the one version line "version 0.0.1"'
check release-added-line            release_added_line         release release-contents 'is not what release/contents.sh makes'
check release-removed-line          release_removed_line       release release-contents 'is not what release/contents.sh makes'
check release-other-version         release_other_version      release release-version 'prints "osk-dns-watcher 0.0.1 '
check release-swapped               release_swapped            release release-arch 'osk-dns-watcher-linux-amd64 was not built with GOARCH=amd64'
check release-second-dep            release_second_dep         release release-deps 'golang.org/x/zz v0.1.0'
check release-image-same            image_release              release pass
check release-image-amd64-differs   image_amd64_differs        release release-image 'for linux/amd64 is not osk-dns-watcher-linux-amd64'
check release-image-arm64-differs   image_arm64_differs        release release-image 'for linux/arm64 is not osk-dns-watcher-linux-arm64'
check release-image-third-platform  image_third_platform       release release-image 'does not list exactly'
check release-image-digest-form     image_digest_form          release release-contents 'the image lines must be'
check release-image-other-name      image_other_name           release release-image 'names the image ghcr.io/zz/other'
check release-commit-same           commit_same                commit pass
check release-commit-not-head       commit_not_head            commit release-commit 'HEAD is 1111'
check release-commit-changed        commit_changed             commit release-commit 'tracked files have changes'
check outside-container-release     none                       outside build-container dev/gate/phase/release.sh

# ---- The scan for known vulnerabilities. It needs the network, so each case
# runs the phase with a stand-in for govulncheck that behaves as zzvuln/mode
# says. A file zzvuln/bin is scanned as a binary. ----

run_vulncheck() {
	(
		cd "$1" && set -- && [ ! -f zzvuln/bin ] || set -- zzvuln/bin
		GOVULNCHECK="$PWD/zzvuln/govulncheck" sh dev/gate/phase/vulncheck.sh "$@"
	)
}

# The plain gate must not scan: every call of the phase in dev/gate/bin/gate is
# for the argument vulncheck or for a release run, and a release run does call it.
run_vulnplain() {
	(
		cd "$1" || exit
		bad=$(grep -n 'vulncheck_phase' dev/gate/bin/gate | grep -v ':vulncheck_phase() {$' |
			grep -v 'OSK_RELEASE\|"\${1:-}" != vulncheck')
		[ -z "$bad" ] || { echo "FAIL vulncheck-plain: scans in the plain run: $bad"; exit 1; }
		grep -q 'OSK_RELEASE.*|| vulncheck_phase$' dev/gate/bin/gate ||
			{ echo "FAIL vulncheck-plain: a release run does not scan"; exit 1; }
		echo "ok vulncheck-plain"
	)
}

# vuln_case <mode> [bin]: the stand-in; the modes are clean, finding (a vulnerable
# symbol in the source), binfinding (one in the binary only), nodb (the database
# gives no time, as when it cannot be reached) and offline (the scan itself fails).
vuln_case() {
	put zzvuln/govulncheck <<'EOF' && chmod +x zzvuln/govulncheck && echo "$1" >zzvuln/mode || return 1
#!/bin/sh
mode=$(cat "$(dirname "$0")/mode")
if [ "$1" = -version ]; then
	echo "Go: go1.27.4"
	echo "Scanner: govulncheck@v0.0.0"
	echo "DB: https://vuln.go.dev"
	[ "$mode" = nodb ] || echo "DB updated: 2026-01-02 03:04:05 +0000 UTC"
	exit 0
fi
case $mode in
finding)
	echo "Vulnerability #1: GO-2026-0001"
	exit 3
	;;
offline)
	echo "govulncheck: fetching vulnerabilities: dial tcp: network is unreachable"
	exit 1
	;;
binfinding)
	case $* in
	*-mode=binary*)
		echo "Vulnerability #1: GO-2026-0002"
		exit 3
		;;
	esac
	;;
esac
echo "Govulncheck scanned the following 2 modules and the go1.27.4 standard library:"
echo
echo "  github.com/mattn/go-sqlite3@v1.14.53"
echo
EOF
	[ -z "${2:-}" ] || echo binary >zzvuln/bin
}

vuln_no_sqlite() {
	vuln_case clean && rm vendor/github.com/mattn/go-sqlite3/sqlite3-binding.h
}

vuln_plain_scans() {
	append dev/gate/bin/gate vulncheck_phase
}

vuln_release_skips() {
	sed '/OSK_RELEASE.*|| vulncheck_phase$/d' dev/gate/bin/gate >dev/gate/bin/gate.new && mv dev/gate/bin/gate.new dev/gate/bin/gate
}

check vulncheck-clean               "vuln_case clean"          vulncheck 'ok vulncheck'
check vulncheck-clean-binary        "vuln_case clean bin"      vulncheck 'ok vulncheck'
check vulncheck-finding             "vuln_case finding"        vulncheck vulncheck 'found a vulnerability'
check vulncheck-binary-finding      "vuln_case binfinding bin" vulncheck vulncheck 'scan of zzvuln/bin found a vulnerability'
check vulncheck-no-database-time    "vuln_case nodb"           vulncheck vulncheck 'the database cannot be reached'
check vulncheck-scan-fails          "vuln_case offline"        vulncheck vulncheck 'could not run: exit 1'
check vulncheck-no-sqlite-version   vuln_no_sqlite             vulncheck vulncheck 'no SQLite version'
check vulncheck-plain-run           none                       vulnplain 'ok vulncheck-plain'
check vulncheck-plain-scans         vuln_plain_scans           vulnplain vulncheck-plain 'scans in the plain run'
check vulncheck-release-skips       vuln_release_skips         vulnplain vulncheck-plain 'a release run does not scan'
check outside-container-vulncheck   none                       outside build-container dev/gate/phase/vulncheck.sh

exit "$bad"
