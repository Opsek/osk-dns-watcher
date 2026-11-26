package decide

import (
	"testing"

	"github.com/Opsek/osk-dns-watcher/internal/dnswire"
)

// Only a CNAME of a challenge name points at a name that is empty between
// requests. A nameserver host or a mail target must always exist, so "no such
// name" for it inside a live zone alerts, whatever the owner is.
func TestAHostBehindAChallengeNameThatIsGone(t *testing.T) {
	const host = "ns3.dnshost.test."
	for _, c := range []struct {
		name string
		line string
		rule Rule
		ref  string
	}{
		{"ns", "_acme-challenge.corp.test. NS " + host, RuleNameServerHost, "_acme-challenge.corp.test. NS " + host},
		{"mx", "_acme-challenge.corp.test. MX 10 " + host, RuleMailTarget, "_acme-challenge.corp.test. MX " + host},
		{"spf include", `_acme-challenge.corp.test. TXT "v=spf1 include:` + host + ` -all"`, RuleMailTarget, "_acme-challenge.corp.test. TXT include:" + host},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := decFile(t, "domain corp.test.", c.line)
			key := decRecordsKey(t, "corp.test.", host, dnswire.TypeA)
			o := decObservation(key, decName(t, "dnshost.test."), nil,
				decAnswer(t, "ns.dnshost.test.", "10.53.0.21:53", decNoName(t, "dnshost.test.")))
			got := Findings(f, o)
			if len(got) != 1 || got[0].Rule != c.rule {
				t.Errorf("findings:%s\nwant one %v for %s", decShow(got), c.rule, c.ref)
			}
		})
	}
}
