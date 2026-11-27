package decide

import (
	"testing"

	"github.com/Opsek/osk-dns-watcher/internal/dnswire"
)

// Each kind of line that points at a target, at a challenge name or near one,
// probed while the target's live zone says "no such name". Only a CNAME at a
// challenge name hands the challenge to a name that is empty between
// requests; a DNAME at that name redirects only the names below it, so its
// target is an ordinary alias target.
func TestEveryRefKindAtAChallengeNameInALiveZone(t *testing.T) {
	const target = "x.dnshost.test."
	for _, c := range []struct {
		name  string
		lines []string
		want  []Rule
		text  string // Expected of the one finding wanted
	}{
		{"cname", []string{"_acme-challenge.corp.test. CNAME " + target}, nil, ""},
		{"cname, mixed case", []string{"_ACME-Challenge.www.corp.test. CNAME " + target}, nil, ""},
		{"dname", []string{"_acme-challenge.corp.test. DNAME " + target}, []Rule{RuleAliasTarget},
			"_acme-challenge.corp.test. DNAME " + target},
		{"cname one label below a challenge name", []string{"a._acme-challenge.corp.test. CNAME " + target}, []Rule{RuleAliasTarget},
			"a._acme-challenge.corp.test. CNAME " + target},
		{"spf redirect", []string{`_acme-challenge.corp.test. TXT "v=spf1 redirect=` + target + `"`}, []Rule{RuleMailTarget},
			"_acme-challenge.corp.test. TXT redirect=" + target},
		{"a challenge cname and a www cname share the target",
			[]string{"_acme-challenge.corp.test. CNAME " + target, "www.corp.test. CNAME " + target}, []Rule{RuleAliasTarget},
			"www.corp.test. CNAME " + target},
		{"a challenge cname and an ns line share the target",
			[]string{"_acme-challenge.corp.test. CNAME " + target, "_acme-challenge.www.corp.test. NS " + target}, []Rule{RuleNameServerHost},
			"_acme-challenge.www.corp.test. NS " + target},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := decFile(t, append([]string{"domain corp.test."}, c.lines...)...)
			key := decRecordsKey(t, "corp.test.", target, dnswire.TypeA)
			o := decObservation(key, decName(t, "dnshost.test."), nil,
				decAnswer(t, "ns.dnshost.test.", "10.53.0.21:53", decNoName(t, "dnshost.test.")))
			got := Findings(f, o)
			if len(got) != len(c.want) {
				t.Fatalf("findings:%s\nwant %v", decShow(got), c.want)
			}
			for i, r := range c.want {
				if got[i].Rule != r || got[i].Expected != c.text {
					t.Errorf("findings:%s\nwant %v with %q", decShow(got), r, c.text)
				}
			}
		})
	}
}

// A target whose zone is not delegated can be registered by anyone: every
// kind of line alerts, the challenge CNAME too.
func TestEveryRefKindAtAChallengeNameWhenTheZoneIsNotDelegated(t *testing.T) {
	const target = "x.dnshost.test."
	for _, c := range []struct {
		line string
		rule Rule
	}{
		{"_acme-challenge.corp.test. CNAME " + target, RuleAliasTarget},
		{"_acme-challenge.corp.test. DNAME " + target, RuleAliasTarget},
		{"_acme-challenge.corp.test. NS " + target, RuleNameServerHost},
		{"_acme-challenge.corp.test. MX 10 " + target, RuleMailTarget},
	} {
		t.Run(c.line, func(t *testing.T) {
			f := decFile(t, "domain corp.test.", c.line)
			key := decRecordsKey(t, "corp.test.", target, dnswire.TypeA)
			o := decObservation(key, decName(t, "test."), nil,
				decAnswer(t, "ns.test.", "10.53.0.2:53", decNoName(t, "test.")))
			got := Findings(f, o)
			if len(got) != 1 || got[0].Rule != c.rule {
				t.Errorf("findings:%s\nwant one %v", decShow(got), c.rule)
			}
		})
	}
}
