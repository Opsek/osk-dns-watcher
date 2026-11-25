package decide

import (
	"testing"

	"github.com/Opsek/osk-dns-watcher/internal/dnswire"
	"github.com/Opsek/osk-dns-watcher/internal/observe/obs"
)

// A delegated challenge points at a name that holds a TXT record only while a
// certificate is requested, or, at acme-dns, a name whose server says "no
// such name" for every type but TXT. Its zone exists and only its owner can
// add names there, so the probe of that target must not alert on every
// watch. A target whose zone is no longer delegated can be taken by anyone
// who registers it, and must still alert.
func TestTheProbeOfADelegatedChallengeTarget(t *testing.T) {
	const target = "0c1d2e3f.auth.dnshost.test."
	f := decFile(t, "domain corp.test.", "_acme-challenge.corp.test. CNAME "+target)
	targets := Targets(f)
	if len(targets) != 1 || !targets[0].Name.Equal(decName(t, target)) {
		t.Fatalf("targets %v; want only %s", targets, target)
	}
	key := decRecordsKey(t, "corp.test.", target, dnswire.TypeA)
	probe := func(zone string) obs.Observation {
		return decObservation(key, decName(t, zone), nil, decAnswer(t, "ns.dnshost.test.", "10.53.0.21:53", decNoName(t, zone)))
	}
	t.Run("no such name in its own zone", func(t *testing.T) {
		if got := Findings(f, probe("auth.dnshost.test.")); len(got) != 0 {
			t.Errorf("findings:%s\nwant none", decShow(got))
		}
	})
	t.Run("its zone is not delegated", func(t *testing.T) {
		got := Findings(f, probe("test."))
		if len(got) != 1 || got[0].Rule != RuleAliasTarget {
			t.Errorf("findings:%s\nwant one alias-target", decShow(got))
		}
	})
}
