package decide

import (
	"testing"
	"time"

	"github.com/Opsek/osk-dns-watcher/internal/dnswire"
	"github.com/Opsek/osk-dns-watcher/internal/observe/obs"
)

// A CNAME line at a challenge name watches a delegated challenge. Only a line
// that says "none" there gets the challenge rule; this one is judged as any
// watched set: a high alert when the target changes or the alias goes, and
// nothing while it stays.
func TestCNAMELineAtAChallengeNameIsAWatchedSet(t *testing.T) {
	corp := decName(t, "corp.test.")
	for _, name := range []string{"_acme-challenge.corp.test.", "_acme-challenge.www.corp.test."} {
		f := decFile(t, "domain corp.test.", name+" CNAME validate.dnshost.test.")
		key := decRecordsKey(t, "corp.test.", name, dnswire.TypeCNAME)
		line := decFormText(t, f, name, dnswire.TypeCNAME)
		answer := func(r obs.Result) obs.Observation {
			return decObservation(key, corp, nil, decAnswer(t, "ns1.corp.test.", decNS1, r))
		}
		same := answer(decSet(t, name, dnswire.TypeCNAME, "validate.dnshost.test."))
		changed := answer(decSet(t, name, dnswire.TypeCNAME, "evil.test."))
		gone := answer(decNoData(t, "corp.test."))

		t.Run(name+"/target changes", func(t *testing.T) {
			decCheck(t, Findings(f, changed), key,
				decWant{RuleRecordSet, SeverityHigh, line, []Seen{{changed.Answers[0], "evil.test."}}})
		})
		t.Run(name+"/alias removed", func(t *testing.T) {
			decCheck(t, Findings(f, gone), key,
				decWant{RuleRecordSet, SeverityHigh, line, []Seen{{gone.Answers[0], "none"}}})
		})
		t.Run(name+"/same target", func(t *testing.T) {
			decCheck(t, Findings(f, same), key)
			if got := Decide(Input{Expect: f, Observation: same, Now: decT0.Add(time.Minute)}); len(got) != 0 {
				t.Errorf("got changes:%s", decShowChanges(got))
			}
		})
		t.Run(name+"/alert opens and ends", func(t *testing.T) {
			now := decT0.Add(time.Minute)
			opened := Decide(Input{Expect: f, Observation: changed, Now: now})
			if len(opened) != 1 || opened[0].Op != OpOpen || opened[0].Finding.Rule != RuleRecordSet {
				t.Fatalf("got changes:%s", decShowChanges(opened))
			}
			ended := Decide(Input{Expect: f, Open: []Finding{opened[0].Finding}, Observation: same, Now: now})
			if len(ended) != 1 || ended[0].Op != OpResolve {
				t.Errorf("got changes:%s", decShowChanges(ended))
			}
		})
	}
}
