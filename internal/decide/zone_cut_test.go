package decide

import (
	"slices"
	"strings"
	"testing"

	"github.com/Opsek/osk-dns-watcher/internal/dnswire"
	"github.com/Opsek/osk-dns-watcher/internal/observe/obs"
)

// decSameServers is the walk of dev.corp.test. when the servers of
// corp.test. also serve the zone dev.corp.test.: asked for the NS set of
// dev.corp.test., they answer it from that zone with authority, so the walk
// ends at corp.test. with that answer last and no referral into
// dev.corp.test. (TestWalkSubzoneOnTheParentServers).
func decSameServers(t *testing.T) []obs.Answer {
	walk, _ := decCut(t)
	apexNS := decAnswer(t, "ns1.corp.test.", decNS1, decSet(t, "dev.corp.test.", dnswire.TypeNS, "ns1.corp.test.", "ns2.corp.test."))
	return append(slices.Clone(walk[:2]), apexNS)
}

// An answer with authority shows no cut on the path: the walk did not leave
// the servers of corp.test. The names under dev.corp.test. give no finding,
// so its apex must give none either.
func TestZoneRuleTakesNoCutFromAnAnswerWithAuthority(t *testing.T) {
	f := decFile(t, "domain corp.test.", "dev.corp.test. A 10.53.0.90", "www.dev.corp.test. A 10.53.0.90")
	walk := decSameServers(t)
	under := append(slices.Clone(walk[:2]), decAnswer(t, "ns1.corp.test.", decNS1, decNoData(t, "dev.corp.test.")))
	for _, c := range []struct {
		name string
		walk []obs.Answer
	}{
		{"www.dev.corp.test.", under},
		{"dev.corp.test.", walk},
	} {
		t.Run(c.name, func(t *testing.T) {
			key := decRecordsKey(t, "corp.test.", c.name, dnswire.TypeA)
			o := decObservation(key, decName(t, "corp.test."), c.walk,
				decAnswer(t, "ns1.corp.test.", decNS1, decSet(t, c.name, dnswire.TypeA, "10.53.0.90")))
			decCheck(t, Findings(f, o), key)
		})
	}
}

// decAccept gives the lines of a file after accept took the zone finding x:
// each NS line that x names, once. ok is false when accept refuses, because
// a line names only the zone that answered.
func decAccept(lines []string, x Finding) (_ []string, ok bool) {
	lines = slices.Clone(lines)
	for _, s := range x.Seen {
		if !strings.Contains(s.Text, " NS ") {
			return nil, false
		}
		if !slices.Contains(lines, s.Text) {
			lines = append(lines, s.Text)
		}
	}
	return lines, true
}

// When accept takes a zone alert, the file it writes ends that alert for the
// same run: else the operator follows the advice and the alert goes on as
// "changed again", now with a text that accept refuses.
func TestZoneAlertThatAcceptTakesEnds(t *testing.T) {
	path := decPath(t, false)
	for _, c := range []struct {
		name  string
		lines []string
		o     obs.Observation
	}{
		{"a cut above a declared subzone",
			[]string{"domain corp.test.", "sub.b.corp.test. NS ns.sub.b.corp.test.", "www.sub.b.corp.test. A 10.53.0.82"},
			decObservation(decRecordsKey(t, "corp.test.", "www.sub.b.corp.test.", dnswire.TypeA), decName(t, "sub.b.corp.test."), path,
				decAnswer(t, "ns.sub.b.corp.test.", "10.53.0.69:53", decSet(t, "www.sub.b.corp.test.", dnswire.TypeA, "10.53.0.82")))},
		// The declared subzone is gone from the path: b.corp.test. answers.
		{"the cut answers in place of a declared subzone below it",
			[]string{"domain corp.test.", "sub.b.corp.test. NS ns.sub.b.corp.test.", "www.sub.b.corp.test. A 10.53.0.82"},
			decObservation(decRecordsKey(t, "corp.test.", "www.sub.b.corp.test.", dnswire.TypeA), decName(t, "b.corp.test."), path[:3],
				decAnswer(t, "ns.b.corp.test.", "10.53.0.68:53", decSet(t, "www.sub.b.corp.test.", dnswire.TypeA, "10.53.0.82")))},
		{"a subzone that the servers of the domain serve themselves",
			[]string{"domain corp.test.", "dev.corp.test. A 10.53.0.90"},
			decObservation(decRecordsKey(t, "corp.test.", "dev.corp.test.", dnswire.TypeA), decName(t, "corp.test."), decSameServers(t),
				decAnswer(t, "ns1.corp.test.", decNS1, decSet(t, "dev.corp.test.", dnswire.TypeA, "10.53.0.90")))},
	} {
		t.Run(c.name, func(t *testing.T) {
			i := slices.IndexFunc(Findings(decFile(t, c.lines...), c.o), func(x Finding) bool { return x.Rule == RuleZone })
			if i < 0 {
				return
			}
			x := Findings(decFile(t, c.lines...), c.o)[i]
			lines, ok := decAccept(c.lines, x)
			if !ok {
				return
			}
			if after := Findings(decFile(t, lines...), c.o); slices.ContainsFunc(after, func(x Finding) bool { return x.Rule == RuleZone }) {
				t.Errorf("accept added %q, and the same run still gives:%s", lines[len(c.lines):], decShow(after))
			}
		})
	}
}
