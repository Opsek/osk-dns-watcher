package start

import (
	"slices"
	"strings"
	"testing"

	"github.com/Opsek/osk-dns-watcher/internal/dnswire"
	"github.com/Opsek/osk-dns-watcher/internal/observe/obs"
)

// A wildcard alias answers every asked name that has no record of its own
// with an alias of that name, so one look finds six aliases at once. Each
// gets its CNAME line, and no set line or skip is lost or left over.
func TestInitWatchesEveryAskedNameOfAWildcardAliasAtOnce(t *testing.T) {
	d := "example.com."
	s := iniNew(t, "example.com", iniURL, "yes")
	s.runner.over = map[string][]obs.Answer{}
	lines := slices.Clone(iniLines(d))
	for _, c := range []struct {
		name string // the owner, without the domain
		t    dnswire.Type
	}{
		{"www", dnswire.TypeA},
		{"_dmarc", dnswire.TypeTXT},
		{"_mta-sts", dnswire.TypeTXT},
		{"_acme-challenge", dnswire.TypeTXT},
		{"_acme-challenge.www", dnswire.TypeTXT},
		{"*", dnswire.TypeA},
	} {
		owner := c.name + "." + d
		alias := iniBoth(iniRecords(owner, dnswire.TypeCNAME, "edge.example.net."))
		s.runner.over[iniKey(d, owner, c.t)] = alias
		s.runner.over[iniKey(d, owner, dnswire.TypeCNAME)] = alias
		i := slices.IndexFunc(lines, func(l string) bool { return strings.HasPrefix(l, owner+" ") })
		lines[i] = owner + " CNAME edge.example.net."
	}
	code, out := s.run()
	if code != 0 {
		t.Errorf("exit code %d; want 0; output:\n%s", code, out)
	}
	iniSame(t, "the dialogue", out, s.shown("example.com", iniBlock(d, lines))+"yes\n"+s.wrote(d))
	data := s.written(d)["example.com.expect"]
	iniSame(t, "example.com.expect", data, iniStamp+strings.Join(lines, "\n")+"\n")
	iniNoFindings(t, data, s.runner.observations())
}
