package observe

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Opsek/osk-dns-watcher/internal/dnswire"
	"github.com/Opsek/osk-dns-watcher/internal/observe/obs"
)

// TestWalkSubzoneOnTheParentServers: the servers of corp.test. also serve
// dev.corp.test., which corp.test. delegates to them. Asked for the NS set
// of dev.corp.test., they answer it from the subzone with authority: the
// walk ends at corp.test. with that answer last and holds no referral into
// dev.corp.test.
func TestWalkSubzoneOnTheParentServers(t *testing.T) {
	w := walkBase(t)
	dev := []string{"dev.corp.test. 300 NS ns1.corp.test.", "dev.corp.test. 300 NS ns2.corp.test."}
	w.serve("10.0.1.1 10.0.1.2", "corp.test.", append(slices.Clone(walkCorpZone), dev...)...)
	w.serve("10.0.1.1 10.0.1.2", "dev.corp.test.", append(slices.Clone(dev), "dev.corp.test. 300 A 10.9.0.90")...)
	ob := walkRun(t, walkObserver(t, w, &walkClock{}, time.Second), walkRecordsKey(t, "corp.test.", "dev.corp.test.", dnswire.TypeA), time.Minute)
	if !ob.Zone.Equal(walkName(t, "corp.test.")) {
		t.Errorf("Zone = %v, want corp.test.", ob.Zone)
	}
	if len(ob.Walk) == 0 {
		t.Fatal("empty Walk")
	}
	last := walkCase(ob.Walk[len(ob.Walk)-1].Result)
	if want := "records dev.corp.test. 300 IN NS ns1.corp.test.; dev.corp.test. 300 IN NS ns2.corp.test."; last != want {
		t.Errorf("the last entry of Walk is %q, want %q", last, want)
	}
	if got := walkReferrals(ob.Walk); len(got) != 3 {
		t.Errorf("Walk holds %q; want the referrals into test. and corp.test. and the answer with authority", got)
	}
	// A name under the subzone gets no NS set at all: its walk ends at
	// corp.test. with a denial from the subzone.
	ob = walkRun(t, walkObserver(t, w, &walkClock{}, time.Second), walkRecordsKey(t, "corp.test.", "www.dev.corp.test.", dnswire.TypeA), time.Minute)
	if got := walkReferrals(ob.Walk); !ob.Zone.Equal(walkName(t, "corp.test.")) || len(got) != 2 {
		t.Errorf("www.dev.corp.test.: Zone %v, Walk %q; want corp.test. and the referrals into test. and corp.test. only", ob.Zone, got)
	}
}

// walkDeep delegates n zones of one label each from the root: x., x.x., and
// so on, each served at its own address. The name www.<deepest>. needs n
// referrals, more than one walk may follow.
func walkDeep(t *testing.T, n int) (*walkWorld, dnswire.Name) {
	w := walkNewWorld(t)
	addr := func(i int) string { return fmt.Sprintf("10.1.%d.%d", i/200, i%200+1) }
	parent := "."
	for i := 1; i <= n; i++ {
		zone := strings.Repeat("x.", i)
		records := []string{zone + " 300 NS ns." + zone, "ns." + zone + " 300 A " + addr(i)}
		paddr := "10.0.0.1"
		if i > 1 {
			paddr = addr(i - 1)
		}
		w.serve(paddr, parent, records...)
		parent = zone
	}
	w.serve(addr(n), parent, "ns."+parent+" 300 A "+addr(n), "www."+parent+" 300 A 10.9.0.1")
	return w, walkName(t, "www."+parent)
}

// TestWalkCachedProofStaysOnThePath: checks of a name 120 cuts down go
// deeper over several runs, each starting at the deepest cut that the last
// one cached. Every cached proof holds only referrals into the cut and the
// cuts above it, from the root down, at most two entries for each label; no
// server adds a cut outside its own zone. No cut with a proof longer than
// maxProof is cached, so the name stays out of reach and its walk fails.
func TestWalkCachedProofStaysOnThePath(t *testing.T) {
	const depth = 120
	w, name := walkDeep(t, depth)
	clock := &walkClock{}
	o := walkObserver(t, w, clock, time.Second)
	key := obs.RecordsKey(walkName(t, "x."), name, dnswire.TypeA)
	var ob obs.Observation
	for run := range 10 {
		clock.set(time.Duration(run) * time.Second)
		ob = walkRun(t, o, key, time.Hour)
		walkProofInvariant(t, o)
	}
	walkWant(t, "answers after 10 runs", walkAnswers(ob.Answers), []string{". - failure walk"})
	longest := 0
	for _, e := range o.cache.cuts {
		longest = max(longest, len(e.zone.proof))
	}
	if longest != maxProof {
		t.Errorf("the longest cached proof holds %d entries, want %d", longest, maxProof)
	}
	t.Logf("%d cuts cached, longest proof %d entries; Walk of the last run %d entries", len(o.cache.cuts), longest, len(ob.Walk))
}

// TestWalkLyingServerAddsNoCutToTheCache: a server of corp.test. refers the
// walk sideways to evil.test., and the other up to test.; neither referral
// is followed or cached, and every cached proof stays on its path.
func TestWalkLyingServerAddsNoCutToTheCache(t *testing.T) {
	w := walkBase(t)
	w.handle("10.0.1.1", walkReferral(t, "evil.test. 300 NS ns.evil.test.", "ns.evil.test. 300 A 10.0.9.9"))
	w.handle("10.0.1.2", walkReferral(t, "test. 300 NS ns.corp.test.", "ns.corp.test. 300 A 10.0.9.9"))
	clock := &walkClock{}
	o := walkObserver(t, w, clock, time.Second)
	for run := range 3 {
		clock.set(time.Duration(run) * time.Second)
		walkRun(t, o, walkRecordsKey(t, "corp.test.", "www.corp.test.", dnswire.TypeA), time.Minute)
		walkProofInvariant(t, o)
	}
	for _, e := range o.cache.cuts {
		if !walkName(t, "corp.test.").IsSubdomainOf(e.zone.name) {
			t.Errorf("the cache holds %v, which is not on the path to corp.test.", e.zone.name)
		}
	}
	if n := w.count("10.0.9.9", "", 0); n != 0 {
		t.Errorf("the address of a lying referral was asked %d times", n)
	}
}

// walkProofInvariant fails when a cached proof leaves the path of its cut.
func walkProofInvariant(t *testing.T, o *Observer) {
	t.Helper()
	for key, e := range o.cache.cuts {
		cut := e.zone.name
		if len(e.zone.proof) > 2*cut.LabelCount() {
			t.Errorf("the proof of %v holds %d entries, more than two for each label", cut, len(e.zone.proof))
		}
		var owners []dnswire.Name
		for _, a := range e.zone.proof {
			obs.Match(a.Result,
				func(r obs.Records) bool {
					for _, rr := range r.Set {
						if rr.Type() != dnswire.TypeNS || !rr.Name.Equal(r.Set[0].Name) {
							t.Errorf("the proof of %v holds %v in a referral into %v", cut, rr, r.Set[0].Name)
						}
					}
					owners = append(owners, r.Set[0].Name)
					return true
				},
				func(obs.NoData) bool { t.Errorf("the proof of %v holds a no-data answer", cut); return false },
				func(obs.NoName) bool { t.Errorf("the proof of %v holds a no-name answer", cut); return false },
				func(f obs.Failure) bool { return f.Reason == obs.ReasonWalk })
		}
		for i, owner := range owners {
			if !cut.IsSubdomainOf(owner) || (i > 0 && owner.LabelCount() <= owners[i-1].LabelCount()) {
				t.Errorf("cache entry %s: referral %d into %v is not on the path down to %v", key, i, owner, cut)
			}
		}
		if len(owners) == 0 || !owners[len(owners)-1].Equal(cut) {
			t.Errorf("the proof of %v does not end with the referral into it: %v", cut, owners)
		}
	}
}
