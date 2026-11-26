package start

import (
	"context"
	"slices"
	"sync"
	"time"

	"github.com/Opsek/osk-dns-watcher/internal/dnswire"
	"github.com/Opsek/osk-dns-watcher/internal/expect"
	"github.com/Opsek/osk-dns-watcher/internal/observe"
	"github.com/Opsek/osk-dns-watcher/internal/observe/obs"
)

// checkInterval is the interval of each check, as osk-dns-watcher snapshot gives it: a
// check ends after three quarters of it.
const checkInterval = 60 * time.Second

// maxNSHosts bounds the nameserver hosts inside a domain whose addresses a
// look asks for, two checks each, so that a long NS set cannot make init send
// many queries.
const maxNSHosts = 8

// view is what init learned of one domain.
type view struct {
	domain     dnswire.Name
	delegation obs.Observation
	file       *expect.File
	skips      []expect.Skip
	unreached  []obs.Server      // addresses with no route, left out of the lines
	nsSources  []expect.NSSource // the sets of an NS line that accepts several
	nsNoAnswer []string          // the servers that the NS line rests without
	manyHosts  bool              // the NS line names more than maxNSHosts hosts inside the domain
}

// lookAll looks at every domain at once. Each check ends by itself and runs
// at most twice; the one limit holds the whole look whatever the Runner does.
func lookAll(ctx context.Context, r Runner, domains []dnswire.Name) []view {
	ctx, cancel := context.WithTimeout(ctx, 2*checkInterval)
	defer cancel()
	views := make([]view, len(domains))
	var wg sync.WaitGroup
	for i, d := range domains {
		wg.Go(func() { views[i] = look(ctx, r, d) })
	}
	wg.Wait()
	return views
}

// look runs the checks of one domain at once and makes its snapshot. A
// server that misses one query would leave its set out of the file for good,
// so each DNS check with such a failure answer runs once more. The second
// observation is used only when it holds no more failure answers than the
// first, so the retry never makes the look worse.
func look(ctx context.Context, r Runner, domain dnswire.Name) view {
	keys := lookKeys(domain)
	observations := runKeys(ctx, r, keys)
	// The first answers say what else to ask. A domain that has set up no
	// MTA-STS record is not asked for a policy file: osk-dns-watcher must not connect to
	// a host that the domain never set up.
	more, fewHosts := NameServerKeys(domain, observations)
	if policy, ok := WantsPolicy(domain, observations); ok {
		more = append(more, policy)
	}
	for _, set := range aliasKeys(domain, observations) {
		// The check of the set gives no line, only a skip that says to ask
		// for the CNAME, which this does.
		observations = slices.DeleteFunc(observations, func(o obs.Observation) bool { return o.Key.String() == set.String() })
		more = append(more, obs.RecordsKey(domain, set.Name, dnswire.TypeCNAME))
	}
	if len(more) > 0 {
		observations = append(observations, runKeys(ctx, r, more)...)
	}
	if cuts := CutKeys(domain, observations); len(cuts) > 0 {
		observations = append(observations, runKeys(ctx, r, cuts)...)
	}
	file, skips := expect.Snapshot(domain, observations)
	return view{domain: domain, delegation: observations[0], file: file, skips: skips,
		unreached: expect.Unreached(observations), nsSources: expect.NSSources(domain, observations),
		nsNoAnswer: expect.NSNoAnswer(domain, observations), manyHosts: !fewHosts}
}

// NameServerKeys gives the checks of the addresses, A and AAAA, of each
// nameserver host at or under domain that the NS line of a snapshot of the
// observations names, less those that the observations hold already. With
// those lines in the file, osk-dns-watcher compares the glue at the parent zone. ok is
// false, and there is no check, when the line names more than maxNSHosts
// such hosts.
func NameServerKeys(domain dnswire.Name, observations []obs.Observation) (keys []obs.Key, ok bool) {
	file, _ := expect.Snapshot(domain, observations)
	line, _ := file.Find(domain, dnswire.TypeNS)
	var hosts []dnswire.Name
	for _, set := range line.Sets {
		for _, d := range set {
			if ns, isNS := d.(dnswire.NS); isNS && ns.Host.IsSubdomainOf(domain) && !slices.ContainsFunc(hosts, ns.Host.Equal) {
				hosts = append(hosts, ns.Host)
			}
		}
	}
	if len(hosts) > maxNSHosts {
		return nil, false
	}
	for _, host := range hosts {
		for _, t := range []dnswire.Type{dnswire.TypeA, dnswire.TypeAAAA} {
			k := obs.RecordsKey(domain, host, t)
			if !slices.ContainsFunc(observations, func(o obs.Observation) bool { return o.Key.String() == k.String() }) {
				keys = append(keys, k)
			}
		}
	}
	return keys, true
}

// CutKeys gives the check of the NS set of each zone cut under domain that a
// walk to a name passed, less those that the observations hold already. The
// line of that set declares the cut, so the new file gives no zone alert for
// it; a snapshot declares a cut by that line only. The set comes from the
// servers of the cut, which the check of the line asks too. A cut below the
// zone where a walk ended is not on the path, as the zone rule has it.
func CutKeys(domain dnswire.Name, observations []obs.Observation) []obs.Key {
	var keys []obs.Key
	held := func(k obs.Key) bool {
		return slices.ContainsFunc(keys, func(x obs.Key) bool { return x.String() == k.String() }) ||
			slices.ContainsFunc(observations, func(o obs.Observation) bool { return o.Key.String() == k.String() })
	}
	for _, o := range observations {
		if o.Key.Kind != obs.KindRecords || !o.Key.Domain.Equal(domain) {
			continue
		}
		for _, a := range o.Walk {
			for _, r := range recordsOf(a) {
				cut := r.Name
				k := obs.RecordsKey(domain, cut, dnswire.TypeNS)
				onPath := o.Key.Name.IsSubdomainOf(cut) && (o.Zone.LabelCount() == 0 || o.Zone.IsSubdomainOf(cut))
				if r.Type() == dnswire.TypeNS && cut.IsSubdomainOf(domain) && !cut.Equal(domain) && onPath && !held(k) {
					keys = append(keys, k)
				}
			}
		}
	}
	return keys
}

// recordsOf gives the records of an answer of records, else none.
func recordsOf(a obs.Answer) []dnswire.Record {
	return obs.Match(a.Result,
		func(r obs.Records) []dnswire.Record { return r.Set },
		func(obs.NoData) []dnswire.Record { return nil },
		func(obs.NoName) []dnswire.Record { return nil },
		func(obs.Failure) []dnswire.Record { return nil })
}

// WantsPolicy gives the check of the MTA-STS policy file of domain when the
// observations show that its _mta-sts record is on: one record that reads,
// which every server gave. A record that a provider hosts through a CNAME
// gets no line in a snapshot, so it gets no fetch either.
func WantsPolicy(domain dnswire.Name, observations []obs.Observation) (obs.Key, bool) {
	policy, ok := obs.PolicyKey(domain)
	if !ok {
		return obs.Key{}, false
	}
	file, _ := expect.Snapshot(domain, observations)
	for _, e := range file.Expectations {
		if e.Type == dnswire.TypeTXT && e.Name.Parent().Equal(domain) && expect.MailKindOf(e.Name) == expect.MailMTASTS {
			return policy, e.Form == expect.FormSets && len(e.Sets) == 1 && expect.STSOn(e.Sets[0])
		}
	}
	return obs.Key{}, false
}

// aliasKeys gives the check of each name under domain whose answer holds a
// CNAME record: an alias has no set of its own, so the CNAME is what a line
// can watch there. The apex has no CNAME.
func aliasKeys(domain dnswire.Name, observations []obs.Observation) []obs.Key {
	var keys []obs.Key
	for _, o := range observations {
		if o.Key.Kind == obs.KindRecords && !o.Key.Name.Equal(domain) && slices.ContainsFunc(o.Answers, isAlias) {
			keys = append(keys, o.Key)
		}
	}
	return keys
}

// isAlias reports an answer of records that holds a CNAME record.
func isAlias(a obs.Answer) bool {
	return obs.Match(a.Result,
		func(r obs.Records) bool {
			return slices.ContainsFunc(r.Set, func(rr dnswire.Record) bool { return rr.Type() == dnswire.TypeCNAME })
		},
		func(obs.NoData) bool { return false },
		func(obs.NoName) bool { return false },
		func(obs.Failure) bool { return false })
}

// runKeys runs the checks of keys at once. A check with a failure answer,
// other than a policy check, runs once more, and the second observation is
// used only when it holds no more failure answers than the first. After
// Ctrl-C or the limit, no query is sent again.
func runKeys(ctx context.Context, r Runner, keys []obs.Key) []obs.Observation {
	observations := make([]obs.Observation, len(keys))
	atOnce(len(keys), func(i int) {
		o, err := r.Run(ctx, observe.Check{Key: keys[i], Interval: checkInterval})
		if err != nil {
			// Only a check that is not valid or already running fails,
			// and nothing was sent: it reads as a set with no answer.
			o = obs.Observation{Key: keys[i], Answers: []obs.Answer{{}}}
		}
		observations[i] = o
	})
	// After Ctrl-C or the limit, no query is sent again.
	if ctx.Err() == nil {
		atOnce(len(keys), func(i int) {
			first := observations[i]
			// A second fetch of a policy file seconds after the first tells
			// nothing new.
			if keys[i].Kind == obs.KindPolicy || !worthRetry(first) {
				return
			}
			o, err := r.Run(ctx, observe.Check{Key: keys[i], Interval: checkInterval})
			if err == nil && failures(o.Answers) <= failures(first.Answers) {
				observations[i] = o
			}
		})
	}
	return observations
}

// atOnce calls f(i) for each i below n, each in its own goroutine, and waits
// for all of them.
func atOnce(n int, f func(int)) {
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() { f(i) })
	}
	wg.Wait()
}

// failures counts the failure answers among answers.
func failures(answers []obs.Answer) int {
	n := 0
	for _, a := range answers {
		n += obs.Match(a.Result,
			func(obs.Records) int { return 0 },
			func(obs.NoData) int { return 0 },
			func(obs.NoName) int { return 0 },
			func(obs.Failure) int { return 1 })
	}
	return n
}

// worthRetry reports a failure answer that a second run could change: one
// that obs.Routed keeps. The snapshot leaves out the others, and on a
// machine without IPv6 every check would run twice for nothing.
func worthRetry(o obs.Observation) bool {
	routed, _ := obs.Routed(o.Answers)
	return failures(routed) > 0
}

// lookKeys gives the delegation first, then the checks that osk-dns-watcher snapshot
// makes of "<d> A <d> AAAA <d> MX <d> TXT <d> CAA www.<d> A
// _dmarc.<d> TXT _mta-sts.<d> TXT", then the names where a wildcard or a certificate challenge would show. A name longer than
// a name may be is left out.
func lookKeys(domain dnswire.Name) []obs.Key {
	keys := []obs.Key{obs.DelegationKey(domain), obs.DSKey(domain), obs.RecordsKey(domain, domain, dnswire.TypeNS)}
	for _, t := range []dnswire.Type{dnswire.TypeA, dnswire.TypeAAAA, dnswire.TypeMX, dnswire.TypeTXT, dnswire.TypeCAA} {
		keys = append(keys, obs.RecordsKey(domain, domain, t))
	}
	for _, p := range []struct {
		prefix []string
		t      dnswire.Type
	}{
		{[]string{"www"}, dnswire.TypeA},
		{[]string{"_dmarc"}, dnswire.TypeTXT},
		{[]string{"_mta-sts"}, dnswire.TypeTXT},
		{[]string{"_acme-challenge"}, dnswire.TypeTXT},
		{[]string{"_acme-challenge", "www"}, dnswire.TypeTXT},
		{[]string{"*"}, dnswire.TypeA},
	} {
		if n, err := dnswire.NameFromLabels(append(slices.Clone(p.prefix), domain.Labels()...)); err == nil {
			keys = append(keys, obs.RecordsKey(domain, n, p.t))
		}
	}
	return keys
}
