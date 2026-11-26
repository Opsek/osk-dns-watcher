// Package decide judges one observation against the expectations of its
// domain and turns what it finds into changes of the open alerts. It reads
// no clock, network, file or store, and never depends on map order, so the
// same input always gives the same changes in the same order.
package decide

import (
	"cmp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Opsek/osk-dns-watcher/internal/dnswire"
	"github.com/Opsek/osk-dns-watcher/internal/expect"
	"github.com/Opsek/osk-dns-watcher/internal/observe/obs"
)

// Rule is what a finding says is wrong. The store keeps the number of a
// rule, so a new rule is only ever appended.
type Rule uint8

const (
	RuleInvalidFile    Rule = iota + 1 // the expectations file is not valid
	RuleNotCovered                     // no expectation covers the check
	RuleZone                           // the set was served by another zone than the file declares
	RuleNameServers                    // the parent delegates the domain to other name servers
	RuleRecordSet                      // a server gives another record set than expected
	RuleCheckFailing                   // the check has had no usable answer for too long
	RuleZoneChanged                    // the serial of the zone moved and no check saw a watched record change
	RuleGlue                           // a glue address at the parent differs from the expectations
	RuleDS                             // the DS set at the parent differs from the expectations or is gone
	RuleGone                           // the parent says that the domain does not exist
	RuleDisagree                       // two servers give different sets and no other finding explains it
	RuleAliasTarget                    // the target of an alias does not exist
	RuleNameServerHost                 // a name server host does not exist
	RuleMailTarget                     // a mail target does not exist
	RuleChallenge                      // a certificate-challenge record exists where the file expects none
	RuleWildcard                       // a random name under a zone answers where the file expects no wildcard
	RuleCAA                            // the CAA policy for a name permits more than the file allows
	RuleIssuer                         // a certificate was issued by an authority that the policy or the file does not allow
	RuleCertName                       // a wildcard certificate name that the file does not list
	RuleHostnames                      // a certificate holds a name that the file does not list
	RuleSPF                            // the SPF record of a line changed
	RuleDMARC                          // the DMARC record of a line changed
	RuleDKIM                           // the DKIM key of a line changed
	RuleMTASTS                         // the MTA-STS record of a line changed
)

var ruleWords = map[Rule]string{
	RuleInvalidFile:  "invalid-file",
	RuleNotCovered:   "not-covered",
	RuleZone:         "zone",
	RuleNameServers:  "nameservers",
	RuleRecordSet:    "record-set",
	RuleCheckFailing: "check-failing",
	RuleZoneChanged:  "zone-changed",
	RuleGlue:         "glue",
	RuleDS:           "ds",
	RuleGone:         "gone",

	RuleDisagree:       "disagree",
	RuleAliasTarget:    "alias-target",
	RuleNameServerHost: "nameserver-host",
	RuleMailTarget:     "mail-target",
	RuleChallenge:      "challenge",
	RuleWildcard:       "wildcard",
	RuleCAA:            "caa",
	RuleIssuer:         "issuer",
	RuleCertName:       "certname",
	RuleHostnames:      "hostnames",
	RuleSPF:            "spf",
	RuleDMARC:          "dmarc",
	RuleDKIM:           "dkim",
	RuleMTASTS:         "mta-sts",
}

func (r Rule) String() string { return word(ruleWords, r, "rule") }

type Severity uint8

const (
	SeverityLow Severity = iota + 1
	SeverityMedium
	SeverityHigh
	SeverityCritical
)

var severityWords = map[Severity]string{
	SeverityLow:      "low",
	SeverityMedium:   "medium",
	SeverityHigh:     "high",
	SeverityCritical: "critical",
}

func (s Severity) String() string { return word(severityWords, s, "severity") }

// Op is what a change does to an alert. OpRefresh keeps the servers of an
// open alert current and is never told.
type Op uint8

const (
	OpOpen Op = iota + 1
	OpUpdate
	OpResolve
	OpRefresh
)

var opWords = map[Op]string{
	OpOpen:    "open",
	OpUpdate:  "update",
	OpResolve: "resolve",
	OpRefresh: "refresh",
}

func (o Op) String() string { return word(opWords, o, "op") }

func word[T ~uint8](words map[T]string, v T, prefix string) string {
	if w, ok := words[v]; ok {
		return w
	}
	return prefix + strconv.Itoa(int(v))
}

// severities is the weight of each rule. A record-set finding about one of
// highTypes weighs high instead: those sets steer traffic and mail.
var severities = map[Rule]Severity{
	RuleInvalidFile:  SeverityMedium,
	RuleNotCovered:   SeverityMedium,
	RuleZone:         SeverityHigh,
	RuleNameServers:  SeverityCritical,
	RuleRecordSet:    SeverityMedium,
	RuleCheckFailing: SeverityMedium,
	RuleZoneChanged:  SeverityLow,
	RuleGlue:         SeverityCritical,
	RuleDS:           SeverityHigh,
	RuleGone:         SeverityCritical,

	RuleDisagree:       SeverityMedium,
	RuleAliasTarget:    SeverityHigh,
	RuleNameServerHost: SeverityCritical,
	RuleMailTarget:     SeverityHigh,
	RuleChallenge:      SeverityHigh,
	RuleWildcard:       SeverityMedium,
	RuleCAA:            SeverityHigh,
	RuleIssuer:         SeverityHigh,
	RuleCertName:       SeverityHigh,
	RuleHostnames:      SeverityLow,
	RuleSPF:            SeverityMedium,
	RuleDMARC:          SeverityMedium,
	RuleDKIM:           SeverityMedium,
	RuleMTASTS:         SeverityMedium,
}

var highTypes = map[dnswire.Type]bool{
	dnswire.TypeA:     true,
	dnswire.TypeAAAA:  true,
	dnswire.TypeCNAME: true,
	dnswire.TypeMX:    true,
	dnswire.TypeNS:    true,
}

func severity(r Rule, t dnswire.Type) Severity {
	if r == RuleRecordSet && highTypes[t] {
		return SeverityHigh
	}
	return severities[r]
}

type Seen struct {
	Answer obs.Answer // the proof as observe gave it, times included
	// SetText of its Set ("none" for no data or no such name). For RuleZone,
	// a referral into a cut that the file does not declare is the NS line of
	// that cut, so that accept can add it; any other is the zone name.
	Text string
}

type Finding struct {
	Rule     Rule
	Severity Severity
	Check    obs.Key // the check that shows it; RuleInvalidFile, RuleZoneChanged: Kind 0, Domain = Name = the domain, Type 0
	Expected string  // FormText of the expectation; "" when there is none
	Seen     []Seen
	Value    string // the Seen lines "<addr> <host> <Text>" joined by "\n"; RuleInvalidFile: the error text; RuleCheckFailing: the limit; RuleZoneChanged: a line for each move; the certificate rules: the Seen texts, then a line for each certificate
}

type Change struct {
	Op      Op
	Finding Finding   // open, update, refresh: the finding now; resolve: the open finding that ends
	At      time.Time // the time given to Decide, FileChanges or ZoneChanges
}

type Input struct {
	Expect       *expect.File // the file in force (expect.Keep); nil when no file was ever valid
	Open         []Finding    // open alerts: the finding that opened, last updated or last refreshed each
	Observation  obs.Observation
	Now          time.Time
	FailingSince time.Time     // start of the unbroken series of runs of this check with no usable answer, this one included; zero when this run had one
	FailLimit    time.Duration // how long such a series may last before check-failing; 0: never

	// NameServersOpen: an alert of rule nameservers is open on the delegation
	// check of the observed domain. It raises a ds finding, and the caller
	// reads it from the store because Open holds findings of this check only.
	NameServersOpen bool

	// DisagreeLong: the servers have given different sets, each one steadily,
	// for long enough to report. DisagreeOver: the split has been absent for
	// long enough to end an open alert. The schedule judges both.
	DisagreeLong bool
	DisagreeOver bool
}

// Findings judges o against f, in Rule order. A failed answer is unknown: it
// is never read as no records, never counts as a difference and is never
// seen. Open alerts play no part, so they cannot change the judgement.
func Findings(f *expect.File, o obs.Observation) []Finding {
	e, ok := expectation(f, o.Key)
	var found []Finding
	switch o.Key.Kind {
	case obs.KindDelegation:
		found = append(judge(o, e, ok, RuleNameServers), glue(f, o)...)
		found = append(found, gone(f, o)...)
	case obs.KindDS:
		found = judge(o, e, ok, RuleDS)
	case obs.KindRecords:
		found = zone(f, o)
		t, probe := target(f, o)
		judged, weaker := caa(f, o)
		// A probe of a target or of a CAA policy has no line of its own to be
		// covered by.
		if ok || !(probe || judged) {
			found = append(found, recordFindings(f, o, e, ok)...)
		}
		if probe {
			found = append(found, targetFindings(o, t)...)
		}
		if len(weaker) > 0 {
			// One weakened policy is one high alert, not also a medium one.
			found = slices.DeleteFunc(found, func(x Finding) bool { return x.Rule == RuleRecordSet })
			found = append(found, weaker...)
		}
	case obs.KindWildcard:
		found = wildcard(f, o)
	case obs.KindPolicy:
		found = policyFindings(f, o)
	case obs.KindSerial:
		// No line of the file is about the serial.
	case obs.KindCertificates:
		// A run of the certificate logs is no observation; DecideCertificates
		// judges it.
	}
	slices.SortStableFunc(found, func(a, b Finding) int { return cmp.Compare(a.Rule, b.Rule) })
	return found
}

// expectation is the line for the check. A file of another domain covers
// nothing.
func expectation(f *expect.File, k obs.Key) (expect.Expectation, bool) {
	if f == nil || !k.Domain.Equal(f.Domain) {
		return expect.Expectation{}, false
	}
	return f.Find(k.Name, k.Type)
}

// mailRules is the rule of a TXT line at the owner of each policy that has a
// name of its own. A line at any other owner is SPF only when it holds an SPF
// record.
var mailRules = map[expect.MailKind]Rule{
	expect.MailDMARC:  RuleDMARC,
	expect.MailDKIM:   RuleDKIM,
	expect.MailMTASTS: RuleMTASTS,
}

// recordRule is challenge for a line that says no certificate-challenge record
// exists: an alias that hands the challenge to another zone lets whoever
// controls it obtain a certificate. A TXT line with one alternative, or none,
// gets the rule of its mail policy. Every other line is record-set. The rule
// depends on the line alone, so it never changes from one run to the next.
func recordRule(f *expect.File, e expect.Expectation, ok bool) Rule {
	if ok && e.Form == expect.FormNone && IsChallenge(f.Domain, e.Name) {
		return RuleChallenge
	}
	// Two alternatives would need a choice between them to say what is weaker.
	if e.Type != dnswire.TypeTXT || (e.Form == expect.FormSets && len(e.Sets) > 1) {
		return RuleRecordSet
	}
	kind := expect.MailKindOf(e.Name)
	if r, named := mailRules[kind]; named {
		return r
	}
	if e.Form == expect.FormSets && expect.HasSPF(e.Sets[0]) {
		return RuleSPF
	}
	return RuleRecordSet
}

// LineRule reports whether r is the rule that a records line gives when a
// server's set does not match it.
func LineRule(r Rule) bool {
	return r == RuleRecordSet || r == RuleChallenge || r == RuleSPF || r == RuleDMARC || r == RuleDKIM || r == RuleMTASTS
}

// judge gives not-covered when there is no expectation, else a finding of
// rule r when some server gives a set that does not match.
func judge(o obs.Observation, e expect.Expectation, ok bool, r Rule) []Finding {
	return judgeIf(o, e, ok, r, func(set []dnswire.Record) bool { return !e.Match(set) })
}

// judgeIf is judge with its own idea of which sets differ from the line.
func judgeIf(o obs.Observation, e expect.Expectation, ok bool, r Rule, differs func([]dnswire.Record) bool) []Finding {
	if !ok {
		return []Finding{notCovered(o)}
	}
	seen := seenIf(o.Answers, differs, setText(o.Key.Type))
	if len(seen) == 0 {
		return nil
	}
	return []Finding{newFinding(r, o, e.FormText(), seen)}
}

// notCovered is given even when every answer failed: an unwatched set is
// never reported as fine.
func notCovered(o obs.Observation) Finding {
	return newFinding(RuleNotCovered, o, "", seenIf(o.Answers, anySet, setText(o.Key.Type)))
}

// zone gives a finding when the walk to a name of the domain passed a cut
// that the file does not declare, or when the name was served by another
// zone than the deepest cut that the file declares above it. One child
// server can refer the walk to a cut that it invents, and the servers it
// names can then answer with matching data or refer on to the declared
// zone, so this needs no record difference. Outside the domain nothing
// tells which zone is right.
//
// A referral is shown by a server that answered, in this run or in the run
// that cached the cut, so it counts also when the servers behind it fail.
// The Zone of a run with no usable answer tells nothing: the walk stops
// where every server failed, at a cut learned earlier or at the root, as in
// an outage of this machine. A cut below the Zone of a walk that ended there
// is not on the path: the servers of the Zone answered for it themselves, as
// servers that also serve the subzone do.
func zone(f *expect.File, o obs.Observation) []Finding {
	if f == nil || !o.Key.Domain.Equal(f.Domain) || !o.Key.Name.IsSubdomainOf(f.Domain) {
		return nil
	}
	name := o.Key.Name
	onPath := func(set []dnswire.Record) bool {
		cut, ok := undeclaredCut(f, name, set)
		return ok && (o.Zone.LabelCount() == 0 || o.Zone.IsSubdomainOf(cut))
	}
	seen := seenIf(o.Walk, onPath, func(set []dnswire.Record) string { return cutLine(f, name, set) })
	want := f.Zone(name)
	if !Failed(o) && !o.Zone.Equal(want) {
		text := func([]dnswire.Record) string { return o.Zone.Lower().String() }
		into := seenIf(o.Walk, ownsNS(o.Zone), text)
		switch {
		case len(into) == 0:
			seen = append(seen, seenIf(o.Answers, anySet, text)...)
		case !f.Undeclared(name, o.Zone) || !o.Zone.IsSubdomainOf(want):
			// The referrals into an undeclared Zone below the expected one
			// are in seen already. One above it answers in place of a
			// declared zone, which no NS line can accept.
			seen = append(seen, into...)
		}
	}
	if len(seen) == 0 {
		return nil
	}
	return []Finding{newFinding(RuleZone, o, want.Lower().String(), seen)}
}

// undeclaredCut gives the first cut that set, an entry of the walk to name,
// refers to and that the file does not declare.
func undeclaredCut(f *expect.File, name dnswire.Name, set []dnswire.Record) (dnswire.Name, bool) {
	i := slices.IndexFunc(set, func(r dnswire.Record) bool { return r.Type() == dnswire.TypeNS && f.Undeclared(name, r.Name) })
	if i < 0 {
		return dnswire.Name{}, false
	}
	return set[i].Name, true
}

// cutLine gives the NS line of the cut of set that undeclaredCut gives.
func cutLine(f *expect.File, name dnswire.Name, set []dnswire.Record) string {
	cut, _ := undeclaredCut(f, name, set)
	ns := slices.DeleteFunc(slices.Clone(set), func(r dnswire.Record) bool { return r.Type() != dnswire.TypeNS || !r.Name.Equal(cut) })
	return cut.Lower().String() + " NS " + expect.SetText(dnswire.TypeNS, ns)
}

// ownsNS accepts a referral into zone.
func ownsNS(zone dnswire.Name) func([]dnswire.Record) bool {
	return func(set []dnswire.Record) bool {
		return slices.ContainsFunc(set, func(r dnswire.Record) bool {
			return r.Type() == dnswire.TypeNS && r.Name.Equal(zone)
		})
	}
}

func anySet([]dnswire.Record) bool { return true }

func setText(t dnswire.Type) func([]dnswire.Record) string {
	return func(set []dnswire.Record) string { return expect.SetText(t, set) }
}

// seenIf gives a Seen for each answer that is not a failure and whose set
// keep accepts, in order, with the Text that text gives for that set.
func seenIf(answers []obs.Answer, keep func([]dnswire.Record) bool, text func([]dnswire.Record) string) []Seen {
	var seen []Seen
	for _, a := range answers {
		if set, ok := answerSet(a); ok && keep(set) {
			seen = append(seen, Seen{Answer: a, Text: text(set)})
		}
	}
	return seen
}

// answerSet gives the record set of an answer, empty for no data and for no
// such name; ok is false for a failure.
func answerSet(a obs.Answer) (set []dnswire.Record, ok bool) {
	ok = obs.Match(a.Result,
		func(r obs.Records) bool { set = r.Set; return true },
		func(obs.NoData) bool { return true },
		func(obs.NoName) bool { return true },
		func(obs.Failure) bool { return false })
	return set, ok
}

func newFinding(r Rule, o obs.Observation, expected string, seen []Seen) Finding {
	return Finding{Rule: r, Severity: severity(r, o.Key.Type), Check: o.Key, Expected: expected, Seen: seen, Value: value(seen)}
}

func value(seen []Seen) string {
	lines := make([]string, len(seen))
	for i, s := range seen {
		lines[i] = serverText(s.Answer.Server) + " " + s.Text
	}
	return strings.Join(lines, "\n")
}

// serverText writes "-" for a server with no address, and for a server whose
// name is not known, which observe gives as the root.
func serverText(s obs.Server) string {
	addr, host := "-", "-"
	if s.Addr.IsValid() {
		addr = s.Addr.String()
	}
	if s.Name.LabelCount() > 0 {
		host = s.Name.Lower().String()
	}
	return addr + " " + host
}

// Decide gives the changes of the open alerts of the observed check. Open
// findings of other checks are never read.
func Decide(in Input) []Change {
	o := in.Observation
	found := Findings(in.Expect, o)
	if f, ok := checkFailing(in); ok {
		found = append(found, f)
	}
	open := firstOpen(in.Open, o.Key.String())
	if f, ok := disagree(in, found, open); ok {
		found = append(found, f)
	}
	raiseDS(found, open, in.NameServersOpen)
	changes := openOrUpdate(found, open, in.Now)
	for _, was := range open {
		ends := !hasRule(found, was.Rule) && !blocked(was, o)
		if was.Rule == RuleRecordSet && slices.ContainsFunc(found, func(f Finding) bool { return replacesRecordSet(f.Rule) }) {
			// caa, or the rule of a mail policy line, takes the place of
			// record-set while the set still differs from the line, so an
			// open record-set alert stays as it is.
			ends = false
		}
		if was.Rule == RuleCheckFailing {
			// A restart forgets the series, so a failed run may not reach
			// the limit again; only a usable answer shows that the check
			// sees the zone again.
			ends = !Failed(o)
		}
		if ends {
			changes = append(changes, Change{Op: OpResolve, Finding: inForce(was, in), At: in.Now})
		}
	}
	return changes
}

// replacesRecordSet reports whether r takes the place of record-set on a
// records line whose set differs from the line.
func replacesRecordSet(r Rule) bool {
	return r == RuleCAA || r == RuleSPF || r == RuleDMARC || r == RuleDKIM || r == RuleMTASTS
}

// inForce gives the open finding of a resolve with the line now in the file as
// Expected, so the resolve shows what the servers match and not the old line.
// These rules are the ones whose resolve view shows Expected as the state now.
// A finding of another rule, or with no line now, stays as it is.
func inForce(was Finding, in Input) Finding {
	if p := policyLine(in.Expect, in.Observation.Key); p != nil && was.Rule == RuleMTASTS {
		was.Expected = p.String()
		return was
	}
	if was.Rule == RuleNameServers || was.Rule == RuleDS || LineRule(was.Rule) {
		if e, ok := expectation(in.Expect, in.Observation.Key); ok {
			was.Expected = e.FormText()
		}
	}
	return was
}

// FileChanges opens or updates the invalid-file alert of the domain while
// the file is not valid, and resolves it once it is.
func FileChanges(domain dnswire.Name, err error, open []Finding, now time.Time) []Change {
	scope := domainScope(domain)
	mine := firstOpen(open, scope.String())
	if err != nil {
		f := Finding{Rule: RuleInvalidFile, Severity: severity(RuleInvalidFile, 0), Check: scope, Value: err.Error()}
		return openOrUpdate([]Finding{f}, mine, now)
	}
	return resolveRule(mine, RuleInvalidFile, now)
}

// domainScope is the check of an alert about the whole domain. No
// observation has a key of kind 0, so no check can open, update or resolve
// such an alert.
func domainScope(domain dnswire.Name) obs.Key {
	return obs.Key{Domain: domain, Name: domain}
}

// resolveRule resolves the open finding of rule r in mine, if there is one.
func resolveRule(mine []Finding, r Rule, now time.Time) []Change {
	i := slices.IndexFunc(mine, func(f Finding) bool { return f.Rule == r })
	if i < 0 {
		return nil
	}
	return []Change{{Op: OpResolve, Finding: mine[i], At: now}}
}

// firstOpen gives the open findings of check k, in order. Only the first
// of each rule counts.
func firstOpen(open []Finding, k string) []Finding {
	var mine []Finding
	for _, f := range open {
		if f.Check.String() == k && !hasRule(mine, f.Rule) {
			mine = append(mine, f)
		}
	}
	return mine
}

func hasLineRule(findings []Finding) bool {
	return slices.ContainsFunc(findings, func(f Finding) bool { return LineRule(f.Rule) })
}

func hasRule(findings []Finding, r Rule) bool {
	return slices.ContainsFunc(findings, func(f Finding) bool { return f.Rule == r })
}

func openOrUpdate(found, open []Finding, now time.Time) []Change {
	var changes []Change
	for _, f := range found {
		i := slices.IndexFunc(open, func(o Finding) bool { return o.Rule == f.Rule })
		switch {
		case i < 0:
			changes = append(changes, Change{Op: OpOpen, Finding: f, At: now})
		case changed(open[i], f):
			changes = append(changes, Change{Op: OpUpdate, Finding: f, At: now})
		case moreServers(open[i], f):
			changes = append(changes, Change{Op: OpRefresh, Finding: f, At: now})
		}
	}
	return changes
}

// moreServers reports whether f shows a server line that was does not hold,
// when that is no news. The alert keeps the line all the same: a failure at
// that server must hold the alert open, and a later message lists it. The
// servers of a disagree alert rotate by design, and a policy host answers
// from another address at almost every fetch, so their alerts keep the
// servers that they were told with. A certificate alert keeps a certificate
// line that is no news the same way, so that its view names the newest.
func moreServers(was, f Finding) bool {
	if f.Rule == RuleDisagree || f.Check.Kind == obs.KindPolicy {
		return false
	}
	old := lines(was.Value)
	return slices.ContainsFunc(lines(f.Value), func(l string) bool { return !slices.Contains(old, l) })
}

// changed reports whether f tells more than was. A line that is gone is no
// news: a server that fails now and then drops out of Seen and comes back.
// One more server with a value that was already shows is no news either: the
// addresses of a provider take up a change one after another, and each would
// send "changed again" with the same value. The same holds for a part of the
// Expected of a glue or issuer finding: a parent server that fails for one
// run drops its part, and its return must not send "changed again"; a
// certificate that expires drops its part.
func changed(was, f Finding) bool {
	if was.Severity != f.Severity {
		return true
	}
	if f.Rule == RuleGlue || f.Rule == RuleIssuer {
		if hasNewPart(was.Expected, f.Expected) {
			return true
		}
	} else if was.Expected != f.Expected {
		return true
	}
	// Servers that give different sets by design rotate their answers, so a
	// new value would send an update at almost every run.
	if f.Rule == RuleDisagree {
		return false
	}
	old, now := lines(was.Value), lines(f.Value)
	if f.Check.Kind == obs.KindPolicy {
		// A policy host behind several addresses answers from another one at
		// almost every fetch, and the same policy from another address is no
		// news. Value keeps the address for the view.
		old, now = withoutFirstField(old), withoutFirstField(now)
	} else if f.Check.Kind == obs.KindCertificates {
		// A certificate line that changed in another way than its id comes
		// back as a refresh.
		old, now = certIDs(old, f.Rule), certIDs(now, f.Rule)
	} else {
		old, now = withoutServers(old, was.Seen), withoutServers(now, f.Seen)
	}
	return slices.ContainsFunc(now, func(l string) bool { return !slices.Contains(old, l) })
}

// withoutServers cuts from each line of a Value the server of seen that
// starts it, so that the rest is the value alone. Value keeps the server for
// the view. A line of no server, such as a word line, stays as it is.
func withoutServers(ls []string, seen []Seen) []string {
	for i, l := range ls {
		for _, s := range seen {
			if v, ok := strings.CutPrefix(l, serverText(s.Answer.Server)+" "); ok {
				ls[i] = v
				break
			}
		}
	}
	return ls
}

// withoutFirstField cuts the first field from each line: the address of a
// server line, and "weaker" of a word line.
func withoutFirstField(ls []string) []string {
	out := make([]string, len(ls))
	for i, l := range ls {
		_, out[i], _ = strings.Cut(l, " ")
	}
	return out
}

// hasNewPart reports whether now holds a part of a glue or issuer Expected that old does not.
func hasNewPart(old, now string) bool {
	was := strings.Split(old, "; ")
	return slices.ContainsFunc(strings.Split(now, "; "), func(p string) bool { return !slices.Contains(was, p) })
}

func lines(v string) []string {
	if v == "" {
		return nil
	}
	return strings.Split(v, "\n")
}

// blocked reports whether a failure now could hide the problem that f shows:
// every answer failed, so the run saw nothing; a failure with no address
// (the walk or a host lookup failed); or a failure at a server that showed
// the problem. Any other failure does not block, so an address that this
// machine cannot reach does not keep an alert open for good. A disagree
// alert is not blocked by a failure at a server that it shows: the schedule
// already keeps the split while a known server fails, and its end must not
// wait for a server that is gone.
func blocked(f Finding, o obs.Observation) bool {
	if Failed(o) {
		return true
	}
	for _, a := range o.Answers {
		if _, ok := answerSet(a); ok {
			continue
		}
		showed := func(s Seen) bool { return s.Answer.Server.Addr == a.Server.Addr }
		if !a.Server.Addr.IsValid() || (f.Rule != RuleDisagree && slices.ContainsFunc(f.Seen, showed)) {
			return true
		}
	}
	return false
}
