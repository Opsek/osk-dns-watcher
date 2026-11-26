package decide

import (
	"cmp"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/Opsek/osk-dns-watcher/internal/expect"
	"github.com/Opsek/osk-dns-watcher/internal/observe/obs"
)

// CertInput is what DecideCertificates judges: one run of the certificates
// check of a domain.
type CertInput struct {
	Expect       *expect.File
	Open         []Finding // the open findings of the certificates check of the domain
	Certificates obs.Certificates
	Now          time.Time
	FailingSince time.Time     // start of the unbroken series of runs that were not usable; zero after a usable run
	FailLimit    time.Duration // how long such a series may last before check-failing; 0: never
}

// CertificateFindings judges the certificates of one run against f, in Rule
// order. A file of another domain covers nothing. Only names at or under the
// domain are judged; another watched domain judges the rest in its own run.
//
// No Seen text holds an ID or a date. Value holds the Seen texts and then a
// line for each certificate behind the finding; certIDs says which of them
// are news.
func CertificateFindings(f *expect.File, c obs.Certificates) []Finding {
	if f == nil || !c.Key.Domain.Equal(f.Domain) {
		return nil
	}
	// A certificate that exists was allowed under its authority's own reading
	// of the line, so the line blames the authority only when the reading that
	// is permissive in every part does not name it.
	lines := newCAALines(f, PermissiveReading, PermissiveReading)
	known := knownNames(f)
	issued := map[string]struct{}{} // issuer: the Seen texts
	var expected []string           // issuer: the parts of Expected
	names := map[string]struct{}{}  // hostnames and certname: the Seen texts
	wilds := map[string]struct{}{}
	// The certificate lines of the issuer, hostnames and certname findings.
	issuedCerts, nameCerts, wildCerts := map[string]struct{}{}, map[string]struct{}{}, map[string]struct{}{}
	for _, iss := range c.Issuances {
		line := certLine(iss)
		for _, n := range iss.Names {
			if !n.IsSubdomainOf(f.Domain) {
				continue
			}
			wild := IsWildcardOwner(n)
			text := n.Lower().String()
			if !known[n.Key()] {
				if wild {
					wilds[text] = struct{}{}
					wildCerts[line] = struct{}{}
				} else {
					names[text] = struct{}{}
					nameCerts[line] = struct{}{}
				}
			}
			base := n
			if wild {
				base = n.Parent()
			}
			l, ok := lines.at(base)
			caaOK := !ok || slices.ContainsFunc(l.alts[PermissiveReading], func(p Policy) bool { return p.Names(wild, iss.Issuer.CAA) })
			linesOK := len(f.Issuers) == 0 || slices.ContainsFunc(iss.Issuer.CAA, func(a string) bool { return slices.Contains(f.Issuers, a) })
			if caaOK && linesOK {
				continue
			}
			issued[text+" from "+authority(iss.Issuer)] = struct{}{}
			issuedCerts[line] = struct{}{}
			if !caaOK {
				expected = append(expected, l.line.Name.Lower().String()+" CAA "+l.line.FormText())
			}
			if !linesOK {
				expected = append(expected, "issuer "+strings.Join(f.Issuers, " "))
			}
		}
	}
	var found []Finding
	found = appendCertFinding(found, RuleIssuer, c, joinSorted(expected, "; "), issued, issuedCerts)
	found = appendCertFinding(found, RuleCertName, c, "", wilds, wildCerts)
	return appendCertFinding(found, RuleHostnames, c, "", names, nameCerts)
}

// certPrefix starts the Value line of a certificate. No Seen text starts so:
// each starts with a name, which ends with a dot.
const certPrefix = "certificate "

// certLine is the Value line of a certificate, which the Slack text reads:
// "certificate", its source id, the SHA-256 of the whole certificate or "-",
// its start in RFC 3339, and the short name of its authority last, as that
// may hold spaces.
func certLine(i obs.Issuance) string {
	return certPrefix + i.ID + " " + cmp.Or(i.SHA256, "-") + " " + i.NotBefore.UTC().Format(time.RFC3339) + " " + i.Issuer.Name
}

// certIDs gives the lines of a Value of a certificate check as they are
// compared. A certificate line counts by its id alone: the source may give
// another hash or name of the authority for an id later, which a restart
// reads, and that is no news. An issuer or certname alert tells each
// certificate, a renewal too. The hostnames alert compares no certificate
// line: a new certificate for a host that it shows is no news there.
func certIDs(ls []string, r Rule) []string {
	var out []string
	for _, l := range ls {
		rest, ok := strings.CutPrefix(l, certPrefix)
		switch {
		case !ok:
			out = append(out, l)
		case r != RuleHostnames:
			id, _, _ := strings.Cut(rest, " ")
			out = append(out, certPrefix+id)
		}
	}
	return out
}

// authority is how a Seen text names the authority of a certificate.
func authority(i obs.Issuer) string {
	if len(i.CAA) == 0 {
		return "an authority with no CAA name (" + i.Name + ")"
	}
	return strings.Join(i.CAA, ",")
}

// knownNames gives the names that the file accounts for: the domain, the owner
// of each line that is not a wildcard and each certname line. A wildcard owner
// of a line is left out, so a wildcard name is known only when a certname line
// lists it.
func knownNames(f *expect.File) map[string]bool {
	known := map[string]bool{f.Domain.Key(): true}
	for _, e := range f.Expectations {
		if !IsWildcardOwner(e.Name) {
			known[e.Name.Key()] = true
		}
	}
	for _, n := range f.CertNames {
		known[n.Key()] = true
	}
	return known
}

// appendCertFinding adds a finding of rule r with one Seen for each text, in
// octet order, when there is any text. Its Value ends with the lines of the
// certificates, in octet order.
func appendCertFinding(found []Finding, r Rule, c obs.Certificates, expected string, texts, certs map[string]struct{}) []Finding {
	if len(texts) == 0 {
		return found
	}
	var seen []Seen
	for _, t := range slices.Sorted(maps.Keys(texts)) {
		seen = append(seen, Seen{Answer: obs.Answer{Received: c.Start}, Text: t})
	}
	return append(found, Finding{Rule: r, Severity: severity(r, 0), Check: c.Key, Expected: expected, Seen: seen,
		Value: certValue(seen, slices.Sorted(maps.Keys(certs)))})
}

func certValue(seen []Seen, certs []string) string {
	lines := make([]string, len(seen))
	for i, s := range seen {
		lines[i] = s.Text
	}
	return strings.Join(append(lines, certs...), "\n")
}

// joinSorted joins the distinct parts in octet order.
func joinSorted(parts []string, sep string) string {
	slices.Sort(parts)
	return strings.Join(slices.Compact(parts), sep)
}

// DecideCertificates gives the changes of the open alerts of the certificates
// check of a domain. While the listing is not complete the three certificate
// rules stay as they are: the lists would grow from run to run, and a
// certificate that an open alert shows may not be known yet.
func DecideCertificates(in CertInput) []Change {
	c := in.Certificates
	var found []Finding
	if c.Complete {
		found = CertificateFindings(in.Expect, c)
	}
	if !c.Usable && !in.FailingSince.IsZero() && in.FailLimit > 0 && in.Now.Sub(in.FailingSince) >= in.FailLimit {
		found = append(found, Finding{Rule: RuleCheckFailing, Severity: severity(RuleCheckFailing, 0), Check: c.Key,
			Value: "no usable answer for " + ShortDuration(in.FailLimit)})
	}
	open := firstOpen(in.Open, c.Key.String())
	changes := openOrUpdate(found, open, in.Now)
	for _, was := range open {
		ends := c.Complete && !hasRule(found, was.Rule)
		if was.Rule == RuleCheckFailing {
			ends = c.Usable
		}
		if ends {
			changes = append(changes, Change{Op: OpResolve, Finding: was, At: in.Now})
		}
	}
	return changes
}
