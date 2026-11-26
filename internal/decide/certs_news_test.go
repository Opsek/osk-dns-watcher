package decide

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Opsek/osk-dns-watcher/internal/observe/obs"
)

// crnStored gives the open findings after changes, as the alerts keep them:
// an open, update or refresh stores the finding of the change, a resolve
// ends it.
func crnStored(open []Finding, changes []Change) []Finding {
	open = slices.Clone(open)
	for _, c := range changes {
		i := slices.IndexFunc(open, func(f Finding) bool { return f.Rule == c.Finding.Rule })
		switch {
		case c.Op == OpResolve:
			open = slices.Delete(open, i, i+1)
		case i >= 0:
			open[i] = c.Finding
		default:
			open = append(open, c.Finding)
		}
	}
	return open
}

// crnOps gives the op and rule of each change that is told.
func crnOps(changes []Change) []string {
	var out []string
	for _, c := range changes {
		if c.Op != OpRefresh {
			out = append(out, c.Op.String()+" "+c.Finding.Rule.String())
		}
	}
	return out
}

func crnWant(t *testing.T, what string, changes []Change, want ...string) {
	t.Helper()
	if got := crnOps(changes); !slices.Equal(got, want) {
		t.Errorf("%s: changes %q, want %q", what, got, want)
	}
}

// A second certificate for a name of an open alert is told once, with the
// same names: the own wildcard certificate beside the provider's one.
func TestDecideCertificatesTellsASecondCertificateForANameOnce(t *testing.T) {
	f := decFile(t, "domain corp.test.", crtApexLine, crtWWWLine)
	provider := crtCerts(true, crtIss(1, "Provider CA", crtCAAOf(crtCA), "*.corp.test.", "corp.test."))
	changes := DecideCertificates(crtIn(f, provider))
	crnWant(t, "the first run", changes, "open certname")
	open := crnStored(nil, changes)
	crnWant(t, "the same listing", DecideCertificates(crtIn(f, provider, open...)))

	both := crtCerts(true, append(provider.Issuances, crtIss(2, "Own CA", crtCAAOf(crtCA), "*.corp.test."))...)
	changes = DecideCertificates(crtIn(f, both, open...))
	crnWant(t, "a second certificate for the wildcard", changes, "update certname")
	if len(changes) > 0 && (len(changes[0].Finding.Seen) != 1 || changes[0].Finding.Seen[0].Text != "*.corp.test.") {
		t.Errorf("the update shows %+v, want the same name", changes[0].Finding.Seen)
	}
	open = crnStored(open, changes)
	crnWant(t, "the same two certificates again", DecideCertificates(crtIn(f, both, open...)))
}

// A renewal of a certificate behind an open alert is a new certificate for a
// name that the file does not allow: the issuer and certname alerts that it
// stands behind tell it once. The hostnames alert keeps it without a message:
// it is a new certificate for a host that the alert shows.
func TestDecideCertificatesTellsARenewalBehindAnOpenAlert(t *testing.T) {
	f := decFile(t, "domain corp.test.", crtApexLine, crtWWWLine)
	c := crtCerts(true,
		crtIss(1, "Other CA", crtCAAOf(crtEvil), "www.corp.test."),
		crtIss(2, "Lab CA", crtCAAOf(crtCA), "*.corp.test.", "dev.corp.test."))
	open := crnStored(nil, DecideCertificates(crtIn(f, c)))
	if len(open) != 3 {
		t.Fatalf("%d open findings, want the three rules", len(open))
	}
	renewed := c
	renewed.Issuances = append(slices.Clone(c.Issuances), crtRenewed(c.Issuances[1], 3))
	changes := DecideCertificates(crtIn(f, renewed, open...))
	crnWant(t, "a renewal of the certificate behind certname and hostnames", changes, "update certname")
	if !slices.ContainsFunc(changes, func(c Change) bool { return c.Op == OpRefresh && c.Finding.Rule == RuleHostnames }) {
		t.Errorf("the hostnames alert does not keep the renewal: %s", decShowChanges(changes))
	}
	crnWant(t, "the renewal again", DecideCertificates(crtIn(f, renewed, crnStored(open, changes)...)))
}

// The source may give another hash, or another name of the authority, for an
// id that it gave before. A restart reads it so: the line comes back as a
// refresh and tells nothing.
func TestDecideCertificatesKnownIdWithAnotherHashIsNoNews(t *testing.T) {
	f := decFile(t, "domain corp.test.", crtApexLine, crtWWWLine)
	first := crtIss(1, "Other CA", crtCAAOf(crtEvil), "*.corp.test.", "dev.corp.test.")
	open := crnStored(nil, DecideCertificates(crtIn(f, crtCerts(true, first))))
	for _, change := range []func(*obs.Issuance){
		func(i *obs.Issuance) { i.SHA256 = strings.Repeat("ab", 32) },
		func(i *obs.Issuance) { i.Issuer.Name = "Other CA R2" },
	} {
		again := first
		change(&again)
		changes := DecideCertificates(crtIn(f, crtCerts(true, again), open...))
		crnWant(t, "the same id read again", changes)
		if len(changes) != 3 {
			t.Errorf("changes %s, want a refresh of each alert", decShowChanges(changes))
		}
	}
}

// The alert of a certificate that expires stays open while another one
// stands behind it, and tells nothing.
func TestDecideCertificatesExpiryOfOneCertificateTellsNothing(t *testing.T) {
	f := decFile(t, "domain corp.test.", crtApexLine, crtWWWLine)
	old := crtIss(1, "Lab CA", crtCAAOf(crtCA), "*.corp.test.")
	newer := crtIss(2, "Lab CA", crtCAAOf(crtCA), "*.corp.test.")
	newer.NotBefore = old.NotBefore.Add(time.Hour)
	open := crnStored(nil, DecideCertificates(crtIn(f, crtCerts(true, old, newer))))
	for _, row := range []struct {
		name string
		kept obs.Issuance
	}{{"the older one expired", newer}, {"the newer one expired", old}} {
		left := crtCerts(true, row.kept)
		changes := DecideCertificates(crtIn(f, left, open...))
		crnWant(t, row.name, changes)
		crnWant(t, row.name+", the next run", DecideCertificates(crtIn(f, left, crnStored(open, changes)...)))
	}
}
