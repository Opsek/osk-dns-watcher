package deliver_test

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Opsek/osk-dns-watcher/internal/alert"
	"github.com/Opsek/osk-dns-watcher/internal/certlog"
	"github.com/Opsek/osk-dns-watcher/internal/decide"
	"github.com/Opsek/osk-dns-watcher/internal/deliver"
	"github.com/Opsek/osk-dns-watcher/internal/expect"
	"github.com/Opsek/osk-dns-watcher/internal/observe/obs"
)

// crlIssuance is one issuance in the form of the source.
func crlIssuance(id int, hash, issuer, caa, notBefore string, names ...string) string {
	quoted, _ := json.Marshal(names)
	return fmt.Sprintf(`{"id":"%d","tbs_sha256":"%064x","cert_sha256":"%s","not_before":"%s","not_after":"2027-02-01T00:00:00Z",`+
		`"dns_names":%s,"issuer":{"friendly_name":"%s","caa_domains":["%s"]}}`, id, id, hash, notBefore, quoted, issuer, caa)
}

// crlRun judges one complete listing against the open alerts and gives the
// events, as the service does.
func crlRun(t *testing.T, open []alert.Alert, now time.Time, issuances ...string) []alert.Event {
	t.Helper()
	page, err := certlog.Parse([]byte("[" + strings.Join(issuances, ",") + "]"))
	if err != nil {
		t.Fatal(err)
	}
	file, err := expect.Parse([]byte("domain corp.test.\ncorp.test. CAA 0 issue \"ca.test\"\nwww.corp.test. A 10.53.0.81\n"))
	if err != nil {
		t.Fatal(err)
	}
	corp := dlvName(t, "corp.test.")
	c := obs.Certificates{Key: obs.CertificatesKey(corp), Start: now, Usable: true, Asked: true, Complete: true, Issuances: page}
	var findings []decide.Finding
	for _, a := range open {
		findings = append(findings, a.Finding())
	}
	changes := decide.DecideCertificates(decide.CertInput{Expect: file, Open: findings, Certificates: c, Now: now})
	return alert.Transition(alert.Input{Open: open, Changes: changes, Now: now}).Events
}

// crlFirstViewLine gives the first line inside the code block of text.
func crlFirstViewLine(text string) string {
	_, view, _ := strings.Cut(text, "```\n")
	line, _, _ := strings.Cut(view, "\n")
	return line
}

// crlLink is the end of the action of an alert whose certificate has hash.
func crlLink(hash string) string { return " The certificate: https://crt.sh/?sha256=" + hash }

// crlLinkOf gives the last line of text, the action, from its link on.
func crlLinkOf(text string) string {
	_, link, _ := strings.Cut(text[strings.LastIndex(text, "\n")+1:], " The certificate: ")
	if link == "" {
		return ""
	}
	return " The certificate: " + link
}

// Each certificate alert names the certificate that the logs showed last in
// the first line of its view, and its action ends with a link to a log
// search by the hash that the source gives: Slack makes no link inside code.
// A second certificate for a name of an open alert is told once, by an
// update that names it; the webhook carries the same text.
func TestSlackTextNamesTheCertificateBehindTheAlert(t *testing.T) {
	const (
		evilHash = "4973b48cf244e4981d43ff0485c347d50a22f0b827f9d0c96f9233a9e7646bf5"
		ownHash  = "04d54ae0d1b89c0477a054e9bf5823ec3fc4876884edd1700137bcc4b0d9da2a"
	)
	start := time.Date(2026, 11, 24, 23, 10, 0, 0, time.UTC)
	evil := crlIssuance(7, evilHash, "Evil CA", "evil.test", "2026-11-19T00:00:00Z", "*.corp.test", "dev.corp.test", "www.corp.test")
	events := crlRun(t, nil, start, evil)
	if len(events) != 3 {
		t.Fatalf("%d events for the first listing, want the three rules", len(events))
	}
	wantEvil := "cert       Evil CA, not before 19 Nov 2026 00:00:00 UTC"
	var open []alert.Alert
	for _, e := range events {
		text := deliver.SlackText(e)
		if got := crlFirstViewLine(text); e.Kind != alert.EventOpen || got != wantEvil || crlLinkOf(text) != crlLink(evilHash) {
			t.Errorf("%v of %v: the first view line is %q, want %q, and the action ends with %q:\n%s",
				e.Kind, e.Alert.Rule, got, wantEvil, crlLink(evilHash), text)
		}
		var body struct{ Text string }
		if err := json.Unmarshal(deliver.WebhookMessage(e), &body); err != nil || body.Text != text {
			t.Errorf("%v of %v: the webhook text differs from the Slack text: %v", e.Kind, e.Alert.Rule, err)
		}
		open = append(open, e.Alert)
	}

	// The second certificate starts before the first one, but the logs show
	// it later: the update names it.
	own := crlIssuance(8, ownHash, "Own CA", "ca.test", "2026-11-18T22:07:58Z", "*.corp.test")
	later := start.Add(time.Hour)
	events = crlRun(t, open, later, evil, own)
	if len(events) != 1 || events[0].Kind != alert.EventUpdate || events[0].Alert.Rule != decide.RuleCertName {
		t.Fatalf("a second wildcard certificate gives %d events, want one update of certname", len(events))
	}
	text := deliver.SlackText(events[0])
	if got, want := crlFirstViewLine(text), "cert       Own CA, not before 18 Nov 2026 22:07:58 UTC, and 1 more"; got != want || crlLinkOf(text) != crlLink(ownHash) {
		t.Errorf("the update names %q, want %q and the link of the second certificate:\n%s", got, want, text)
	}
	for i, a := range open {
		if a.Rule == decide.RuleCertName {
			open[i] = events[0].Alert
		}
	}
	if again := crlRun(t, open, later.Add(time.Hour), evil, own); len(again) != 0 {
		t.Errorf("the same two certificates again give %d events, want none", len(again))
	}

	// A resolve names no certificate.
	resolved := crlRun(t, open, later.Add(2*time.Hour))
	if len(resolved) != 3 {
		t.Fatalf("an empty listing gives %d events, want three resolves", len(resolved))
	}
	for _, e := range resolved {
		if text := deliver.SlackText(e); e.Kind != alert.EventResolve || strings.Contains(text, "crt.sh") || strings.HasPrefix(crlFirstViewLine(text), "cert ") {
			t.Errorf("%v of %v names a certificate:\n%s", e.Kind, e.Alert.Rule, text)
		}
	}
}
