package deliver_test

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Opsek/osk-dns-watcher/internal/alert"
	"github.com/Opsek/osk-dns-watcher/internal/certlog"
	"github.com/Opsek/osk-dns-watcher/internal/decide"
	"github.com/Opsek/osk-dns-watcher/internal/deliver"
	"github.com/Opsek/osk-dns-watcher/internal/expect"
	"github.com/Opsek/osk-dns-watcher/internal/httpclient"
)

// lifeCert is one issuance that the played source holds. The source has it
// from shown on and lists it until notAfter. Its hash becomes final at
// finalAt when final is set, as when the certificate is logged after its
// precertificate.
type lifeCert struct {
	id, tbs     int // tbs 0: the id
	hash, final string
	finalAt     time.Time
	issuer, caa string
	shown       time.Time
	notBefore   time.Time
	notAfter    time.Time
	names       []string
}

func (c lifeCert) json(now time.Time) string {
	names, _ := json.Marshal(c.names)
	hash := c.hash
	if c.final != "" && !now.Before(c.finalAt) {
		hash = c.final
	}
	tbs := c.tbs
	if tbs == 0 {
		tbs = c.id
	}
	return fmt.Sprintf(`{"id":"%d","tbs_sha256":"%064x","cert_sha256":"%s","not_before":"%s","not_after":"%s",`+
		`"dns_names":%s,"issuer":{"friendly_name":%q,"caa_domains":[%q]}}`,
		c.id, tbs, hash, c.notBefore.UTC().Format(time.RFC3339), c.notAfter.UTC().Format(time.RFC3339), names, c.issuer, c.caa)
}

// lifeSource plays the source: a request gets at most size issuances above
// its cursor that the source has now. emptyNext and failNext answer the next
// requests with a wrong empty page or a status 500.
type lifeSource struct {
	certs               []lifeCert
	size                int
	now                 time.Time
	emptyNext, failNext int
	skip                map[int]bool // ids that the source leaves out
	requests            int
}

func (s *lifeSource) Get(_ context.Context, rawURL string, _ int64, _ ...httpclient.Header) (httpclient.Response, error) {
	s.requests++
	if s.failNext > 0 {
		s.failNext--
		return httpclient.Response{Status: 500, Body: []byte(`{"code":"service_outage"}`)}, nil
	}
	if s.emptyNext > 0 {
		s.emptyNext--
		return httpclient.Response{Status: 200, Body: []byte("[]")}, nil
	}
	after := 0
	if _, a, ok := strings.Cut(rawURL, "&after="); ok {
		after, _ = strconv.Atoi(a)
	}
	slices.SortFunc(s.certs, func(a, b lifeCert) int { return a.id - b.id })
	var page []string
	for _, c := range s.certs {
		if c.id > after && !s.now.Before(c.shown) && c.notAfter.After(s.now) && !s.skip[c.id] && len(page) < s.size {
			page = append(page, c.json(s.now))
		}
	}
	return httpclient.Response{Status: 200, Body: []byte("[" + strings.Join(page, ",") + "]")}, nil
}

// lifeService runs the certificate check of corp.test. as the service does:
// the source, decide, the alerts, and a store of the open alerts that a
// restart keeps.
type lifeService struct {
	t    *testing.T
	file *expect.File
	src  *lifeSource
	run  *certlog.Source
	open []alert.Alert
	told []alert.Event
	// refreshes counts the stored changes that go to no channel.
	refreshes int
}

const lifeFile = "domain corp.test.\ncorp.test. CAA 0 issue \"ca.test\"\nwww.corp.test. A 10.53.0.81\n"

func lifeStart(t *testing.T, file string, src *lifeSource) *lifeService {
	t.Helper()
	s := &lifeService{t: t, src: src}
	s.setFile(file)
	s.restart()
	return s
}

func (s *lifeService) setFile(file string) {
	f, err := expect.Parse([]byte(file))
	if err != nil {
		s.t.Fatal(err)
	}
	s.file = f
}

func (s *lifeService) restart() {
	s.run = certlog.New(s.src, "https://certs.test/v1/issuances", "", dlvName(s.t, "corp.test."))
}

// poll makes one run at now and gives the events that go to a channel.
func (s *lifeService) poll(now time.Time) []alert.Event {
	s.src.now = now
	c := s.run.Run(context.Background(), now)
	var findings []decide.Finding
	for _, a := range s.open {
		findings = append(findings, a.Finding())
	}
	changes := decide.DecideCertificates(decide.CertInput{Expect: s.file, Open: findings, Certificates: c, Now: now})
	out := alert.Transition(alert.Input{Open: s.open, Changes: changes, Failed: !c.Usable || !c.Complete || !c.Asked, Now: now})
	var told []alert.Event
	for _, e := range out.Events {
		i := slices.IndexFunc(s.open, func(a alert.Alert) bool { return a.Identity() == e.Alert.Identity() })
		switch {
		case e.Kind == alert.EventResolve:
			s.open = slices.Delete(s.open, i, i+1)
		case i >= 0:
			s.open[i] = e.Alert
		default:
			s.open = append(s.open, e.Alert)
		}
		if e.Kind == alert.EventRefresh {
			s.refreshes++
		} else {
			told = append(told, e)
		}
	}
	s.told = append(s.told, told...)
	return told
}

func lifeKinds(events []alert.Event) []string {
	var out []string
	for _, e := range events {
		out = append(out, e.Kind.String()+" "+e.Alert.Rule.String())
	}
	return out
}

func lifeWant(t *testing.T, what string, got []alert.Event, want ...string) {
	t.Helper()
	if k := lifeKinds(got); !slices.Equal(k, want) {
		t.Errorf("%s: events %q, want %q", what, k, want)
	}
}

// lifeHash is a distinct hash for n.
func lifeHash(n int) string { return fmt.Sprintf("%064x", 0xabc000000+n) }

var lifeT0 = time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)

// lifeBase gives a certificate behind each rule and fillers that the file
// permits, so that the list takes more than ten pages of two.
func lifeBase() []lifeCert {
	start := lifeT0.Add(-24 * time.Hour)
	end := lifeT0.Add(80 * 24 * time.Hour)
	certs := []lifeCert{
		{id: 10, hash: lifeHash(10), issuer: "Evil CA", caa: "evil.test", notBefore: start, notAfter: end, names: []string{"www.corp.test"}},
		{id: 11, hash: lifeHash(11), issuer: "Lab CA", caa: "ca.test", notBefore: start, notAfter: end, names: []string{"*.corp.test"}},
		{id: 12, hash: lifeHash(12), issuer: "Lab CA", caa: "ca.test", notBefore: start, notAfter: end, names: []string{"dev.corp.test"}},
	}
	for i := range 20 {
		certs = append(certs, lifeCert{id: 13 + i, hash: lifeHash(13 + i), issuer: "Lab CA", caa: "ca.test",
			notBefore: start, notAfter: end, names: []string{"www.corp.test"}})
	}
	return certs
}

// lifeOpened polls until the three alerts are open and a renewal behind the
// issuer alert is told, and gives the time of the last poll.
func lifeOpened(t *testing.T, s *lifeService) time.Time {
	t.Helper()
	now := lifeT0
	got := s.poll(now)
	if s.src.size*certlog.MaxPages < len(s.src.certs) {
		lifeWant(t, "ten pages of the list", got)
		now = now.Add(time.Hour)
		got = s.poll(now)
	}
	lifeWant(t, "the whole list", got, "open issuer", "open certname", "open hostnames")
	renewal := s.src.certs[0]
	renewal.id, renewal.hash, renewal.shown = 40, lifeHash(40), now.Add(time.Minute)
	s.src.certs = append(s.src.certs, renewal)
	now = now.Add(time.Hour)
	lifeWant(t, "a renewal behind the issuer alert", s.poll(now), "update issuer")
	return now
}

// A restart reads the window again, in parts and with failures; it sends
// nothing when the source gives the same certificates.
func TestCertificateRestartSendsNothingForTheSameWindow(t *testing.T) {
	t.Run("the same window in two runs", func(t *testing.T) {
		src := &lifeSource{certs: lifeBase(), size: 2}
		s := lifeStart(t, lifeFile, src)
		now := lifeOpened(t, s)
		s.restart()
		for range 4 {
			now = now.Add(time.Hour)
			lifeWant(t, "a run after the restart", s.poll(now))
		}
	})

	t.Run("a failure at the first request", func(t *testing.T) {
		src := &lifeSource{certs: lifeBase(), size: 2}
		s := lifeStart(t, lifeFile, src)
		now := lifeOpened(t, s)
		s.restart()
		src.failNext = 1
		for range 4 {
			now = now.Add(time.Hour)
			lifeWant(t, "a run after the restart", s.poll(now))
		}
	})

	t.Run("a failure in the middle of the first read", func(t *testing.T) {
		src := &lifeSource{certs: lifeBase(), size: 2}
		s := lifeStart(t, lifeFile, src)
		now := lifeOpened(t, s)
		s.restart()
		// Three pages, then the source fails: usable false, list not complete.
		inner := &lifeFailAfter{lifeSource: src, pages: 3}
		s.run = certlog.New(inner, "https://certs.test/v1/issuances", "", dlvName(t, "corp.test."))
		for range 4 {
			now = now.Add(time.Hour)
			lifeWant(t, "a run after the restart", s.poll(now))
		}
	})
}

// lifeFailAfter answers pages pages of a run, then fails once.
type lifeFailAfter struct {
	*lifeSource
	pages int
}

func (f *lifeFailAfter) Get(ctx context.Context, rawURL string, limit int64, h ...httpclient.Header) (httpclient.Response, error) {
	if f.pages == 0 {
		f.pages = -1
		return httpclient.Response{Status: 500, Body: []byte(`{"code":"timeout"}`)}, nil
	}
	f.pages--
	return f.lifeSource.Get(ctx, rawURL, limit, h...)
}

// An alert stored by a version whose value held no certificate lines sends
// one update at the first complete read after the upgrade, and no more. The
// hostnames alert compares no certificate line, so it stays silent.
func TestCertificateUpgradeSendsOneUpdateForEachOpenAlert(t *testing.T) {
	src := &lifeSource{certs: lifeBase(), size: 5}
	s := lifeStart(t, lifeFile, src)
	now := lifeOpened(t, s)
	for i, a := range s.open {
		lines := strings.Split(a.Value, "\n")
		s.open[i].Value = strings.Join(slices.DeleteFunc(lines, func(l string) bool { return strings.HasPrefix(l, "certificate ") }), "\n")
	}
	s.restart()
	now = now.Add(time.Hour)
	lifeWant(t, "the first read after the upgrade", s.poll(now), "update issuer", "update certname")
	for range 3 {
		now = now.Add(time.Hour)
		lifeWant(t, "a later read", s.poll(now))
	}
}

// A wrong empty answer right after a start: the known limit ends the three
// alerts and the true answer opens them again. The certificate lines add no
// update to that.
func TestCertificateRestartWrongEmptyAnswerGivesNoUpdate(t *testing.T) {
	src := &lifeSource{certs: lifeBase(), size: 2}
	s := lifeStart(t, lifeFile, src)
	now := lifeOpened(t, s)
	s.restart()
	src.emptyNext = 1
	now = now.Add(time.Hour)
	lifeWant(t, "a wrong empty answer", s.poll(now), "resolve issuer", "resolve certname", "resolve hostnames")
	now = now.Add(time.Hour)
	lifeWant(t, "ten pages of the true answer", s.poll(now))
	now = now.Add(time.Hour)
	lifeWant(t, "the rest of the true answer", s.poll(now), "open issuer", "open certname", "open hostnames")
	now = now.Add(time.Hour)
	lifeWant(t, "the next run", s.poll(now))
}

// A wrong empty page after the first page: the list reads as complete with a
// part of the window. A certificate line that is gone is no news, and the
// next poll reads the rest above the cursor.
func TestCertificateRestartPartialCompleteWindow(t *testing.T) {
	src := &lifeSource{certs: lifeBase(), size: 2}
	s := lifeStart(t, lifeFile, src)
	now := lifeOpened(t, s)
	s.restart()
	// The first page holds ids 10 and 11; the second request is answered empty.
	inner := &lifeEmptyAfter{lifeSource: src, pages: 1}
	s.run = certlog.New(inner, "https://certs.test/v1/issuances", "", dlvName(t, "corp.test."))
	now = now.Add(time.Hour)
	// hostnames (id 12) is not in the part: the known limit ends it.
	lifeWant(t, "a part of the window, complete", s.poll(now), "resolve hostnames")
	for range 3 {
		now = now.Add(time.Hour)
		got := s.poll(now)
		for _, e := range got {
			if e.Kind == alert.EventUpdate {
				t.Errorf("the rest of the window gives an update of %v", e.Alert.Rule)
			}
		}
	}
}

// lifeEmptyAfter answers pages pages, then one wrong empty page.
type lifeEmptyAfter struct {
	*lifeSource
	pages int
}

func (f *lifeEmptyAfter) Get(ctx context.Context, rawURL string, limit int64, h ...httpclient.Header) (httpclient.Response, error) {
	if f.pages == 0 {
		f.pages = -1
		return httpclient.Response{Status: 200, Body: []byte("[]")}, nil
	}
	f.pages--
	return f.lifeSource.Get(ctx, rawURL, limit, h...)
}

// The source may give another hash, or another name of the authority, for an
// id that it gave before: the hash of a precertificate first and that of the
// certificate later. The service reads the id once while it runs, but a
// restart reads it again. Nothing may be sent again after a restart.
func TestCertificateRestartAfterTheSourceChangedAKnownId(t *testing.T) {
	for _, row := range []struct {
		name   string
		change func(*lifeCert, time.Time)
	}{
		{"the certificate hash after the precertificate hash", func(c *lifeCert, at time.Time) { c.final, c.finalAt = lifeHash(900+c.id), at }},
		{"a new short name of the authority", func(c *lifeCert, _ time.Time) { c.issuer = "Evil CA R2" }},
	} {
		t.Run(row.name, func(t *testing.T) {
			src := &lifeSource{certs: lifeBase(), size: 5}
			s := lifeStart(t, lifeFile, src)
			now := lifeT0
			lifeWant(t, "the list", s.poll(now), "open issuer", "open certname", "open hostnames")
			row.change(&src.certs[0], now.Add(time.Minute))
			for range 3 {
				now = now.Add(time.Hour)
				lifeWant(t, "a run while the service runs", s.poll(now))
			}
			s.restart()
			now = now.Add(time.Hour)
			got := s.poll(now)
			if len(got) > 0 {
				t.Errorf("the restart sent %q for a certificate that was told: %q", lifeKinds(got), lifeFirstViewLines(got))
			}
			t.Logf("%d silent refreshes", s.refreshes)
		})
	}
}

func lifeFirstViewLines(events []alert.Event) []string {
	var out []string
	for _, e := range events {
		out = append(out, crlFirstViewLine(deliver.SlackText(e)))
	}
	return out
}

// A precertificate and its certificate under two ids with one TBS give one
// certificate line: the second id is no news, before and after a restart.
func TestCertificatePrecertificateAndCertificateUnderTwoIdsAreOne(t *testing.T) {
	src := &lifeSource{certs: lifeBase(), size: 5}
	s := lifeStart(t, lifeFile, src)
	now := lifeT0
	lifeWant(t, "the list", s.poll(now), "open issuer", "open certname", "open hostnames")
	pre := src.certs[0]
	pre.id, pre.hash, pre.shown = 50, lifeHash(50), now.Add(time.Minute)
	cert := pre
	cert.id, cert.tbs, cert.hash, cert.shown = 51, 50, lifeHash(51), now.Add(2*time.Hour)
	src.certs = append(src.certs, pre, cert)
	now = now.Add(time.Hour)
	lifeWant(t, "the precertificate", s.poll(now), "update issuer")
	for range 3 {
		now = now.Add(time.Hour)
		lifeWant(t, "the certificate under its own id", s.poll(now))
	}
	s.restart()
	now = now.Add(time.Hour)
	lifeWant(t, "a restart", s.poll(now))
}

// A provider pair of certificates for an unlisted wildcard and host from an
// authority that the file does not permit: one update of the issuer and the
// certname alert in one read, naming the newest of the pair, and two when
// the pair comes in two reads, each naming its certificate. The hostnames
// alert shows the host already and stays silent.
func TestCertificatePairCountsAndNamesTheNewest(t *testing.T) {
	start := lifeT0.Add(-24 * time.Hour)
	end := lifeT0.Add(80 * 24 * time.Hour)
	first := lifeCert{id: 10, hash: lifeHash(10), issuer: "Evil CA", caa: "evil.test", notBefore: start, notAfter: end,
		names: []string{"*.corp.test", "dev.corp.test"}}
	for _, split := range []bool{false, true} {
		t.Run("split "+strconv.FormatBool(split), func(t *testing.T) {
			src := &lifeSource{certs: []lifeCert{first}, size: 5}
			s := lifeStart(t, lifeFile, src)
			now := lifeT0
			lifeWant(t, "the first certificate", s.poll(now), "open issuer", "open certname", "open hostnames")
			a, b := first, first
			a.id, a.hash, a.issuer, a.shown = 20, lifeHash(20), "Evil CA one", now.Add(time.Minute)
			b.id, b.hash, b.issuer, b.shown = 21, lifeHash(21), "Evil CA two", now.Add(time.Minute)
			if split {
				b.shown = now.Add(time.Hour + time.Minute)
			}
			src.certs = append(src.certs, a, b)
			var updates []alert.Event
			for range 3 {
				now = now.Add(time.Hour)
				updates = append(updates, s.poll(now)...)
			}
			want, names := 2, []string{"Evil CA two"}
			if split {
				want, names = 4, []string{"Evil CA one", "Evil CA two"}
			}
			if len(updates) != want {
				t.Errorf("%d updates %q, want %d", len(updates), lifeKinds(updates), want)
			}
			// In one read the update names the newest of the pair, the higher
			// id; in two reads each update names its own certificate.
			for _, name := range names {
				for _, r := range []decide.Rule{decide.RuleIssuer, decide.RuleCertName} {
					named := slices.ContainsFunc(updates, func(e alert.Event) bool {
						return e.Alert.Rule == r && strings.Contains(crlFirstViewLine(deliver.SlackText(e)), name+",")
					})
					if !named {
						t.Errorf("no update of %v names the certificate of %q", r, name)
					}
				}
			}
		})
	}
}

// An edit of the file puts an older certificate behind an open alert: the
// update tells the new host and names the newest certificate behind the
// alert, the higher id.
func TestCertificateUpdateNamesTheNewestCertificate(t *testing.T) {
	start := lifeT0.Add(-24 * time.Hour)
	end := lifeT0.Add(80 * 24 * time.Hour)
	src := &lifeSource{size: 5, certs: []lifeCert{
		{id: 10, hash: lifeHash(10), issuer: "Old CA", caa: "ca.test", notBefore: start, notAfter: end, names: []string{"dev.corp.test"}},
		{id: 20, hash: lifeHash(20), issuer: "New CA", caa: "ca.test", notBefore: start, notAfter: end, names: []string{"api.corp.test"}},
	}}
	withDev := lifeFile + "dev.corp.test. A 10.53.0.82\n"
	s := lifeStart(t, withDev, src)
	now := lifeT0
	lifeWant(t, "the list", s.poll(now), "open hostnames")
	s.setFile(lifeFile)
	now = now.Add(time.Hour)
	got := s.poll(now)
	lifeWant(t, "the file no longer lists dev", got, "update hostnames")
	if len(got) == 1 {
		text := deliver.SlackText(got[0])
		if line := crlFirstViewLine(text); !strings.HasPrefix(line, "cert       New CA,") || crlLinkOf(text) != crlLink(lifeHash(20)) {
			t.Errorf("the update names %q and links %q, want the newest certificate (New CA, %s)", line, crlLinkOf(text), lifeHash(20))
		}
	}
}

// A year of a domain with an open issuer alert: two providers outside the
// file renew every 60 and every 90 days, each certificate first under the
// hash of its precertificate, the list in pages of two, a poll each hour and
// a restart every 30 days. Each renewal read gives one update and nothing
// else does.
func TestCertificateYearOfRenewals(t *testing.T) {
	for _, finalHash := range []bool{false, true} {
		t.Run("hash changes after the precertificate "+strconv.FormatBool(finalHash), func(t *testing.T) {
			lifeYear(t, finalHash)
		})
	}
}

func lifeYear(t *testing.T, finalHash bool) {
	day := 24 * time.Hour
	type issue struct {
		issuer, caa string
		at          time.Time
		valid       time.Duration
	}
	var issues []issue
	renewalDays := map[int]bool{}
	for d := 0; d <= 365; d += 60 {
		issues = append(issues, issue{"Provider A", "a.test", lifeT0.Add(time.Duration(d)*day + 90*time.Minute), 90 * day})
		renewalDays[d] = true
	}
	for d := 0; d <= 365; d += 90 {
		issues = append(issues, issue{"Provider B", "b.test", lifeT0.Add(time.Duration(d)*day + 90*time.Minute), 100 * day})
		renewalDays[d] = true
	}
	// The source gives ids in the order of its finds.
	slices.SortStableFunc(issues, func(a, b issue) int { return a.at.Compare(b.at) })
	var certs []lifeCert
	for i, is := range issues {
		id := 101 + i
		c := lifeCert{id: id, hash: lifeHash(id), issuer: is.issuer, caa: is.caa, shown: is.at,
			notBefore: is.at.Add(-time.Hour), notAfter: is.at.Add(is.valid), names: []string{"www.corp.test"}}
		if finalHash {
			c.final, c.finalAt = lifeHash(5000+id), is.at.Add(3*time.Hour)
		}
		certs = append(certs, c)
	}
	src := &lifeSource{certs: certs, size: 2}
	s := lifeStart(t, lifeFile, src)
	var updates, restarts int
	byDay := map[int]int{}
	for h := 0; h < 366*24; h++ {
		now := lifeT0.Add(time.Duration(h) * time.Hour)
		// A restart each 30 days, ten hours after the renewals of that day.
		if h%(30*24) == 12 && h > 24 {
			s.restart()
			restarts++
		}
		for _, e := range s.poll(now) {
			switch {
			case e.Kind == alert.EventUpdate:
				updates++
				byDay[h/24]++
			case e.Kind == alert.EventOpen && h < 24:
			default:
				t.Errorf("hour %d: %s", h, lifeKinds([]alert.Event{e}))
			}
		}
	}
	wantUpdates := len(renewalDays) - 1 // the first day opens
	t.Logf("%d restarts, %d updates, by day %v; renewal days after the open %d", restarts, updates, byDay, wantUpdates)
	if updates != wantUpdates {
		t.Errorf("%d updates in a year, want %d: one for each day with a renewal after the open", updates, wantUpdates)
	}
}

// A renewal behind an open hostnames alert sends nothing: it is a new
// certificate for a host that the alert shows. A silent refresh keeps its
// line, so the view still names the newest certificate.
func TestCertificateRenewalBehindTheHostnamesAlertIsSilent(t *testing.T) {
	start := lifeT0.Add(-24 * time.Hour)
	end := lifeT0.Add(80 * 24 * time.Hour)
	src := &lifeSource{size: 5, certs: []lifeCert{
		{id: 10, hash: lifeHash(10), issuer: "Lab CA", caa: "ca.test", notBefore: start, notAfter: end, names: []string{"dev.corp.test"}},
	}}
	s := lifeStart(t, lifeFile, src)
	now := lifeT0
	lifeWant(t, "the list", s.poll(now), "open hostnames")
	renewal := src.certs[0]
	renewal.id, renewal.hash, renewal.issuer, renewal.notBefore, renewal.shown = 20, lifeHash(20), "Lab CA R2", now, now.Add(time.Minute)
	src.certs = append(src.certs, renewal)
	for range 3 {
		now = now.Add(time.Hour)
		lifeWant(t, "a run with the renewal", s.poll(now))
	}
	if s.refreshes != 1 || len(s.open) != 1 {
		t.Fatalf("%d refreshes and %d open alerts, want one of each", s.refreshes, len(s.open))
	}
	reminder := alert.Event{Kind: alert.EventReminder, Alert: s.open[0], Was: s.open[0].Severity, At: now}
	text := deliver.SlackText(reminder)
	if line, want := crlFirstViewLine(text), "cert       Lab CA R2, not before 1 Dec 2026 00:00:00 UTC, and 1 more"; line != want || crlLinkOf(text) != crlLink(lifeHash(20)) {
		t.Errorf("a reminder names %q and links %q, want %q and the renewal:\n%s", line, crlLinkOf(text), want, text)
	}
}

// Many certificates behind the hostnames alert: the webhook value keeps the
// names first and cuts at 200 lines, the compared value is whole, so a
// certificate for a new name that sorts last is still news.
func TestCertificateManyCertificatesKeepTheNames(t *testing.T) {
	start := lifeT0.Add(-24 * time.Hour)
	end := lifeT0.Add(80 * 24 * time.Hour)
	var certs []lifeCert
	for i := range 250 {
		certs = append(certs, lifeCert{id: 1000 + i, hash: lifeHash(i), issuer: "Lab CA", caa: "ca.test", notBefore: start, notAfter: end,
			names: []string{fmt.Sprintf("h%03d.corp.test", i)}})
	}
	src := &lifeSource{certs: certs, size: 1000}
	s := lifeStart(t, lifeFile, src)
	now := lifeT0
	opened := s.poll(now)
	lifeWant(t, "the list", opened, "open hostnames")
	if len(opened) == 1 {
		var body struct {
			Value []string
			Text  string
		}
		if err := json.Unmarshal(deliver.WebhookMessage(opened[0]), &body); err != nil {
			t.Fatal(err)
		}
		if len(body.Value) != 200 || slices.ContainsFunc(body.Value, func(l string) bool { return strings.HasPrefix(l, "certificate ") }) {
			t.Errorf("the webhook value has %d lines, some of them certificates; want 200 names", len(body.Value))
		}
		if len(body.Text) > 3000 || !strings.HasPrefix(crlFirstViewLine(body.Text), "cert       Lab CA,") || !strings.Contains(body.Text, "and 249 more") {
			t.Errorf("the text names %q, want the newest of 250 certificates:\n%s", crlFirstViewLine(body.Text), body.Text)
		}
	}
	// A 64-octet name of the authority.
	src.certs = append(src.certs, lifeCert{id: 1999, hash: lifeHash(1999), issuer: strings.Repeat("L", 64), caa: "ca.test",
		notBefore: start, notAfter: end, names: []string{"zzz.corp.test"}, shown: now.Add(time.Minute)})
	now = now.Add(time.Hour)
	got := s.poll(now)
	lifeWant(t, "a certificate for a new name that sorts last", got, "update hostnames")
	if len(got) == 1 && !strings.Contains(deliver.SlackText(got[0]), strings.Repeat("L", 64)+", not before") {
		t.Errorf("the update does not name the certificate of the new name:\n%s", deliver.SlackText(got[0]))
	}
}
